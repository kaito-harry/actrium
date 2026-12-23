//! M5 — open same-instance wasm concurrency (unique scenarios).
//!
//! These tests drive the 0.2.0 (async-world) fixture through the production
//! dispatch path — a conflict-key scheduler in front of the **interleaved**
//! runner (`WasmWorkloadV2::run_interleaved`, a resident `run_concurrent`
//! region). Core isomorphism facets (distinct-key interleave, same-key
//! serialization, budget cap, in-flight trap whole-region teardown + rebuild,
//! per-dispatch timeout + recovery, and gate-off serial degradation) are
//! covered in `dispatch_isomorphism.rs`.
//!
//! This file retains the scenarios unique to WASM concurrency:
//!
//! - quota-denied store rebuild waiting on a single release event (INV-21)
//! - recovery waiting for invocation quota then re-initializing both hooks
//! - same-key timeout seam sealing until the first dispatch leaves
//! - node-integration dedup write-back around a gate-on interleaved dispatch
//! - V2 guest single-dispatch positive control on the interleaved runner
//!
//! Evidence is gathered without sleep-based coordination: the guest reports the
//! peak in-flight count it observed in its own linear memory (MAX_SEEN), and the
//! host bridge gates guest→host crossings on semaphores + entry channels.

#![cfg(all(feature = "wasm-engine", actr_wasm_fixture_available))]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

// The conflict-key concurrency harness (route consts, gate bridge, watchdog
// helpers) is shared with the M6 isomorphism suite; see
// `crates/actr-hyper/tests/common/concurrency.rs`.
use actr_hyper::config::WasmRuntimeLimits;
use actr_hyper::test_support::concurrency::{
    BOOM, PROBE, await_dispatch, caller, gate_bridge, probe_spec, read_u32, spawn_dispatch,
    wait_entered,
};
use actr_hyper::test_support::{
    TestConcurrentDispatcher, TestDedupOutcome, TestDedupState, TestWasmInstantiateQuotaPermit,
    TestWasmWorkload, hold_wasm_instantiate_quota, instantiate_wasm_workload,
    wait_for_wasm_instantiate_quota_denial_after, wait_for_wasm_quota_release_after,
    wasm_instantiate_quota_denial_snapshot, wasm_quota_release_snapshot,
};
use actr_hyper::wasm::{WasmError, WasmHost, wasm_runtime_stats};
use actr_hyper::workload::HostAbiFn;
use actr_protocol::ActrId;
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

#[path = "support/wasm_actr_fixture.rs"]
mod wasm_actr_fixture;

fn fixture_bytes() -> &'static [u8] {
    wasm_actr_fixture::WASM_ACTR_FIXTURE
}

fn v2_fixture_host() -> &'static WasmHost {
    static HOST: OnceLock<WasmHost> = OnceLock::new();
    HOST.get_or_init(|| WasmHost::compile(fixture_bytes()).expect("compile v2 fixture"))
}

fn wasm_process_quota_test_lock() -> &'static Mutex<()> {
    // The runtime quota counters and release notification are intentionally
    // process-wide. Keep this binary's independently scheduled WASM scenarios
    // from generating unrelated quota-release wakeups while another scenario
    // is making exact assertions about notification-driven rebuild behavior.
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn instantiate_when_quota_is_available(host: &WasmHost) -> TestWasmWorkload {
    loop {
        let release_generation = wasm_quota_release_snapshot();
        match instantiate_wasm_workload(host).await {
            Ok(workload) => return workload,
            Err(WasmError::ResourceLimitExceeded("concurrent component instantiations")) => {
                wait_for_wasm_quota_release_after(release_generation).await;
            }
            Err(error) => panic!("unexpected workload instantiation error: {error}"),
        }
    }
}

async fn hold_instantiate_quota_when_available(
    limits: &WasmRuntimeLimits,
) -> TestWasmInstantiateQuotaPermit {
    loop {
        let release_generation = wasm_quota_release_snapshot();
        match hold_wasm_instantiate_quota(limits) {
            Ok(permit) => return permit,
            Err(WasmError::ResourceLimitExceeded("concurrent component instantiations")) => {
                wait_for_wasm_quota_release_after(release_generation).await;
            }
            Err(error) => panic!("unexpected quota acquisition error: {error}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inv21_quota_denied_rebuild_waits_for_one_release_event_then_recovers() {
    let _quota_isolation = wasm_process_quota_test_lock().lock().await;
    // Rebuild retains the logical active-store permit and reacquires only the
    // short-lived instantiation permit. Pin that actual quota to one so a test
    // guard can deterministically deny the first post-trap rebuild attempt.
    let limits = WasmRuntimeLimits {
        max_concurrent_instantiates: 1,
        ..WasmRuntimeLimits::default()
    };
    let host = WasmHost::compile_with_limits(fixture_bytes(), &limits)
        .expect("compile quota-rebuild fixture");
    let workload = instantiate_when_quota_is_available(&host).await;
    let dispatcher = Arc::new(workload.into_concurrent_dispatcher(probe_spec(), 8, 256, None));
    let (bridge, mut ctl) = gate_bridge();

    let boom = spawn_dispatch(
        &dispatcher,
        BOOM,
        1i32.to_le_bytes().to_vec(),
        caller(880),
        &bridge,
    );
    wait_entered(&mut ctl.impl_entered, 1).await;

    let quota_guard = hold_instantiate_quota_when_available(&limits).await;
    let denial_generation = wasm_instantiate_quota_denial_snapshot();
    let denied_before = wasm_runtime_stats().denied_instantiates;
    ctl.impl_release.add_permits(1);

    assert!(
        await_dispatch(boom, "quota rebuild trap").await.is_err(),
        "the triggering guest trap must fail before rebuild"
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_wasm_instantiate_quota_denial_after(denial_generation),
    )
    .await
    .expect("the poisoned runner should attempt one rebuild and hit the held quota");
    assert_eq!(
        wasm_runtime_stats().denied_instantiates,
        denied_before + 1,
        "the first rebuild attempt should account for one quota denial"
    );

    let mut recovered = spawn_dispatch(&dispatcher, PROBE, vec![], caller(881), &bridge);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut recovered)
            .await
            .is_err(),
        "queued work must stay blocked while the rebuild quota remains occupied"
    );
    assert_eq!(
        wasm_runtime_stats().denied_instantiates,
        denied_before + 1,
        "notification-driven waiting must not poll and repeatedly retry the denied rebuild"
    );

    drop(quota_guard);
    wait_entered(&mut ctl.gate_entered, 1).await;
    ctl.gate_release.add_permits(1);
    let reply = await_dispatch(recovered, "quota rebuild recovery")
        .await
        .expect("one quota release event should rebuild the store and resume queued work");
    assert_eq!(read_u32(&reply), 1, "recovery must use a fresh store");

    dispatcher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_waits_for_invocation_quota_then_initializes_both_hooks() {
    use actr_hyper::test_support::hold_wasm_invocation_quota;
    use actr_hyper::workload::{HostOperation, HostOperationResult, InvocationContext};
    use actr_protocol::{RpcEnvelope, prost::Message as _};
    use std::sync::atomic::{AtomicU64, Ordering};

    let _quota_isolation = wasm_process_quota_test_lock().lock().await;
    let limits = WasmRuntimeLimits {
        fuel_per_invocation: 5_000_000,
        max_outstanding_invocations: 1,
        ..Default::default()
    };
    let host = WasmHost::compile_with_limits(fixture_bytes(), &limits).unwrap();
    let workload = instantiate_when_quota_is_available(&host).await;
    let runner = Arc::new(workload.into_workload_runner());
    let starts = Arc::new(AtomicU64::new(0));
    let bridge: HostAbiFn = {
        let starts = starts.clone();
        Arc::new(move |operation| {
            let starts = starts.clone();
            Box::pin(async move {
                if let HostOperation::CallRaw(call) = operation
                    && call.route_key == "test/init"
                {
                    starts.fetch_add(1, Ordering::SeqCst);
                }
                HostOperationResult::Bytes(Vec::new())
            })
        })
    };
    let invocation = InvocationContext {
        self_id: ActrId::default(),
        caller_id: None,
        request_id: "test:recovery-init".into(),
    };
    runner.on_start(invocation.clone(), &bridge).await.unwrap();
    runner.on_ready(invocation.clone(), &bridge).await.unwrap();

    let envelope = |route: &str| {
        RpcEnvelope {
            route_key: route.into(),
            direction: Some(actr_protocol::Direction::Request as i32),
            ..Default::default()
        }
        .encode_to_vec()
    };
    runner
        .dispatch(&envelope("test/spin"), invocation.clone(), &bridge)
        .await
        .expect_err("fuel exhaustion must retire the first Store");

    let held = hold_wasm_invocation_quota(&limits).unwrap();
    let denied_before = wasm_runtime_stats().denied_invocations;
    let mut recovered = {
        let runner = runner.clone();
        let bridge = bridge.clone();
        let request = envelope("test/stateful");
        tokio::spawn(async move { runner.dispatch(&request, invocation, &bridge).await })
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut recovered)
            .await
            .is_err(),
        "temporary global quota pressure must leave recovery pending"
    );
    assert_eq!(wasm_runtime_stats().denied_invocations, denied_before + 1);
    assert_eq!(starts.load(Ordering::SeqCst), 1);

    drop(held);
    let reply = tokio::time::timeout(Duration::from_secs(10), recovered)
        .await
        .expect("quota release must unblock recovery")
        .unwrap()
        .expect("new Guest must complete initialization and accept the request");
    assert_eq!(read_u32(&reply), 0);
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    runner.shutdown().await;
}

// ── Facet 6b — same-key timeout seam: region stays sealed until the first ─────
//               dispatch truly leaves (direct entry-order proof)
//
// Facet 6 proves a timed-out dispatch frees its key and doesn't poison the store.
// This companion proves the *sealing* seam directly: with two SAME-key dispatches
// and the first parked past its deadline, the second must NEVER enter the region
// before the first has actually left it. We assert this on the guest's real entry
// order (its own entry channel), not on wall-clock timing — the contrapositive of
// a leak would be a second entry observed while the first still occupies the
// region.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_key_timeout_seam_seals_region_until_first_leaves() {
    let _quota_isolation = wasm_process_quota_test_lock().lock().await;
    let wl = instantiate_wasm_workload(v2_fixture_host())
        .await
        .expect("instantiate");
    // Short per-dispatch deadline so the parked first dispatch reliably times out
    // while leaving ample margin before the sealing assertion below.
    let dispatcher = Arc::new(wl.into_concurrent_dispatcher(
        probe_spec(),
        8,
        256,
        Some(Duration::from_millis(400)),
    ));
    let (bridge, mut ctl) = gate_bridge();

    // SAME caller => same conflict key => strictly serial. The first parks at the
    // gate and is never released, so it must hit its deadline; the second is
    // queued behind the held key.
    let first = spawn_dispatch(&dispatcher, PROBE, vec![], caller(7), &bridge);
    let second = spawn_dispatch(&dispatcher, PROBE, vec![], caller(7), &bridge);

    // Exactly one guest task ever enters. While the first holds the region, the
    // second CANNOT have entered — the key is held, so no second entry can be
    // buffered on the channel. This *is* the sealing property under test: the
    // timeout seam must not hand the region to a same-key sibling before the
    // first truly leaves.
    wait_entered(&mut ctl.gate_entered, 1).await;
    assert!(
        matches!(
            ctl.gate_entered.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "same-key second dispatch must NOT enter the region while the first still \
         occupies it (region sealed until the first leaves)"
    );

    // The first hits its deadline (bounded — a real hang trips the watchdog),
    // which discards its Store and frees the key. Only *after* this can the same
    // key be re-armed for the sibling on a rebuilt Store.
    let r1 = await_dispatch(first, "seam first").await;
    assert!(
        matches!(r1, Err(actr_protocol::ActrError::TimedOut)),
        "the parked same-key dispatch must resolve TimedOut, got {r1:?}"
    );

    // The second is admitted only after the first reply releases the scheduler
    // key. It may then hit its own deadline because this test deliberately never
    // releases the gate; the important property is bounded resolution with no
    // overlap on the discarded Store.
    let _second_resolved = await_dispatch(second, "seam second").await;

    dispatcher.shutdown().await;
}

// ── Facet 8 — node-integration seam: dedup write-back around a gate-on, ───────
//              interleaved wasm V2 dispatch
//
// SCOPE / HONESTY NOTE — read before extending this test.
//
// Facet 8's ideal is a *signed wasm V2 package driven through a real `Node`*:
// through `Inner::admit_incoming` (dedup `check_or_mark` → gate-on scheduler →
// interleaved runner → dedup `complete` write-back at node.rs:~1204) and the
// inbound loop, asserting the write-back and the mailbox reply-before-ack
// (node.rs:~217) hold under gate-on interleaved concurrency.
//
// That full crossing is **not achievable with the committed fixture**, for two
// structural reasons — this is a real coverage gap, not a shortcut:
//
//   1. The 0.2.0 fixture cannot complete a real node's `start()` lifecycle. The
//      node always invokes `on_start` with request_id `"lifecycle:on_start"`
//      (node.rs:~1967), and the fixture's `on_start` is deliberately hardwired
//      to return `Err` for exactly that id (it powers the on_start-abort test in
//      `package_lifecycle.rs`). So `attach(pkg).register().start()` always aborts
//      — there is no running wasm actr to drive `call` / `call_remote` against.
//   2. The probe's concurrency suspension point (`test/gate`) is a *harness
//      bridge* import, not a dispatch route. Through a real node,
//      `ctx.call_raw(self_id, "test/gate")` self-routes to `UnknownRoute`, so the
//      host-gated parking that makes deterministic same-instance overlap
//      observable cannot be reproduced across the node boundary.
//
// So this test delivers the closest achievable node-integration coverage: it
// reconstructs `admit_incoming`'s gate-on sequence using the **real production
// types** — the same `DedupState` the node writes back to (node.rs:~1204), the
// same conflict-key scheduler + interleaved wasm V2 runner the node wires when
// the gate is on (node.rs:~1262-1386, via `into_concurrent_dispatcher`) — and
// proves the dedup write-back is correct while two distinct-key dispatches truly
// interleave inside the one instance.
//
// COVERED here: dedup `check_or_mark` → interleaved gate-on dispatch → dedup
// `complete` write-back, and that a later duplicate request_id observes the
// written-back result (never re-runs the guest).
// NOT COVERED (needs the crate-private mailbox lane through a startable
// workload): `mailbox_reply_and_ack`'s reply-before-ack ordering (node.rs:~217).
// The native-workload two-node variant of that seam lives in
// `dispatch_concurrency_e2e.rs`; the wasm-package variant is blocked by (1)+(2).

/// Mirror of `Inner::admit_incoming`'s gate-on path: dedup `check_or_mark`, then
/// (on Fresh) run through the conflict-key scheduler + interleaved wasm V2
/// runner, then write the result back into the dedup state exactly as the node's
/// `finish` closure does at node.rs:~1204.
async fn admit_like(
    dispatcher: &Arc<TestConcurrentDispatcher>,
    dedup: &Arc<Mutex<TestDedupState>>,
    request_id: &str,
    route: &str,
    payload: Vec<u8>,
    caller_id: Option<ActrId>,
    bridge: &HostAbiFn,
) -> actr_protocol::ActrResult<Bytes> {
    // admit_incoming step 1 — dedup on the node-level request_id.
    match dedup.lock().await.check_or_mark(request_id) {
        TestDedupOutcome::Fresh => {}
        TestDedupOutcome::Duplicate(result) => return result,
        TestDedupOutcome::InFlight(waiter) => return waiter.wait().await,
    }
    // Step 2 — gate-on scheduler → interleaved wasm V2 runner (the exact shape
    // the node builds; distinct callers ⇒ distinct keys ⇒ eligible to interleave).
    let result = dispatcher.dispatch(route, payload, caller_id, bridge).await;
    // Step 3 — dedup write-back (node.rs:~1204's `finish` closure).
    dedup.lock().await.complete(request_id, result.clone());
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_gate_on_dedup_writeback_survives_interleave() {
    let _quota_isolation = wasm_process_quota_test_lock().lock().await;
    let wl = instantiate_wasm_workload(v2_fixture_host())
        .await
        .expect("instantiate");
    let dispatcher = Arc::new(wl.into_concurrent_dispatcher(probe_spec(), 8, 256, None));
    let (bridge, mut ctl) = gate_bridge();
    let dedup = Arc::new(Mutex::new(TestDedupState::new()));

    // Two distinct callers → distinct conflict keys → eligible to interleave
    // inside the ONE instance, each admitted through the dedup gate first.
    let ra_id = "node-req-A".to_string();
    let rb_id = "node-req-B".to_string();
    let a = {
        let (dispatcher, dedup, bridge, rid) = (
            dispatcher.clone(),
            dedup.clone(),
            bridge.clone(),
            ra_id.clone(),
        );
        tokio::spawn(async move {
            admit_like(&dispatcher, &dedup, &rid, PROBE, vec![], caller(1), &bridge).await
        })
    };
    let b = {
        let (dispatcher, dedup, bridge, rid) = (
            dispatcher.clone(),
            dedup.clone(),
            bridge.clone(),
            rb_id.clone(),
        );
        tokio::spawn(async move {
            admit_like(&dispatcher, &dedup, &rid, PROBE, vec![], caller(2), &bridge).await
        })
    };

    // Both suspended inside the one instance before either is released — proves
    // the gate-on interleave happens *underneath* the node's dedup wrapper.
    wait_entered(&mut ctl.gate_entered, 2).await;
    ctl.gate_release.add_permits(2);

    let ma = read_u32(
        &await_dispatch(a, "node A")
            .await
            .expect("node A dispatch ok"),
    );
    let mb = read_u32(
        &await_dispatch(b, "node B")
            .await
            .expect("node B dispatch ok"),
    );
    assert!(
        ma.max(mb) >= 2,
        "distinct-key dispatches must interleave inside one instance beneath the \
         dedup wrapper (MAX_SEEN>=2), got {ma} and {mb}"
    );

    // The dedup write-back (node.rs:~1204) must have stored each result: a later
    // request replaying request_id A observes the cached bytes and NEVER re-runs
    // the guest. We deliberately do NOT open a gate permit here — if the duplicate
    // wrongly reached the runner it would park at the gate forever and trip the
    // watchdog, so a prompt, correct reply is itself proof the write-back served
    // this request without a re-dispatch.
    let cached = tokio::time::timeout(
        Duration::from_secs(10),
        admit_like(
            &dispatcher,
            &dedup,
            &ra_id,
            PROBE,
            vec![],
            caller(1),
            &bridge,
        ),
    )
    .await
    .expect("duplicate request must be served from the dedup write-back, not re-dispatched")
    .expect("duplicate request must return the written-back result");
    assert_eq!(
        read_u32(&cached),
        ma,
        "a duplicate request_id must observe the written-back result of the original"
    );

    dispatcher.shutdown().await;
}

// ── V2 interleaved single-dispatch positive control ──────────────────────────

/// A V2 guest must work in BOTH modes: serial (facet 7 above) and interleaved
/// (facets 1-3 above). This is the positive control that the same 0.2.0 package
/// dispatches correctly through the interleaved runner for a lone message too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compat_v2_guest_single_dispatch_on_interleaved() {
    let _quota_isolation = wasm_process_quota_test_lock().lock().await;
    let wl = instantiate_wasm_workload(v2_fixture_host())
        .await
        .expect("instantiate v2");
    let dispatcher = Arc::new(wl.into_concurrent_dispatcher(probe_spec(), 8, 256, None));
    let (bridge, mut ctl) = gate_bridge();

    let d = spawn_dispatch(&dispatcher, PROBE, vec![], caller(1), &bridge);
    wait_entered(&mut ctl.gate_entered, 1).await;
    ctl.gate_release.add_permits(1);
    let reply = await_dispatch(d, "v2 single")
        .await
        .expect("v2 single dispatch ok");
    assert_eq!(read_u32(&reply), 1, "a lone dispatch sees MAX_SEEN==1");
}
