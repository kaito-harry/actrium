//! Local enforcement for authenticated, encrypted calls into a supervised Guest.
//! Only the trusted controller installs verified grants. The Guest authenticates
//! the AEAD frame and replay window before handing plaintext to the workload.
use actr_protocol::{
    Acl, ActrError, ActrId, ActrResult, Direction, RpcEnvelope,
    acl_rule::{Permission, SourceRealm},
    verifier::now_ms,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

/// Restrict incoming RPCs to one canonical type within the service Realm.
pub fn exact_acl(acl: Option<&Acl>, realm: &str, peer_type: &str) -> bool {
    let Some([rule]) = acl.map(|acl| acl.rules.as_slice()) else {
        return false;
    };
    rule.permission == Permission::Allow as i32
        && rule.from_type.validate().is_ok()
        && !peer_type.contains('*')
        && rule.from_type.to_string_repr() == peer_type
        && actr_protocol::uri::parse_realm_name(realm).is_ok()
        && matches!(&rule.source_realm,Some(SourceRealm::Realm(name)) if name==realm)
}

type Channel = [u8; 32];
type Id = [u8; 16];
const MAX_LIVE: usize = 16;
// Never recycle an expired transcript or grant in the same service process.
const MAX_HISTORY: usize = 65536;
const HEADER: usize = 56;
struct Lease {
    id: Id,
    until: u64,
    caller: Option<ActrId>,
}
#[derive(Default)]
struct State {
    live: BTreeMap<Channel, Lease>,
    opened: BTreeSet<Channel>,
    issued: BTreeSet<Id>,
}
#[derive(Default)]
pub struct SessionGate(Mutex<State>);

pub(super) fn denied() -> ActrError {
    ActrError::PermissionDenied("no live authorization for this RPC".into())
}

impl SessionGate {
    /// Install or renew only after the parent admission and signed session
    /// proof have been verified for this service, instance and channel.
    pub fn grant(
        &self,
        channel: Channel,
        id: Id,
        previous: Option<Id>,
        expires_ms: u64,
    ) -> ActrResult<()> {
        let mut s = self.0.lock().map_err(|_| denied())?;
        let now = now_ms();
        s.live.retain(|_, v| v.until > now);
        if channel == [0; 32]
            || id == [0; 16]
            || expires_ms <= now
            || s.issued.contains(&id)
            || s.issued.len() >= MAX_HISTORY
        {
            return Err(denied());
        }
        match (s.live.get_mut(&channel), previous) {
            (Some(v), Some(old)) if v.id == old && expires_ms > v.until => {
                v.id = id;
                v.until = expires_ms;
            }
            (None, None) => {
                if s.live.len() >= MAX_LIVE || !s.opened.insert(channel) {
                    return Err(denied());
                }
                s.live.insert(
                    channel,
                    Lease {
                        id,
                        until: expires_ms,
                        caller: None,
                    },
                );
            }
            _ => return Err(denied()),
        }
        s.issued.insert(id);
        Ok(())
    }

    pub fn revoke(&self, channel: Channel, id: Id) -> ActrResult<()> {
        let mut s = self.0.lock().map_err(|_| denied())?;
        if s.live.get(&channel).is_none_or(|v| v.id != id) {
            return Err(denied());
        }
        s.live.remove(&channel);
        Ok(())
    }

    pub(super) fn begin(&self, env: &RpcEnvelope, caller: &ActrId) -> ActrResult<[u8; HEADER]> {
        let data = env.payload.as_deref().ok_or_else(denied)?;
        if data.len() < HEADER + 16
            || env.direction != Some(Direction::Request as i32)
            || env.error.is_some()
            || env.timeout_ms <= 0
            || env.request_id.is_empty()
            || env.route_key.is_empty()
            || data[32..40] == [0; 8]
            || data[40..56] == [0; 16]
        {
            return Err(denied());
        }
        let header: [u8; HEADER] = data[..HEADER].try_into().map_err(|_| denied())?;
        self.authorize(&header, caller, false)?;
        Ok(header)
    }

    pub(super) fn finish(
        &self,
        header: &[u8; HEADER],
        caller: &ActrId,
        reply: &[u8],
    ) -> ActrResult<()> {
        if reply.len() < HEADER + 16 || !reply.starts_with(header) {
            return Err(denied());
        }
        // A malformed request cannot reserve somebody else's channel. Pin
        // the caller only after a serialized, authenticated Guest exchange.
        self.authorize(header, caller, true)
    }

    fn authorize(&self, header: &[u8; HEADER], caller: &ActrId, bind: bool) -> ActrResult<()> {
        let channel: Channel = header[..32].try_into().map_err(|_| denied())?;
        let mut s = self.0.lock().map_err(|_| denied())?;
        let v = s.live.get_mut(&channel).ok_or_else(denied)?;
        if v.until <= now_ms() || v.caller.as_ref().is_some_and(|bound| bound != caller) {
            return Err(denied());
        }
        if bind {
            v.caller.get_or_insert_with(|| caller.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_allow_rule_for_the_exact_caller_type_and_realm_is_valid() {
        let name = "example.test/client@1.0.0";
        let realm = "service@example.test";
        let mut acl = Acl {
            rules: vec![actr_protocol::AclRule {
                permission: Permission::Allow as i32,
                from_type: actr_protocol::ActrType::from_string_repr(name).unwrap(),
                source_realm: Some(SourceRealm::Realm(realm.into())),
            }],
        };
        assert!(exact_acl(Some(&acl), realm, name));
        assert!(!exact_acl(Some(&acl), realm, "example.test/client@2.0.0"));
        assert!(!exact_acl(Some(&acl), "other@example.test", name));
        assert!(!exact_acl(None, realm, name));
        acl.rules.push(acl.rules[0].clone());
        assert!(!exact_acl(Some(&acl), realm, name));
        acl.rules.pop();
        acl.rules[0].source_realm = Some(SourceRealm::AnyRealm(true));
        assert!(!exact_acl(Some(&acl), realm, name));
    }

    #[test]
    fn entry_and_reply_require_the_same_live_authority() {
        let gate = SessionGate::default();
        let caller = ActrId::from_string_repr("2.service@example.test").unwrap();
        let other = ActrId::from_string_repr("3.service@example.test").unwrap();
        let now = now_ms();
        let frame = vec![1; 72];
        let env = RpcEnvelope {
            request_id: "rid".into(),
            route_key: "example.Service.Run".into(),
            direction: Some(Direction::Request as i32),
            timeout_ms: 1000,
            payload: Some(frame.clone().into()),
            ..Default::default()
        };
        assert!(gate.begin(&env, &caller).is_err());
        assert!(gate.grant([1; 32], [1; 16], None, now).is_err());
        gate.grant([1; 32], [1; 16], None, now + 30000).unwrap();
        let h = gate.begin(&env, &caller).unwrap();
        assert!(gate.finish(&h, &caller, &[9; 72]).is_err());
        gate.finish(&h, &caller, &frame).unwrap();
        assert!(gate.begin(&env, &other).is_err());
        assert!(
            gate.grant([1; 32], [2; 16], Some([9; 16]), now + 40000)
                .is_err()
        );
        gate.grant([1; 32], [2; 16], Some([1; 16]), now + 40000)
            .unwrap();
        assert!(
            gate.grant([1; 32], [1; 16], Some([2; 16]), now + 50000)
                .is_err()
        );
        assert!(gate.begin(&env, &other).is_err());
        assert!(gate.revoke([1; 32], [1; 16]).is_err());
        gate.revoke([1; 32], [2; 16]).unwrap();
        assert!(gate.finish(&h, &caller, &frame).is_err());
        assert!(gate.grant([1; 32], [3; 16], None, now + 50000).is_err());
    }
}
