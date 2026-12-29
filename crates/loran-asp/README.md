# Actr Service Provider

Loran hosts ASP in the same process with a dedicated HTTPS listener. A resource pool is a Kubernetes
cluster, a Linux VM, or a macOS host. An ASP Agent enrolls over HTTPS, then uses outbound
mTLS to report capacity, claim operations, and report results. Kubernetes API
credentials stay in the Agent pod. Loran Admin authenticates ASP management
requests using its administrator session.

The release train publishes `asp-protocol` and `loran-asp` before
`loran-server` on crates.io. The `asp-agent` crate is built separately. Its
Linux x86_64 and arm64 binaries are attached to the GitHub release, and the
Kubernetes Agent image is available at
`ghcr.io/actrium/actrium/asp-agent:vX.Y.Z`. Use the same release version
for Loran and the Agent. Grant the cluster pull access if the GHCR package is
private. For clusters outside the published image's kubectl version skew,
build the image with a compatible kubectl.

## Build and stage the built-in catalog

From the Actrium workspace, build the Service Worker assets before building
`actr`. Use a Linux build environment for binaries destined for the images.

```sh
bash packages/actr-web/scripts/sync-cli-assets.sh --build
cargo build --locked --release -p loran-server --bin loran
cargo build --locked --release -p loran-asp --bins
cargo build --locked --release -p asp-agent
cargo build --locked --release -p actr-cli --bin actr --features wasm-engine,oci-engine
cargo build --locked --release -p actr-hyper --bin actr-oci-supervisor --features oci-engine
```

Build the OCI workload for the intended Linux architecture with a statically
linked libc. The OCI image layout contains just this guest executable. For
example, on an amd64 Linux builder with the musl toolchain:

```sh
cargo build --locked --release -p actr-framework --example asp_echo_oci \
  --features oci-guest --target x86_64-unknown-linux-musl
```

Stage the built-in release with a Publisher identity accepted by the target
Loran. The signing key is used only on the build host. The build script reuses
the workspace Echo Component and Actrium Echo UI, packs each matching pair,
and runs the package verifier before publishing the catalog directory.

```sh
(cd packages/keel && bun install --frozen-lockfile)
(cd examples/actrium/echo/app && bun install)
python3 crates/loran-asp/deploy/build-bundled-echo.py \
  --publisher publisher.example.test --version 1.0.0 \
  --key /private/build/echo-signing-key.json \
  --public-key /private/build/echo-public-key.json \
  --actr target/release/actr --stage target/release/asp-stage-catalog \
  --oci-guest target/x86_64-unknown-linux-musl/release/examples/asp_echo_oci \
  --oci-architecture amd64 --output crates/loran-asp/deploy/catalog
```

Before preparing a named built-in Service, publish the same signed Service
archive on the configured Loran origin with its Publisher release signer.
ASP requires a matching signed Package Profile even for an empty form.
The published catalog maps each release to immutable archive bytes. Preserve
previous releases in the catalog and image while any deployment depends on
their digests. For a WASM-only staging run, omit the OCI guest options.

## Enable ASP in Loran

Configure `[services.asp]` in `loran.toml`. Loran starts ASP and stops it on
shutdown. The separate HTTPS port terminates Agent client certificates
while the primary Loran listener continues to serve Loran Admin and Issuer.
Keep the port reachable from Agents. Restart Loran after changing this section.

```toml
[services.asp]
listen = "0.0.0.0:8443"
public_url = "https://asp.example.com:8443"
database = "/var/lib/loran/asp/asp.sqlite3"
# Omit catalog to deploy from Loran's published package catalog only.
catalog = "/etc/loran/asp/catalog"
tls_certificate = "/etc/loran/asp/server.pem"
tls_private_key = "/etc/loran/asp/server-key.pem"
agent_ca = "/etc/loran/asp/agent-ca.pem"
agent_ca_key = "/etc/loran/asp/agent-ca-key.pem"
loran_url = "https://loran.example.com"
loran_password_file = "/etc/loran/asp/loran-password"
loran_ca = "/etc/loran/asp/loran-ca.pem"
realm_signing_keys = "/etc/loran/asp/realm-signing-keys.json"
```

Provide the same trusted AFP Realm signing keys advertised by Loran, and
provide the Loran admin password for ASP's Realm API calls. The optional
`loran_ca` file adds a trust root for those calls. Keep the keys and password file private to the Loran runtime user.

Place the Linux binaries `asp-agent` and `actr` in `crates/asp-agent/deploy/dist`. Build the Workload
CLI on Linux with the features required by the image:

```sh
cargo build --locked -p actr-cli --bin actr --features wasm-engine,dynclib-engine
```

For an OCI Workload image, also enable `oci-engine` and run `actr oci doctor`
with the host configuration after bootstrapping the selected node. For the
Agent image, supply a `kubectl` compatible with the managed cluster. Use
`crates/asp-agent/deploy` as the Docker build context and select the `agent` or `workload` target.

## Enroll a resource pool

1. In Loran Admin, open **Services → ASP** and create a one-time invitation for the pool.
2. For Kubernetes, create a Secret in a dedicated managed namespace with
   `asp-ca.pem` and `invitation`. Install the Helm chart with the ASP HTTPS
   origin, this Secret, Agent and Workload images, the allowed StorageClass,
   and a ConfigMap containing an executable storage reclamation verifier.
   The verifier receives the bound volume name and PVC UID and must succeed
   only after confirming backend reclamation. The StorageClass must have
   `Delete` reclaim policy.
3. For a VM, install the systemd system units under
   [Install the VM Agent](#install-the-vm-agent).
4. Enable placement for the connected pool in Loran Admin. Keep Agent state on a persistent volume
   or directory to preserve the pool identity and operation journal.

For a macOS host, follow [Install the macOS Agent](#install-the-macos-agent).

Enrollment and renewal return `pool_id`, `certificate` and `agent_ca_pem`.
The last field contains only the public issuer of the Agent certificate.
The Agent verifies the client chain, pool identity and local key before
replacing the private enrollment record. The HTTPS root in `ca_certificate`
is configured separately and never changes through enrollment. Provision
that root through a trusted channel before sending the invitation.

For rotation, configure `agent_ca` with both public certificates and set
`agent_ca_key` to the new signing key. Restart the listener with the bundle.
Retain the old root until all active Agents have renewed and polled with
their replacement certificates. A retry with the same CSR returns the
original certificate and issuer. A privileged VM controller can confirm
a current or pending client certificate over mTLS with
`GET /v1/agent/{id}/identity`. A successful check returns HTTP 204 and
does not poll or authorize a workload.

The Agent starts renewing its client certificate 14 days before expiration.
If it has already expired, use an authenticated Loran Admin session to send
`POST /admin/api/asp-management/pools/{id}/recovery-invitations` for the existing pool ID.
Put the returned `invitation` in the Agent's configured `invitation_file` (the
`invitation` key of its Kubernetes Secret), and restart the Agent if the file or
configuration is unavailable to the running process. Redeem the invitation within
10 minutes. Preserve the existing Agent state so it can resume reporting and
processing operations for the same pool.

The signed package ceiling is 128 GiB. Allow up to six hours for a package
transfer and an hour for OCI readiness. A smaller Host quota or Service
storage allocation still limits actual downloads. Size the cache and temporary
storage for concurrent snapshots, the layout and unpacked files. Kubernetes
OCI staging uses tmpfs and cannot exceed the Pod memory, storage or Host
unpack budget. The default resource allocation cannot stage a 100 GB image.

The capacity in Agent settings is the administrator's placement budget for
that pool. The default CPU and memory budget for each newly prepared Service
is 2 vCPU and 4 GiB. The default storage budget is 2 GiB for Actor Container
and 1 GiB for other profiles. An administrator can adjust these budgets when
preparing a Service. A prepared Service reserves its pool's ASP budget until
it is removed or its deployed workload has been cleaned up. This is an ASP
accounting reservation, not a physical reservation on the host or cluster.
The example pool budgets fit one Service. Kubernetes makes the final scheduling decision. Package-specific
resource limits and runtime requirements are tracked in
[#630](https://github.com/Actrium/actrium/issues/630).

- WASM Component is available on the standard Workload image. To advertise
  Native, build the standard Workload image with an `actr` binary that enables
  `dynclib-engine`, and set `nativeEnabled=true`. Publish Native packages for
  the pool's architecture and the Workload image's host ABI. Native executes
  inside the same non-root Pod boundary as WASM, with no ServiceAccount token.
- To advertise Actor Container, set `ociConfigMap`, `ociRuntimeImage`,
  `ociNodeHostname` and `ociAppArmorProfile`. Provision the selected node for
  rootless Syd and delegated cgroup v2. The OCI image must provide
  `asp-agent`, an OCI-enabled `actr`, the Hyper supervisor, Syd, bubblewrap,
  umoci and the host policy. The ConfigMap contains `oci-host.toml` (the
  contents of `[hyper.oci]`, with the package digest supplied at launch)
  and `bootstrap.sh`. The trusted bootstrap receives the deployment JSON
  path and persistent state path as its two arguments. It must establish
  the cgroups and bounded image filesystem, then drop privileges before
  executing `asp-agent workload`. The sample in
  `crates/asp-agent/deploy/kubernetes-oci-bootstrap.sh` uses `/tmp/asp-oci/runtime` for OCI
  state, a bounded tmpfs at `/tmp/asp-oci/images`, and a cgroup parent at
  `/sys/fs/cgroup/asp-delegate`. Set those paths in the host TOML when
  using the sample. The OCI profile is advertised while its
  configured node is Ready and schedulable. For a VM, provision OCI host
  prerequisites and set `oci_template` to the corresponding TOML file.

## Install the macOS Agent

Use the macOS ARM64 Agent and `actr` binaries from the same Actrium release.
The `actr` binary must enable `wasm-engine`. The Agent runs as the local user
and manages WASM Components through the user's graphical launchd domain. Create a private
state directory with mode `0700`, copy `agent-macos.example.toml`, and set
absolute paths for the state, HTTPS trust bundle, one-time invitation and
`actr` binary. Start the Agent with `asp-agent run --config /path/to/agent.toml`.
The Agent and managed Workloads require the graphical login session to remain
available. Configure a user LaunchAgent for the Agent when automatic startup is
needed. Keep the Agent state directory, including its operation journal.
On startup, the Agent restores only deployments that match a successful
start or restart in the journal. If one Workload fails to restore, the Agent
logs its Service ID and continues restoring the others.

The capacity is an ASP scheduling budget. Every five seconds, each Workload
supervisor samples its runtime process tree's resident memory and CPU time,
and the disk usage of its runtime state. It stops the Workload when a sample
exceeds the assigned budget. If a disk scan fails, the supervisor retries
on the next sample and stops the Workload after three consecutive failures.
Sampling permits short bursts and transient overages. Process RSS can
count shared memory more than once, short-lived
processes can be missed, and disk usage excludes files outside the runtime
state. These limits are not OS-enforced quotas. Managed Workloads run as the
Agent user and share its filesystem permissions. Use this pool for trusted
Workloads. macOS Native and Actor Container profiles are not advertised.

## Measured VM storage and boot authorization

A Fresh VM heartbeat reports the Service and boot digest only while its
Broker is available. The pool retains only the matching boot digest after
checking the mTLS identity and approved Service. Busy heartbeats can still
report readiness. A new boot or certificate requires a fresh observation.
An online pool can still be waiting for its Broker. Existing Service
starts and restarts return a conflict until the matching boot is ready.
Initial preparation and independent approval remain available. An
unclaimed start from a stopped Service can be canceled during a verified
boot change. Claimed operations and unreleased GPU leases still block it.

Each Fresh VM accepts one Service, including prepared reservations.
Stop keeps the assignment. A successful deletion and confirmed GPU drain
release the slot. The Agent includes its local Service ID (or null) in the
nonce-bound mTLS boot query. The response echoes the pool, Agent key,
OS root, boot identity, local Service ID and nonce. `waiting` preserves
local state. `bound` supplies an independently approved binding. Only
`released` for that same local Service confirms deletion. If A was deleted
while offline and B is already approved, the Agent clears A first and
queries again without a local Service ID before accepting B.

The guest mounts its own data filesystem before enrollment. An injected
`VmControl` can opt into `uses_live_storage` to supply the available bytes
at enrollment and on each poll, including increases. A missing observation
reports zero. Ordinary VM configurations retain their static ceiling.
While `ready_for_tasks` is false, the Agent heartbeats without claiming work.
ASP checks the current profile, CPU, memory and storage when placing a new
Service. An existing Service retains its admitted deployment limits across
Start, Restart and boot reauthorization. Lowering the reported capacity
does not change those limits. The guest checks actual disk space locally
when downloading, importing and unpacking the approved archive.

The privileged controller reads the current Service and appraised boot via
`POST /v1/agent/{id}/boot-binding` over mTLS. The response binds the nonce,
OS root, boot identity, Agent public key, pool and Service. It contains no
disk identifiers or mount permission. A lookup never changes an approval.
The authenticated Admin route
`GET /admin/api/asp-management/pools/{id}/boot-observation` returns the
last validated query's pool, Agent SPKI, boot and root filesystem digests,
optional local Service ID and ASP observation time in Unix seconds. It
excludes the nonce. The `approved` flag compares those claims with the
current independent binding. An unapproved observation cannot make a pool
ready or authorize a download.

Supply an independently appraised `FreshBootBinding` in the `boot` field of
`DirectDeploymentApproval`. The `actrium/asp-direct-deployment/2` digest
covers the boot, release and deployment. Administrator approval can now
register the first boot or atomically retire the old boot of a drained pool.
The key, OS and Service must match. Release all GPU leases and stop the
previous placement first. A higher deployment generation is mandatory.
Legacy volume-bound pool IDs remain reserved and require fresh enrollment.
The separate `register_fresh_test_pool` and `rebind_fresh_test_pool`
operations remain available to stage an appraised host before deployment,
for example to collect the service inventory. Never use an Agent-reported
boot identifier alone as evidence of a trusted boot.

### Private object delivery on a Fresh VM

To allow a Broker-verified cache miss to request a short-lived download,
configure the ASP and provision the same dedicated delivery token on its
Console authority. Register the permitted pool on Console. The HTTPS
origin must use the canonical domain spelling without a trailing slash.

```toml
[services.asp.package_delivery]
console_origin = "https://console.example.org"
token_file = "/etc/loran/console-delivery.token"
bucket = "example-packages"
```

Use a private token file containing 32–256 printable ASCII characters, with
mode 0600 or 0640 and a trusted reader group. No object-store key belongs
on the Agent. Leaving out this section disables remote grants. A valid
local spool hit requires no Console request.

Publishing a package does not start a deployment. Select its exact SHA-256,
size and signed metadata, prepare the Service and approve the current boot
and deployment as usual. Keep the stable package reference in the signed
Profile. When a claimed Start or Restart needs the archive, the Agent calls
`POST /v1/agent/{id}/package-delivery` with its existing mTLS identity and a
fresh `DirectDeploymentQuery`. ASP checks the Agent, boot, operation and
approval before and after calling Console's `POST /api/asp/package-delivery`.
The response covers a single Beijing internal OSS object at
`/packages/sha256/<digest>.actr` with a validity of at most ten minutes.
The grant permits download initiation. The existing stream and launch
deadlines apply to the transfer and runtime.

The URL stays in memory during the operation. The signed package, stable
Profile, task journal and operation diagnostics contain no transient URL.

For an isolated Fresh ASP deployment, run `asp-delivery --store <asp-db>`
on the authority host as its trusted administrator. Keep this database and
all review files private. The commands are deliberately separate.

1. `observe <pool>` reports the mTLS observation. Verify the enrolled
   public key, pool, expected OS root and boot identity independently.
2. `bind <boot.json> <materials.json>` accepts the reviewed FreshBootBinding
   and BootMaterials with a new random challenge. The registered provisioner
   fetches only its own placement over mTLS and submits public evidence.
3. `evidence <boot.json>` returns that report for external verification.
   Check the quote and GPU signatures, replay the boot log and compare the
   measured inventory with the approved release before proceeding.
4. `prepare <boot.json> <release.json> <metadata-dir>` reserves the selected
   package. Pin the Publisher public key and complete archive hash and size
   independently. Supply manifest.toml, manifest.sig and any required
   manifest.lock.toml. Create the managed application using the returned
   service ID and its stable measured RPC selection.
5. `approve <approval.json> <metadata-dir>` verifies the assignment and the
   observed launcher and inventory against the reviewed approval. Only then
   can the Agent request an object for its claimed operation.
After a successful Broker acknowledgement, the Agent reports the acquisition
source (`spool` or `oss-cn-beijing-internal`), byte count and digest alongside
the ordinary completion message. Archive validation, runtime admission and
the GPU lease remain mandatory.

## Install the VM Agent

Use a Linux host with systemd (including `LoadCredential=` and `systemctl
clean`) and sudo. Install the units, account definitions and lifecycle helper
from `crates/asp-agent/deploy/systemd` as root. Run these commands from
`crates/asp-agent`:

```sh
install -d -m 0755 /etc/sysusers.d
install -m 0644 deploy/systemd/asp.sysusers /etc/sysusers.d/asp.conf
systemd-sysusers /etc/sysusers.d/asp.conf
install -d -m 0755 /usr/local/libexec
install -m 0755 deploy/systemd/asp-workload-control /usr/local/libexec/asp-vm-workload-control
install -m 0644 deploy/systemd/asp-*.service /etc/systemd/system/
visudo -cf deploy/systemd/asp-workload.sudoers
install -m 0440 deploy/systemd/asp-workload.sudoers /etc/sudoers.d/asp-workload
install -d -o root -g asp-agent -m 0750 /etc/asp
install -o root -g asp-agent -m 0640 deploy/agent-vm.example.toml /etc/asp/agent.toml
systemctl daemon-reload
```

Set the ASP URL in `/etc/asp/agent.toml` and provision the CA and invitation
files named in it. Keep the invitation readable only by root and the Agent.
Install `asp-agent` and `actr` in `/usr/local/bin` as root, then enable and
start `asp-agent.service` with the system service manager.

The Agent runs as `asp-agent` and stores its enrollment and mTLS private key
in `/var/lib/asp-agent` with mode 0700. Each Workload runs as `asp-service`
with its own state directory in `/var/lib/asp-workloads`. Systemd passes
only the deployment document and the credentials for that Service to its
unit. The privileged helper takes a Service UUID and a fixed lifecycle
command. It starts or stops that Workload unit or starts its fixed cleanup
unit to reclaim state after a stop. The Agent and Workload accounts should
have separate groups. All Workloads on the VM share the `asp-service`
account, so use this pool only for Services trusted to run alongside one
another.

A Component can request a fuel budget in its signed Package manifest. The Host
caps the request at 100,000,000 by default. To raise the ceiling for a single VM
Workload, add a drop-in to `asp-workload@<service-id>.service`.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/asp-agent workload --deployment %d/deployment.json --state /var/lib/asp-workloads/%i --systemd-notify --wasm-max-fuel-per-invocation 1000000000
```

Reload systemd and restart that Workload to apply the change. Workloads without
a signed request use the smaller of the default budget and the configured
ceiling. Use `--wasm-fuel-per-invocation` in place of the ceiling flag to set
a fixed budget. Hyper logs when it caps or replaces a Package request. Size
the pool for the ceilings and fixed budgets you grant to concurrent Workloads.

For example, on a development VM, use
`--wasm-fuel-per-invocation 10000000000 --wasm-fuel-yield-interval 1000000`
on the Workload command. The first option sets a total budget of 10 billion
fuel per guest entry. The second schedules cooperative yields at one million
fuel. A yield keeps the same Store and does not extend its deadline or grant
extra budget. The yield interval also works with a signed Package budget and
a Host ceiling. The default total budget is 100,000,000 fuel and the default
cooperative yield interval is 1,000,000 fuel.

When replacing the earlier user units, stop and disable those units first.
To retain an enrolled pool, move its Agent key, enrollment and journal to
the new private Agent directory. Move each retained Service's runtime state
to its corresponding Workload directory and keep the deployment document
and credential inputs in the private Agent tree. Set ownership on each
directory for its new account before starting the system units. Rebuild
the per-Service deployment inputs from ASP on the first managed start.
An OCI host template must provision its runtime and image storage for
the `asp-service` account.

## Use an actr publisher

In **Publishers**, add a name and HTTPS origin.
ASP verifies the origin's signed Publisher Profile and accepts its
identity through the Loran Publisher Registry. On first registration, the
HTTPS domain and verified profile establish the initial trust pins. Later
updates must follow the accepted rotation chain. The origin serves the public
inventory at `/actr/publisher/v1/packages` and signed archives at
`/actr/publisher/v1/packages/{sha256}`.

Each Service needs a [signed Package Profile](../../docs/architecture/workload-package-profile.md)
at the inventory's `profile_href`. Older releases without a profile are
download-only until their Publisher republishes them with the release key.

Choose the Publisher under **Prepare Service** and select a published digest.
Preview verifies the signed fields without fetching the archive or requiring
a local Loran Package Store. At Prepare, ASP compares those fields with the
verified manifest and privacy contract before accepting any configuration.
ASP checks the archive size, SHA-256, manifest identity, profile, and signature
before publishing the verified copy in its cache. The signing key is resolved
from the Publisher Registry for the release's Publisher and key ID. The
Publisher Profile is refreshed under the existing pins before preparing a
release. Prepare does not require a Front or a Realm Profile.

When `/admin/api/capabilities` advertises `managed_application_inline_publishers`,
clients can pass the UUID from `/admin/api/asp-management/publishers` as
`publisher_id` on each entry in `services` for inline application creation.
Use the same UUID on the package-profile query and, for separate preparation,
in the request to `/admin/api/services/asp/prepared`. Omit it for an AFP-local
release. Each service can use a different source. ASP downloads from the
registered origin, verifies the digest and identity, then reserves the entire
group together. An unavailable source fails the request. Retries must keep
the original source IDs.

## Deploy and verify

In Loran Admin, open **Services → ASP** and click **Prepare Service** for
each Service in the application template. Choose a supported online pool and
resource budget for each Service. Preparation verifies and caches the release
and reserves that pool's ASP budget. In **Applications**, choose **Create app**,
select the template and match each Service package to a
prepared Service. Each Service runs in its own selected pool; multiple Services
may use different pools. Both join policies support multiple Services, including pool-local confidential releases.

When `/admin/api/capabilities` advertises `managed_application_open_join`,
Console sends `open: true`, `owner_device_public_key` and `owner_device_signature`.
The signature is standard Base64 of the Ed25519 signature over the UTF-8
bytes of `actr.open-owner/v1\n{realm}\n{template_id}` with LF separators.
The Realm includes the operation UUID and provider domain. Retries with
resolved Service IDs carry the same proof. The AFP verifies it before
reservation and registers the Owner device in the Realm creation transaction,
before publishing the first Profile. Canceling deployment preserves this Owner.

Omitting `open` on inline creation keeps the invitation-based Owner claim.
In both modes the Owner separately signs the frozen deployment plan. For
Open Join, the Owner submits an empty `service_invites` map. Services use Open Join
against the signed App Profile. Visitors can join as Viewers using the
application address without an invitation.

Creating an Application atomically claims the selected prepared Services
before publishing the Realm, without reserving their budgets a second time.
A preliminary claim can expire after 30 minutes; expiration and cancellation
return the Services to the prepared state while retaining their pool budgets.
Once Loran has saved the deployment intent, ASP binds the prepared Services to
its operation ID before Loran publishes the Realm. The binding survives restarts.
Before queuing, the Application page offers **Cancel deployment** to release
the Application's claim without removing the prepared Services.
The cancel API also accepts the operation ID for an attempt that has yet to
publish a Realm.

The Application page distinguishes a successful deployment from its current
readiness. Agent observations expire after 60 seconds. Workloads created
before revision-tagged readiness report unknown status until an ASP restart
applies the current workload configuration.

If a required dependency fails, the Application shows which
Service is blocking deployment. Retrying that dependency lets its
downstream Services resume when it reports ready again. Canceling a
deployment before its Agent claims it releases the reservation immediately.
Once claimed, cancellation keeps the reservation until the Agent confirms
cleanup.

Loran creates the Realm and persists its signed Realm Profile before sending
the deployment to ASP over HTTPS with a stable operation ID. ASP verifies
the Profile and reserves the selected Services together. It starts each
Service after its declared dependencies report their Actr IDs. The Agent
receives the signed Profile through its mTLS poll response and reads the
Realm, Issuer, and signaling endpoint from it. Invite-only Service
credentials travel in a separate field.

The Agent starts the selected Service package. Actrium loads the Front
identified by the Profile. For newly created managed Applications, each
Service's runtime ACL allows same-Realm peers at both ends of every direct
dependency edge. Managed WASM and OCI Services use their signed egress
contracts and the assigned dependency Actr IDs to constrain outbound business
calls.

### Prepositioned OCI archives on ordinary VM pools

Deploy the updated ASP Agent and workload binary on each participating VM
before enabling the Loran UI. Use the standard systemd VM backend with an
OCI host template, an enabled online pool and a configured AFP Publisher
signing key. Use the separate operator approval flow below for confidential
workloads with a protected launcher.

1. Place the complete OCI archive signed by the AFP's current Publisher key
   under `/data/actr/packages/`. Keep the directory and its parents under
   operator control. Grant the Agent and workload accounts read access only.
   Use a single regular file such as `qwen3-32b.actr`. Symlinks, hard links,
   directories and absolute filenames are rejected.
2. In Loran Admin open **Actr Publisher → Register local package**. Choose the VM pool,
   enter the filename and select **Verify file**. The Agent checks the archive
   using its enrolled connection and returns the signed manifest, signature,
   required contract metadata, size and SHA-256. The image and model stay on
   the VM. One inspection per pool is retained for up to an hour. Starting
   another inspection on that pool replaces the pending one.
3. Check the displayed type and digest against the intended release before
   selecting **Confirm registration**. Loran verifies the metadata, signs the Package
   Profile and records the binding. Repeat for other pools that hold that
   archive. Keep the filename stable for each registered digest.
4. Select the local Service in a managed application template. The HTTPS
   reference `/actr/pool-packages/{sha256}` identifies a version. No route
   serves the archive. Console receives the signed profile and pool IDs
   through managed inventory. The filename travels only in the private
   inspection and deployment flows.

Each start copies the source through a pinned file descriptor to private
workload storage, verifies that snapshot and uses it for launch. Allow space
for the source, the private copy, temporary verification and OCI unpacking.
The VM's package size limit and the workload storage budget must both cover
the archive. A missing or altered source fails startup even when a previous
copy exists. Restore the original signed file before retrying. To roll out a
different digest, stage a separate file and update the template.

### Operator-approved confidential releases

A pool-local confidential Service can be prepared without a Front archive or
model download on the ASP host. The protected management router accepts an
operator-signed local release, its publisher-signed manifest and detached
manifest signature. If that manifest declares dependencies, the request also
carries `manifest_lock`, the exact UTF-8 contents of its signed
`manifest.lock.toml`. ASP verifies its path, role, size and digest against the
manifest, persists the authenticated metadata, and checks every selected direct
dependency against the signed lock. Any submitted lock must be declared and
hashed by the manifest, including an empty lock for a package without dependencies.

A local release identifies the target package reference, Service ID, pool and
resources. The release audience must match the configured ASP public URL's
domain; it is independent of the Realm provider domain. A public URL without a
domain cannot authenticate a local release. Preparing it does not start the
Service or authorize an application. The managed application must supply an active signed Realm Profile (invite-only or open)
that selects the same target; that target can be a non-primary Service. Each
protected Service needs its own approval. The worker must still verify the
complete archive, its Privacy Contract and dependency contents before launch;
a detached manifest or a cache entry is not an authorization to run. The
application's Front runs separately and is not fetched or launched by the
local Service preparation path.

For an already deployed, operator-approved pool-local Service, the management
API accepts `PUT /services/{id}/desired-state` with a body containing `state`
(`running` or `stopped`) and a nonzero UUID `request_id`. ASP keeps the
original signed pool and resource allocation and queues the usual Agent
Start or Stop task. The first desired-state request dedicates the pool to
that Service. Existing other placements prevent dedication, and other
Services cannot subsequently be placed or started on that pool. Repeated
requests for the same in-flight or satisfied state return the existing
operation. The response separates the requested state from observed health
and readiness. A new running request restarts an explicitly unhealthy
instance. Stale health reports are unknown and do not trigger a restart.
A stop supersedes a queued or claimed start. The higher revision fences
late reports and the current-authority endpoint denies the draining workload. A failed
operation can be retried with a new request ID. A signed approval must still
be current to start the Service, and a revoked approval can still be used
to identify and stop the original placement.

Pool-local packages use the verified release metadata and are verified again
by the Agent on the target pool, including on a cache hit. ASP does not need
to stage an archive solely to derive HTTP grants for these deployments.

For managed WASM and OCI Services, ASP derives network grants at launch from
the signed Privacy Contract and validated workload parameters. These cover
fixed public HTTPS GETs, bound HTTP(S) terminals and HTTPS event streams.
The Agent checks the grants against the verified archive and writes them to
`[hyper.egress]` in the instance's `actr.toml`. The standalone
`--managed-egress-file` option was removed. Upgrade the CLI and Agent together.

The OCI instance also receives the matching network capabilities and URLs in
`[hyper.oci]`. The Host template stays unchanged. The previous ASP terminal
allowlists do not restrict these automatically derived grants. The Host still
checks the signed scope and enforces public network and response size limits.
For streaming credentials see [HTTPS streams](../../docs/architecture/wasm-https-streams.md).

Once the Service is running and its deployment matches the current Realm
Profile, use **Open in Actrium** on the application page. For an invite-only
Realm with no active Owner, retrieve the initial invitation from the same page.

Prepare one built-in release in Loran Admin with an enabled resource pool,
then initialize it with the desired Realm membership policy.
Open the reported explicit `actr://` address in Actrium. In invite-only mode,
redeem the initial Owner invitation shown by ASP. The managed Service uses a
separate, package-scoped Realm client key. Send an Echo message through the
Front in Actrium.

Record the selected pool, Realm, Actr ID and echoed message. Stop and restart
the instance to verify the same identity and retained state.

To release the budget, open **Services → ASP → Managed actrs**, select
**Destroy actr** on the deployment row and verify the application and actr
before confirming. The ASP Agent removes the workload and its dedicated data.
Cleanup waits for an offline Agent to reconnect. Dependent actrs may
stop working. Destroying the last actr also retires its application. Check
**Resource pools** for the returned budget after cleanup.

The managed Issuer endpoint replays the same signed registration body with a
fresh Realm proof to recover the same Actr ID. Use the Actrium CLI built with
this workspace so managed workloads use this endpoint. The regular
registration endpoint continues to allocate new Actr identities.

### Dedicated Service authority

Mount the independent administrator-managed version store read-only at
`/var/lib/nahwa-verifier/authority/<service UUID>/` for the embedded ASP and
Compute Verifier. The control host owns these files outside the rollback
domain of the Guest, ASP database and deployment. Replacing a database or
Guest cannot authorize a previous document. Never restore the version store
from those snapshots. Use Nahwa's `scripts/authorization_admin.py` to update
the records under an exclusive lock.

The per-Service `authority.json` contains the exact `pool` and `service`
UUIDs, plus `storage`, `workload`, `release` and `deployment` pins. Each
pin has a positive `generation` below 2^53, a lowercase SHA-256 in `sha256`
and an `active` or `revoked` state. Grant digests cover signed envelopes.
Release and deployment digests cover their canonical signing inputs under
`actrium/asp-local-release/5` and `actrium/compute-deployment/4`. The
independent baseline uses a separate `baseline.json` pin. Revoke by marking
the selected pin revoked. Reinstatement requires a greater generation.
Static dates never extend runtime tickets or GPU leases.

Upload signed deliveries using authenticated `PUT /pools/{id}/authorizations`.
Same-host Verifiers check live authorization currency via `Store::open_read_only`
and `Store::current_authority_digest` (missing state, denial or a timeout blocks
admission). The stopped Service can rotate hardware policy and issuance under the
original operator, package and allocation using a newer signed release after GPU
drain.

### Independent version witness

Provision the Service UUID directory in both
`/var/lib/nahwa-verifier/authority` and `/var/lib/nahwa-verifier/floors`.
The administrator must place these directories on distinct persistent devices
in independent recovery domains. Bind both read-only into the ASP and Verifier
with root ownership, search permission on parent directories and readable
records. The publication tool locks the witness and advances it first.
A mismatch, missing record, shared device or interrupted update denies access.
After an interrupted rotation, rerun the same approved update. Never initialize
from a Guest or an ASP database. A simultaneous rollback of both devices is
outside the trust model and requires independent recovery evidence.
