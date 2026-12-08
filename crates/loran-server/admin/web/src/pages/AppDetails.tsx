import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  api,
  type ActionResult,
  type AdminCapabilities,
  type AppProfile,
  type AspManagedService,
  type AspInventory,
  type ManagementClient,
  type MemberAction,
  type AppInfo,
  type AppMembersResponse,
} from "../lib/api";
import { aspServiceStatus } from "../lib/asp-services";
import { copyText, operationId } from "../lib/utils";
import { appAccessStatus } from "../components/apps/AppTable";
import { SignedAppRequest } from "../components/apps/SignedAppRequest";
import { AppProfileEditor } from "../components/apps/AppProfileEditor";
import { AppPackages } from "../components/apps/AppPackages";
import { OwnerInviteModal } from "../components/apps/OwnerInviteModal";
import { EditAppAdmission } from "../components/apps/AppAdmission";
import { ConfirmModal } from "../components/ui/ConfirmModal";
import { managementButton, managementCard } from "../components/ui/ManagementControls";
import { ServicePageLayout } from "../components/layout/ServicePageLayout";

const section = managementCard + " space-y-3 p-5";
const button = managementButton.secondary;
const field = "min-w-0 max-w-full rounded-lg border border-gray-300 px-3 py-2 text-sm";
interface Details {
  app: AppInfo;
  profile: AppProfile | null;
  members: AppMembersResponse;
  device: ManagementClient | null;
  capabilities: AdminCapabilities;
}
type InviteAction = Extract<MemberAction, { action: "invite_member" | "invite_owner_device" }>;
type PendingInvite = { requestId: string; action?: InviteAction };

function readPendingInvite(key: string): PendingInvite | null {
  const saved = sessionStorage.getItem(key);
  if (!saved) return null;
  // Older Admin builds stored only the request ID.
  if (!saved.startsWith("{")) return { requestId: saved };
  try {
    const request = JSON.parse(saved) as PendingInvite;
    return typeof request.requestId === "string" ? request : null;
  } catch {
    return null;
  }
}

interface Confirmation {
  label: string;
  message: string;
  execute: () => Promise<void>;
}

export function AppDetails() {
  const { appId = "" } = useParams();
  return <DetailsPage key={appId} id={appId} />;
}

function DetailsPage({ id }: { id: string }) {
  const [data, setData] = useState<Details | null>(null);
  const [managedServices, setManagedServices] = useState<AspManagedService[]>([]);
  const [pendingDeployment, setPendingDeployment] = useState<AspInventory["pending_applications"][number]>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [code, setCode] = useState("");
  const [purpose, setPurpose] = useState<"viewer" | "editor" | "owner_device">("viewer");
  const [days, setDays] = useState(1);
  const [issued, setIssued] = useState<ActionResult | null>(null);
  const [ownerCode, setOwnerCode] = useState<ActionResult | null>(null);
  const [confirm, setConfirm] = useState<Confirmation | null>(null);
  const [editingAdmission, setEditingAdmission] = useState(false);
  const [editingPackages, setEditingPackages] = useState(false);
  const receiptKey = "loran-admin:invite:" + id;
  const [pendingInvite, setPendingInvite] = useState(() => readPendingInvite(receiptKey));
  const refresh = useCallback(async () => {
    const [{ app }, profile, members, device, capabilities] = await Promise.all([
      api.getApp(id),
      api.appProfile(id),
      api.listAppMembers(id),
      api.managementClient(id).catch(() => null),
      api.getCapabilities(),
    ]);
    if (!app) throw Error("App not found");
    setData({ app, profile: profile.profile, members, device, capabilities });
  }, [id]);
  useEffect(() => {
    void refresh().catch((e) => setError(e.message));
  }, [refresh]);
  useEffect(() => {
    const controller = new AbortController();
    const load = () => void api.getAspInventory(controller.signal).then(
      (inventory) => {
        if (!controller.signal.aborted) {
          setManagedServices(inventory.services.filter((service) => service.realm === id));
          setPendingDeployment(inventory.pending_applications.find((application) => application.realm === id));
        }
      },
      () => {
        if (!controller.signal.aborted) {
          setManagedServices([]);
          setPendingDeployment(undefined);
        }
      },
    );
    load();
    const timer = window.setInterval(load, 10_000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [id]);
  useEffect(() => {
    if (!issued?.invite) return;
    const timer = setTimeout(() => setIssued(null), 120_000);
    return () => clearTimeout(timer);
  }, [issued]);
  async function run(job: () => Promise<void>) {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError("");
    try {
      await job();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Operation failed");
    } finally {
      try {
        await refresh();
      } catch (e) {
        setError(e instanceof Error ? e.message : "Refresh failed");
      }
      busyRef.current = false;
      setBusy(false);
    }
  }
  async function memberAction(action: MemberAction) {
    const key = operationId();
    const issuing = action.action === "invite_member" || action.action === "invite_owner_device";
    if (issuing) {
      if (pendingInvite) return;
      const pending = { requestId: key, action };
      sessionStorage.setItem(receiptKey, JSON.stringify(pending));
      setPendingInvite(pending);
      setIssued(null);
    }
    const result = await api.memberAction(id, key, action);
    if (issuing) setIssued(result);
  }
  async function finishInvite() {
    if (pendingInvite) await api.dismissInvitation(id, pendingInvite.requestId);
    setIssued(null);
    sessionStorage.removeItem(receiptKey);
    setPendingInvite(null);
  }
  function ask(label: string, message: string, execute: () => Promise<void>) {
    setConfirm({ label, message, execute });
  }
  const writable = data?.capabilities.realm_writes_enabled && !busy;
  const active = data?.app.enabled && data?.app.status === "active";
  const device = data?.device;
  const manage = Boolean(writable && active && device?.connected);
  const ownDomain = data && id.split("@")[1] === data.capabilities.provider_id;
  const canManageLifecycle = Boolean(data && (ownDomain || data.profile === null));
  const profile = data?.profile;
  const primary = profile?.packages?.[profile.primary_package ?? ""];
  const managedService = managedServices.find((service) => service.service_type === primary?.type)
    ?? managedServices[0];
  const selectedServices = Object.entries(profile?.packages ?? {}).filter(([ref]) => ref !== profile?.front_package);
  const matchesDeployment = Boolean(profile && selectedServices.length && selectedServices.every(([, pkg]) =>
    managedServices.some((service) => service.profile_sequence === profile.sequence
      && service.service_type === pkg.type && service.service_digest === pkg.sha256)));
  const canOpenManaged = active && matchesDeployment && managedServices.every((service) =>
    service.state === "running" && service.pool_online && service.health === "ready" && service.actr_id);
  function cancelService(service: AspManagedService) {
    const affected = new Set([service.id]);
    let previousSize = 0;
    while (previousSize !== affected.size) {
      previousSize = affected.size;
      for (const other of managedServices) {
        if (other.dependency_service_ids.some((id) => affected.has(id))) affected.add(other.id);
      }
    }
    const dependents = managedServices.filter((other) => other.id !== service.id && affected.has(other.id));
    const impact = dependents.length
      ? ` Dependent Services may be blocked: ${dependents.map((item) => item.name).join(", ")}.`
      : "";
    const requestId = operationId();
    ask("Cancel Service deployment", `Cancel deployment of ${service.name} and remove any Workload resources and data it created.${impact}`, async () => {
      await api.updateAspServiceDeployment(service.id, "cancel", requestId);
    });
  }

  const [realmId, provider] = id.split("@");
  const actrUri = "actr://" + provider + "/" + encodeURIComponent(realmId);
  return (
    <ServicePageLayout
      title={data?.profile?.app.display_name || data?.app.display_name || id}
      description={
        <span>
          App ID <code>{id}</code>
        </span>
      }
      headerActions={
        <Link className="text-sm text-blue-700" to="/admin/apps">
          All applications
        </Link>
      }
    >
      {error && (
        <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">
          {error}
        </p>
      )}
      {!data ? (
        <p>{error ? "App details unavailable." : "Loading app…"}</p>
      ) : (
        <>
          <section className={section}>
            <h2 className="font-semibold">Application</h2>
            <p className="text-sm">
              App URI · <code>{actrUri}</code>
            </p>
            <p className="text-sm">Access · {appAccessStatus(data.app)}</p>
            {data.capabilities.superv_managed && <p>superv manages changes on this node.</p>}
            {data.app.status !== "retired" && (
              <button
                className={button}
                disabled={!writable}
                onClick={() =>
                  void run(async () => {
                    await api.updateApp(id, { enabled: !data.app.enabled });
                  })
                }
              >
                {data.app.enabled ? "Pause app access" : "Enable app access"}
              </button>
            )}
          </section>
          {!managedService && pendingDeployment && (
            <section className={section} aria-labelledby="app-managed-service">
              <h2 id="app-managed-service" className="font-semibold">Managed Services</h2>
              <p className="text-sm" role="status">
                {pendingDeployment.canceled ? "Deployment canceled."
                  : pendingDeployment.retryable ? "App created. Waiting to queue deployment."
                  : "App created. Deployment blocked."}
              </p>
              {pendingDeployment.detail && <p className="text-sm text-gray-600">{pendingDeployment.detail}</p>}
              {data.capabilities.realm_writes_enabled && !pendingDeployment.canceled && (
                <button
                  className={button}
                  disabled={busy}
                  onClick={() => ask("Cancel deployment", "Release the reserved Services and capacity. The Application stays available in Loran.", async () => {
                    await api.cancelAspApplicationDeployment(pendingDeployment.operation_id);
                    setPendingDeployment({ ...pendingDeployment, canceled: true, retryable: false, detail: null });
                  })}
                >
                  Cancel deployment
                </button>
              )}
            </section>
          )}
          {managedService && (
            <section className={section} aria-labelledby="app-managed-service">
              <h2 id="app-managed-service" className="font-semibold">Managed Services</h2>
              <p className="text-sm">App created</p>
              <p className="text-sm">{canOpenManaged ? "Service ready" : managedServices.some((service) => service.state === "pending") ? "Deployment queued" : "Deployment status"}</p>
              <ul className="space-y-2 text-sm">
                {managedServices.map((service) => (
                  <li key={service.id}>
                    <div>{service.name} · {aspServiceStatus(service)}</div>
                    {service.health_reason && <div className="text-gray-600">{service.health_reason}</div>}
                    {service.detail && service.state !== "running" && <div className="text-gray-600">{service.detail}</div>}
                    {data.capabilities.realm_writes_enabled && service.application_managed && service.state === "failed" && (
                      <button className={button} disabled={busy} onClick={() => void run(async () => {
                        await api.updateAspServiceDeployment(service.id, "retry", operationId());
                      })}>
                        Retry Service
                      </button>
                    )}
                    {data.capabilities.realm_writes_enabled && service.application_managed && service.pool_online
                      && service.state === "running" && service.health === "not_ready" && (
                        <button className={button} disabled={busy} onClick={() => void run(async () => {
                          await api.updateAspServiceDeployment(service.id, "restart", operationId());
                        })}>
                          Restart Service
                        </button>
                    )}
                    {data.capabilities.realm_writes_enabled && service.application_managed && !service.actr_id
                      && ["pending", "blocked", "failed", "cancel_failed"].includes(service.state) && (
                        <button className={button} disabled={busy} onClick={() => cancelService(service)}>
                          Cancel Service deployment
                        </button>
                    )}
                    <code>{service.actr_id ?? service.service_type}</code>
                  </li>
                ))}
              </ul>
              {canOpenManaged ? (
                <div className="flex flex-wrap gap-2">
                  <a href={actrUri} className={managementButton.primary}>Open in Actrium</a>
                  {data.capabilities.realm_writes_enabled
                    && data.app.policy.membership === "invite-only"
                    && !data.members.members.some((member) => member.role === "owner" && member.status === "active")
                    && (
                      <button
                        className={button}
                        disabled={busy}
                        onClick={() => void run(async () => {
                          setOwnerCode(await api.aspOwnerInvite(managedService.id));
                        })}
                      >
                        Show initial Owner invitation
                      </button>
                    )}
                </div>
              ) : (
                <p className="text-sm text-gray-600">
                  {!active ? "Activate the application before opening it."
                    : !matchesDeployment ? "The current Realm Profile does not match the deployed Service."
                    : managedServices.some((service) => !service.pool_online) ? "A Service resource pool is offline."
                    : "Wait for the Services to become ready before opening the App."}
                </p>
              )}
            </section>
          )}
          <section className={section} aria-labelledby="app-join-policy">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="app-join-policy" className="font-semibold">Join policy</h2>
              {data.app.admission_writable && (
                <button className={button} disabled={!writable} onClick={() => setEditingAdmission(true)}>
                  Edit join policy
                </button>
              )}
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-sm">
              <dt className="text-gray-600">Membership</dt>
              <dd>{data.app.policy.membership === "open" ? "Open (join as Viewer)" : "Invitation required"}</dd>
              <dt className="text-gray-600">Active members / limit</dt>
              <dd className="tabular-nums">{data.app.active_members} / {data.app.effective_max_members}</dd>
              {data.app.policy.membership === "open" && (
                <>
                  <dt className="text-gray-600">Invite-free joins per minute</dt>
                  <dd>{data.app.policy.open_joins_per_minute ?? "10 (default)"}</dd>
                </>
              )}
            </dl>
            {editingAdmission && writable && data.app.admission_writable && (
              <EditAppAdmission
                app={data.app}
                limit={data.capabilities.max_members_per_realm}
                onClose={() => setEditingAdmission(false)}
                onSaved={() => void refresh().catch((e) => setError(e.message))}
              />
            )}
          </section>
          <section className={section} aria-labelledby="owner-management-device">
            <h2 id="owner-management-device" className="font-semibold">Owner management device</h2>
            <p className="text-sm" role={device === null ? "status" : undefined}>
              {device === null
                ? "Owner authorization could not be confirmed. Refresh the page to try again."
                : device?.connected
                  ? "Authorized by the current Owner"
                  : device?.available
                    ? "Ask the Owner to issue an add-device invite for their own membership."
                    : "Owner management requires the Issuer and Signer services."}
            </p>
            {device?.available && !device.connected && (
              <p className="text-xs text-gray-600">
                From the Owner’s client, run{" "}
                <code>actr app invite --key OWNER_KEY_FILE --member OWNER_MEMBER_ID</code> and paste the
                resulting invite here.
              </p>
            )}
            {device?.connected ? (
              <code className="text-xs">{device.key_id}</code>
            ) : (
              device?.available && (
                <form
                  className="flex flex-wrap gap-2"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(async () => {
                      await api.connectManagementClient(id, code.trim());
                      setCode("");
                    });
                  }}
                >
                  <input
                    aria-label="Owner device invite"
                    type="password"
                    autoComplete="off"
                    required
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                    className={field}
                    placeholder="Owner device invite"
                  />
                  <button disabled={!writable || !active} className={managementButton.primary}>
                    Authorize Admin
                  </button>
                </form>
              )
            )}
          </section>
          <section className={section}>
            <h2 className="font-semibold">Invitations</h2>
            <form
              className="flex flex-wrap items-end gap-3"
              onSubmit={(e) => {
                e.preventDefault();
                void run(() =>
                  memberAction(
                    purpose === "owner_device"
                      ? { action: "invite_owner_device", days }
                      : { action: "invite_member", role: purpose, days },
                  ),
                );
              }}
            >
              <label className="grid gap-1 text-sm">
                Invite for
                <select
                  className={field}
                  value={purpose}
                  onChange={(e) => setPurpose(e.target.value as typeof purpose)}
                >
                  <option value="viewer">New Viewer</option>
                  <option value="editor">New Editor</option>
                  <option value="owner_device">Additional Owner device</option>
                </select>
              </label>
              <label className="grid gap-1 text-sm">
                Days
                <input
                  type="number"
                  className={field + " w-20"}
                  required
                  min={1}
                  max={30}
                  value={days || ""}
                  onChange={(e) => setDays(Number(e.target.value))}
                />
              </label>
              <button disabled={!manage || !!pendingInvite} className={managementButton.primary}>
                Generate invite
              </button>
            </form>
            {pendingInvite && !issued?.invite && manage && (
              <div className="flex flex-wrap gap-2">
                <button
                  className={button}
                  onClick={() =>
                    void run(async () => {
                      const { requestId, action } = pendingInvite;
                      setIssued(action
                        ? await api.memberAction(id, requestId, action)
                        : await api.revealInvitation(id, requestId));
                    })
                  }
                >
                  Retrieve last invite
                </button>
                <button
                  className={button}
                  onClick={() => ask(
                    "Clear pending invite",
                    "This clears invite recovery. If an invitation was issued, it stays valid and can be revoked below.",
                    finishInvite,
                  )}
                >
                  Clear pending invite
                </button>
              </div>
            )}
            {issued?.invite && (
              <div className="space-y-2 rounded-lg bg-blue-50 p-3">
                <label className="grid gap-1 text-sm">
                  Invitation code
                  <textarea readOnly value={issued.invite} className={field + " font-mono text-xs"} />
                </label>
                <div className="flex gap-2">
                  <button
                    className={button}
                    onClick={() =>
                      void copyText(issued.invite!).catch(() =>
                        setError("Select the invitation code and copy it."),
                      )
                    }
                  >
                    Copy code
                  </button>
                  <button
                    className={button}
                    disabled={busy || !device?.connected}
                    onClick={() => void run(finishInvite)}
                  >
                    Done
                  </button>
                </div>
              </div>
            )}
            <h3 className="text-sm font-medium">Open invitations ({data.members.invites.length})</h3>
            <ul className="divide-y divide-gray-100">
              {data.members.invites.map((i) => (
                <li key={i.invite_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                  <span>
                    <code>{i.invite_id}</code> ·{" "}
                    {i.role === "owner" ? "First Owner / recovery" : i.role || "Additional device"} · Expires{" "}
                    {new Date(i.expires_at).toLocaleString()}
                  </span>
                  <button
                    className={managementButton.danger}
                    disabled={!manage}
                    onClick={() =>
                      ask("Revoke invitation", i.invite_id, () =>
                        memberAction({ action: "revoke_invite", invite_id: i.invite_id }),
                      )
                    }
                  >
                    Revoke invitation
                  </button>
                </li>
              ))}
            </ul>
          </section>
          <section className={section}>
            <h2 className="font-semibold">Members and devices</h2>
            {!data.members.members.length && (
              <p className="text-sm">The first Owner invite is awaiting redemption.</p>
            )}
            {data.members.members.map((m) => (
              <div className="space-y-2 border-t border-gray-100 pt-3 text-sm" key={m.member_id}>
                <p>
                  <strong>{m.role}</strong> · <code>{m.member_id}</code> · {m.status}
                </p>
                {m.status === "active" && m.role !== "owner" && (
                  <div className="flex flex-wrap gap-2">
                    <button
                      className={button}
                      disabled={!manage}
                      onClick={() =>
                        ask("Change role", m.member_id, () =>
                          memberAction({
                            action: "set_role",
                            member_id: m.member_id,
                            role: m.role === "viewer" ? "editor" : "viewer",
                          }),
                        )
                      }
                    >
                      Make {m.role === "viewer" ? "Editor" : "Viewer"}
                    </button>
                    <button
                      className={managementButton.danger}
                      disabled={!manage}
                      onClick={() =>
                        ask(
                          "Transfer ownership",
                          "The selected member becomes Owner. This Admin device loses Owner access.",
                          () => memberAction({ action: "transfer_owner", member_id: m.member_id }),
                        )
                      }
                    >
                      Transfer ownership
                    </button>
                    <button
                      className={managementButton.danger}
                      disabled={!manage}
                      onClick={() =>
                        ask("Remove member", "All devices of " + m.member_id + " will be revoked.", () =>
                          memberAction({ action: "remove_member", member_id: m.member_id }),
                        )
                      }
                    >
                      Remove member
                    </button>
                  </div>
                )}
                {m.clients.map((c) => (
                  <div key={c.key_id} className="flex items-center justify-between gap-2 pl-3 text-xs">
                    <span>
                      {c.label || "Device"} · <code>{c.key_id}</code>
                      {c.revoked_at && " · Revoked"}
                    </span>
                    {!c.revoked_at && (
                      <button
                        disabled={!manage}
                        className={managementButton.danger}
                        onClick={() =>
                          ask(
                            "Revoke device",
                            "Unused invites signed by " + c.key_id + " will also be revoked.",
                            () => memberAction({ action: "revoke_client", key_id: c.key_id }),
                          )
                        }
                      >
                        Revoke device
                      </button>
                    )}
                  </div>
                ))}
              </div>
            ))}
          </section>
          <section className={section}>
            <h2 className="font-semibold">App Profile</h2>
            {data.profile ? (
              <>
                <p className="text-sm">Sequence · {data.profile.sequence}</p>
                <details className="space-y-1 text-sm">
                  <summary className="cursor-pointer font-medium">Network details</summary>
                  <p>App ID · <code>{data.profile.app.name}</code></p>
                  <p>AFP · {data.profile.provider.id}</p>
                  <p>Issuer · {data.profile.issuer?.url || "—"}</p>
                  {data.profile.issuer?.keys?.length ? (
                    <p>
                      Issuer verification keys ·{" "}
                      {data.profile.issuer.keys.map((k) => k.id + " (" + k.status + ")").join(", ")}
                    </p>
                  ) : null}
                </details>
                {Object.entries(data.profile.packages || {}).map(([ref, p]) => (
                  <details className="break-all text-sm" key={ref}>
                    <summary className="cursor-pointer">
                      {ref}{" "}
                      {ref === data.profile?.primary_package
                        ? "(Service)"
                        : ref === data.profile?.front_package
                          ? "(Front)"
                          : ""}{" "}
                      · <code>{p.type}</code>
                    </summary>
                    <dl className="mt-2 grid gap-1 pl-4 text-gray-600">
                      <dt>{p.local_path ? "Local Front file" : "Archive"}</dt>
                      <dd>
                        {p.local_path ? <code>{p.href}</code> : (
                          <a className="text-blue-700" href={p.href} rel="noreferrer" target="_blank">
                            {p.href}
                          </a>
                        )}
                      </dd>
                      {p.local_path && (
                        <>
                          <dt>Publisher signing key</dt>
                          <dd><code>{p.local_path.signing_key_id}</code></dd>
                          <dt>Local Front policy</dt>
                          <dd>{p.local_path.allow_rebuild ? "Signed rebuilds allowed" : "Fixed archive digest"}</dd>
                        </>
                      )}
                      {p.sha256 && <><dt>SHA-256</dt><dd><code>{p.sha256}</code></dd></>}
                      {Object.keys(p.dependencies || {}).length > 0 && (
                        <>
                          <dt>Dependencies</dt>
                          <dd>
                            {Object.entries(p.dependencies || {})
                              .map(([alias, target]) => alias + " → " + target)
                              .join(", ")}
                          </dd>
                        </>
                      )}
                    </dl>
                  </details>
                ))}
                {data.profile.package && !data.profile.packages && (
                  <p>Legacy package · {data.profile.package.type}</p>
                )}
                {ownDomain && (
                  <>
                    <AppProfileEditor
                      key={id}
                      profile={data.profile}
                      disabled={!manage}
                      onSave={(change) => run(() => memberAction(change))}
                    />
                    {data.profile.packages && (
                      <button className={button} disabled={!manage || busy} onClick={() => setEditingPackages(true)}>
                        Release packages
                      </button>
                    )}
                    {editingPackages && manage && (
                      <AppPackages
                        appId={id}
                        onClose={() => setEditingPackages(false)}
                        onPublished={() => void refresh().catch((e) => setError(e.message))}
                      />
                    )}
                  </>
                )}
              </>
            ) : (
              <p className="text-sm">This app has no signed App Profile.</p>
            )}
          </section>
          {!ownDomain && data.capabilities.provider_id && (
            <SignedAppRequest
              appId={id}
              disabled={!writable}
              onAccepted={() => void refresh().catch((e) => setError(e.message))}
            />
          )}
          {data.app.status !== "retired" && (
            <section className={section}>
              <h2 className="font-semibold text-red-800">Recovery and retirement</h2>
              {canManageLifecycle ? (
                <div className="flex flex-wrap gap-2">
                  <button
                    className={managementButton.danger}
                    disabled={!writable || data.app.status !== "active"}
                    onClick={() =>
                      ask(
                        "Recover Owner",
                        "Issuing invalidates older unused Owner recovery codes. Redeeming the new code revokes all existing Owner devices.",
                        async () => {
                          const r = await api.issueOwnerInvite(id);
                          setOwnerCode({ invite: r.owner_invite, expires_at: r.expires_at });
                        },
                      )
                    }
                  >
                    Recover Owner
                  </button>
                  <button
                    className={managementButton.danger}
                    disabled={!writable}
                    onClick={() =>
                      ask("Retire app", "Retirement permanently closes access. The App ID cannot be reused.", async () => {
                        await api.retireApp(id);
                      })
                    }
                  >
                    Retire app
                  </button>
                </div>
              ) : (
                <p className="text-sm">The external domain holder signs recovery and retirement for this app.</p>
              )}
            </section>
          )}
        </>
      )}
      {confirm && (
        <ConfirmModal
          isOpen
          title={confirm.label}
          message={confirm.message}
          confirmLabel={confirm.label}
          cancelLabel="Cancel"
          isDestructive
          onCancel={() => setConfirm(null)}
          onConfirm={() => {
            const job = confirm.execute;
            setConfirm(null);
            void run(job);
          }}
        />
      )}
      {ownerCode?.invite && (
        <OwnerInviteModal
          realm={id}
          invite={ownerCode.invite}
          expiresAt={ownerCode.expires_at}
          onClose={() => setOwnerCode(null)}
        />
      )}
    </ServicePageLayout>
  );
}
