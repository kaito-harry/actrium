"use strict";

const byId = (id) => document.getElementById(id);
const dialog = byId("dialog");
const pages = {
  overview: ["Overview", "Capacity and activity across your ASP deployment."],
  pools: ["Resource pools", "Manage Agent connectivity and where Services can be placed."],
  publishers: ["actr publisher", "Connect release inventories and select signed packages for preparation."],
  services: ["Services", "Prepare, place, and operate Service instances."],
  operations: ["Operations", "Track requested changes and inspect their results."],
};
const activeOperations = new Set(["queued", "waiting_for_agent", "running"]);
const stateTone = {
  running: "green", succeeded: "green", available: "blue", pending: "blue",
  reserved: "blue", retiring: "amber", queued: "blue", waiting_for_agent: "amber", failed: "red",
};
const lifecycle = {
  start: ["stopped", "failed"],
  stop: ["running"],
  restart: ["running"],
  delete: ["running", "stopped", "failed"],
};

let data;
let fingerprint;
let busy = false;
let refreshing = false;
let sessionRevision = 0;
const requestIds = new Map();

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}

function button(label, action, kind) {
  const item = node("button", label, kind);
  item.type = "button";
  item.addEventListener("click", () => action(item));
  return item;
}

function badge(label, tone) {
  const item = node("span", label, "badge");
  if (tone) item.dataset.tone = tone;
  return item;
}

function human(value) {
  return value.split("_").map((word, index) => index ? word : word[0].toUpperCase() + word.slice(1)).join(" ");
}

function profile(value) {
  return {"actr.component/1": "WASM Component", "actr.container/1": "OCI", "actr.native/1": "Native"}[value] || value;
}

function backend(value) {
  return {kubernetes: "Kubernetes", vm: "Linux VM"}[value] || value;
}

function gib(bytes) {
  return (bytes / 1024 ** 3).toLocaleString(undefined, {maximumFractionDigits: 2}) + " GiB";
}

function resourcesLabel(resources) {
  return (resources.cpu_millis / 1000).toLocaleString() + " vCPU · " + gib(resources.memory_bytes);
}

function clusterTotals(cluster) {
  const groups = Object.values(cluster.architectures);
  return {
    nodes: groups.reduce((count, group) => count + group.nodes, 0),
    ready: groups.reduce((count, group) => count + group.ready.nodes, 0),
    cpu_millis: groups.reduce((cpu, group) => cpu + group.ready.cpu_millis, 0),
    memory_bytes: groups.reduce((memory, group) => memory + group.ready.memory_bytes, 0),
  };
}

function readyLabel(pool) {
  const totals = clusterTotals(pool.capacity.kubernetes);
  return (pool.online ? "" : "Last report · ") + totals.ready + " / " + totals.nodes + " Ready nodes";
}

function poolStatus(pool) {
  if (!pool.online) return badge("Offline", "red");
  if (!pool.enabled) return badge("Placement paused", "amber");
  if (!pool.capacity.cpu_millis || !pool.capacity.memory_bytes) return badge("Capacity unavailable", "amber");
  return badge("Ready", "green");
}

function callout(target, message, error = false) {
  target.textContent = message;
  target.classList.toggle("error", error);
  target.hidden = !message;
}

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function api(path, body) {
  const response = await fetch(path, body === undefined ? undefined : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body),
  });
  if (response.status === 204) return null;
  const json = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, json?.error || response.statusText);
  return json;
}

async function request(path, body) {
  const key = JSON.stringify([path, body]);
  if (!requestIds.has(key)) requestIds.set(key, crypto.randomUUID());
  try {
    const value = await api(path, {...body, request_id: requestIds.get(key)});
    requestIds.delete(key);
    return value;
  } catch (error) {
    if (error instanceof ApiError && error.status < 500) requestIds.delete(key);
    throw error;
  }
}

function signedOut(message = "") {
  sessionRevision++;
  if (dialog.open) dialog.close();
  data = undefined;
  fingerprint = undefined;
  requestIds.clear();
  byId("console").hidden = true;
  byId("entry").hidden = false;
  byId("login").hidden = false;
  callout(byId("entry-status"), message, Boolean(message));
}

async function work(action, {trigger, success, dismiss = false, reload = true, errorTarget} = {}) {
  if (busy) return;
  busy = true;
  if (trigger) trigger.disabled = true;
  const target = errorTarget || byId(dialog.open ? "dialog-error" : "notice");
  callout(target, "");
  try {
    await action();
    if (dismiss && dialog.open) dialog.close();
    if (success) callout(byId("notice"), success);
    if (reload) await refresh();
  } catch (error) {
    if (error.status === 401 && errorTarget !== byId("entry-status")) signedOut("Your session ended. Sign in to continue.");
    else callout(target, error.message || "The request could not be completed.", true);
  } finally {
    if (trigger) trigger.disabled = false;
    busy = false;
  }
}

function openDialog(title, contents) {
  byId("dialog-title").textContent = title;
  callout(byId("dialog-error"), "");
  byId("dialog-content").replaceChildren(...contents);
  if (!dialog.open) dialog.showModal();
}

function field(label, input) {
  const wrapper = node("label", label);
  wrapper.append(input);
  return wrapper;
}

function select(name, options) {
  const input = node("select");
  input.name = name;
  for (const [value, label] of options) {
    const choice = node("option", label);
    choice.value = value;
    input.append(choice);
  }
  return input;
}

function form(fields, label, action, options = {}) {
  const item = node("form");
  const controls = node("div", undefined, "actions");
  const submit = node("button", label, options.danger ? "danger" : "primary");
  submit.type = "submit";
  controls.append(submit);
  item.append(...fields, controls);
  item.addEventListener("submit", (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    const values = Object.fromEntries(new FormData(item));
    void work(() => action(values), {...options, trigger: submit});
  });
  return item;
}

function invitation() {
  const name = node("input");
  name.name = "name";
  name.required = true;
  name.maxLength = 128;
  openDialog("Register a resource pool", [
    form([field("Pool name", name)], "Create invitation", async (values) => {
      const result = await api("/v1/invitations", values);
      const token = node("code", result.invitation, "secret");
      const minutes = Math.round(result.expires_in / 60);
      openDialog("Agent invitation", [
        node("p", "Use this one-time invitation to enroll the ASP Agent. It expires in " + minutes + " minutes."),
        token,
        button("Copy invitation", (trigger) => copy(result.invitation, trigger)),
      ]);
    }),
  ]);
}

function publisherInput(name, type, placeholder, required = true) {
  const input = node("input");
  input.name = name;
  input.type = type;
  input.placeholder = placeholder;
  input.required = required;
  return input;
}

function addPublisher() {
  const password = publisherInput("password", "password", "", false);
  password.autocomplete = "off";
  openDialog("Add actr publisher", [
    form([
      field("Name", publisherInput("name", "text", "Console Test")),
      field("Console HTTPS origin", publisherInput("url", "url", "https://console-test.askaway.chat")),
      field("Publisher Ed25519 public key (Base64)", publisherInput("public_key", "text", "")),
      field("Console administrator password", password),
    ], "Connect actr publisher", (values) => api("/v1/publishers", values),
    {dismiss: true, success: "actr publisher connected."}),
  ]);
}

function publisherName(id) {
  return data.publishers.find((publisher) => publisher.id === id)?.name || id;
}

function releaseOption(release) {
  return [release.sha256, release.type + " · " + profile(release.profile) + " · " + release.sha256.slice(0, 12)];
}

function setOptions(input, options) {
  input.replaceChildren(...select(input.name, options).options);
  input.disabled = !options.length;
}

function prepare(publisherId = "") {
  const name = publisherInput("name", "text", "");
  name.maxLength = 128;
  const sources = select("publisher_id", [["", "Built-in catalog"], ...data.publishers.map((publisher) => [publisher.id, publisher.name])]);
  sources.value = publisherId;
  const packages = select("package", []);
  packages.required = true;
  const front = select("front", []);
  const frontField = field("Matching Front", front);
  const status = node("p", undefined, "subtle");
  status.setAttribute("role", "status");
  const editor = form([
    field("Instance name", name), field("Package source", sources), field("Service release", packages), frontField, status,
  ], "Prepare", async (values) => {
    await request("/v1/services", {
      name: values.name, package: values.package, publisher_id: values.publisher_id || null, front: values.front || null,
    });
    navigate("services");
  }, {dismiss: true, success: "Service prepared."});
  const submit = editor.querySelector('button[type="submit"]');
  let inventoryRevision = 0;
  async function loadReleases() {
    const current = ++inventoryRevision;
    submit.disabled = true;
    setOptions(packages, []);
    setOptions(front, []);
    frontField.hidden = true;
    status.textContent = "";
    if (!sources.value) {
      setOptions(packages, Object.values(data.packages).map((pkg) => [pkg.name, pkg.name + " · " + profile(pkg.profile)]));
      submit.disabled = !packages.options.length;
      return;
    }
    status.textContent = "Loading releases…";
    try {
      const releases = await api("/v1/publishers/" + sources.value + "/packages");
      if (current !== inventoryRevision || !editor.isConnected) return;
      const list = releases.filter((release) => release.profile !== "keel.guest/1");
      setOptions(packages, list.map(releaseOption));
      setOptions(front, [["", "Prepare without a Front"], ...releases.filter((release) => release.profile === "keel.guest/1").map(releaseOption)]);
      frontField.hidden = !list.length;
      submit.disabled = !list.length;
      status.textContent = list.length ? "ASP verifies the signed archive before preparation." : "No supported Service releases.";
    } catch (error) {
      if (current === inventoryRevision && editor.isConnected) status.textContent = error.message;
    }
  }
  sources.addEventListener("change", loadReleases);
  openDialog("Prepare Service", [editor]);
  void loadReleases();
}

async function chooseFront(service, trigger) {
  await work(async () => {
    const releases = await api("/v1/publishers/" + service.package.publisher_id + "/packages");
    if (!dialog.open) return;
    const fronts = releases.filter((release) => release.profile === "keel.guest/1");
    openDialog("Select Front for " + service.name, [
      fronts.length
        ? form([field("Front release", select("sha256", fronts.map(releaseOption)))],
            "Attach Front", (values) => api("/v1/services/" + service.id + "/front", values),
            {dismiss: true, success: "Matching Front attached."})
        : node("p", "This Publisher has no Front releases.", "subtle"),
    ]);
  }, {trigger, reload: false});
}

function summary(title, detail, kind) {
  const item = node("div");
  item.append(node("strong", title));
  if (detail) item.append(node("small", detail, kind ? "meta " + kind : "meta"));
  return item;
}

function details(rows) {
  const item = node("dl");
  for (const [label, value] of rows) {
    if (!value) continue;
    item.append(node("dt", label), node("dd", value, "mono"));
  }
  return item;
}

function section(title, contents) {
  const item = node("section", undefined, "dialog-section");
  item.append(node("h3", title), ...contents);
  return item;
}

function copy(value, trigger) {
  void work(async () => {
    await navigator.clipboard.writeText(value);
    trigger.textContent = "Copied";
  }, {trigger, reload: false});
}

function poolDetails(pool) {
  const apply = async () => api("/v1/pools/" + pool.id + "/enable", {enabled: !pool.enabled});
  const cluster = pool.capacity.kubernetes;
  const observations = [];
  if (pool.capacity.backend === "kubernetes") {
    const rows = node("div");
    if (cluster) {
      const values = Object.entries(cluster.architectures).map(([architecture, group]) => [
        architecture, group.ready.nodes + " / " + group.nodes, resourcesLabel(group.ready),
      ]);
      table(rows, ["Architecture", "Ready nodes", "Allocatable"], values, "No nodes reported.");
      observations.push(
        node("p", readyLabel(pool) + " · " + resourcesLabel(clusterTotals(cluster)), "subtle"),
        rows,
        node("p", cluster.eligible.nodes + " nodes match ASP placement · "
          + resourcesLabel(cluster.eligible) + " allocatable before Pod requests.", "subtle"),
      );
    } else {
      observations.push(node("p", "The Agent has not reported the cluster inventory.", "subtle"));
    }
  }
  openDialog(pool.name, [
    details([
      ["Pool ID", pool.id], ["Backend", backend(pool.capacity.backend)], ["Placement architecture", pool.capacity.architecture],
      ["Storage class", pool.capacity.storage_class], ["ASP workload profiles", pool.capacity.profiles.map(profile).join(", ")],
    ]),
    ...(observations.length ? [section("Observed cluster capacity", observations)] : []),
    section("ASP deployment budget", [
      node("p", resourcesLabel(pool.capacity) + " · " + gib(pool.capacity.storage_bytes) + " storage"),
    ]),
    node("p", pool.enabled ? "Placement is enabled for this pool." : "Placement is paused for this pool.", "subtle"),
    button(pool.enabled ? "Pause placement" : "Enable placement", (trigger) =>
      work(apply, {trigger, dismiss: true, success: pool.enabled ? "Placement paused." : "Placement enabled."}),
      pool.enabled ? undefined : "primary"),
  ]);
}

function serviceDetails(service) {
  const route = "/v1/services/" + service.id;
  const available = data.pools.filter((pool) =>
    pool.enabled && pool.online && pool.capacity.cpu_millis > 0 && pool.capacity.memory_bytes > 0 &&
    pool.capacity.profiles.includes(service.package.profile),
  );
  const [realmName, domain] = service.realm?.split("@") || [];
  const address = realmName && domain ? "actr://" + domain + "/" + encodeURIComponent(realmName) : null;
  const contents = [
    node("div", undefined, "actions"),
    details([
      ["Service ID", service.id], ["Actor type", service.package.service.actor_type], ["Profile", profile(service.package.profile)],
      ["Publisher", service.package.publisher_id ? publisherName(service.package.publisher_id) : "Built-in catalog"],
      ["Front", service.package.front?.actor_type],
      ["Resource pool", poolName(service.pool_id)], ["Actr ID", service.actr_id], ["Realm address", address],
    ]),
  ];
  contents[0].append(badge(human(service.state), stateTone[service.state]));
  if (address) contents[0].append(button("Copy Realm address", (trigger) => copy(address, trigger)));

  if (service.state === "available" && !service.package.front) {
    contents.push(section("Front selection", [
      node("p", "Select a compatible Front before reserving a resource pool for deployment.", "subtle"),
      button("Select Front", (trigger) => chooseFront(service, trigger), "primary"),
    ]));
  } else if (service.state === "available") {
    contents.push(section("Resource placement", [
      available.length
        ? form([field("Resource pool", select("pool_id", available.map((pool) => [pool.id, pool.name])))],
            "Reserve", (values) => api(route + "/reserve", values),
            {dismiss: true, success: "Resource pool reserved."})
        : node("p", "No enabled, online resource pool supports this package.", "subtle"),
    ]));
  }

  if (service.state === "reserved") {
    const leases = node("div", undefined, "actions");
    for (const [label, renew] of [["Renew reservation", true], ["Release reservation", false]]) {
      leases.append(button(label, (trigger) => work(
        () => api(route + "/lease", {lease_id: service.lease_id, renew}),
        {trigger, dismiss: true, success: renew ? "Reservation renewed." : "Reservation released."},
      )));
    }
    contents.push(section("Reservation", [
      node("p", "Reserved until " + new Date(service.lease_until * 1000).toLocaleString(), "subtle"),
      leases,
      form([field("Realm membership", select("membership", [["open", "Open Realm"], ["invite-only", "Invite-only Realm"]]))],
        "Initialize", (values) => request(route + "/initialize", {lease_id: service.lease_id, open: values.membership === "open"}),
        {dismiss: true, success: "Initialization requested."}),
    ]));
  }

  const controls = node("div", undefined, "actions");
  for (const [action, statuses] of Object.entries(lifecycle)) {
    if (!statuses.includes(service.state) || (action === "delete" && !service.deployment)) continue;
    controls.append(button(human(action), (trigger) => {
      if (action === "delete") {
        openDialog("Delete " + service.name + "?", [
          node("p", "This deletes the Service and its dedicated data. This action cannot be undone."),
          form([], "Delete Service", () => request(route + "/actions", {action}), {danger: true, dismiss: true, success: "Deletion requested."}),
          button("Cancel", () => serviceDetails(service), "quiet"),
        ]);
      } else {
        void work(() => request(route + "/actions", {action}), {trigger, dismiss: true, success: human(action) + " requested."});
      }
    }, action === "delete" ? "danger" : undefined));
  }
  if (controls.childElementCount) contents.push(section("Lifecycle", [controls]));

  if (service.state === "running" && service.deployment?.open_join === false) {
    const invitationArea = node("div", undefined, "actions");
    invitationArea.append(button("Show owner invitation", (trigger) => work(async () => {
      const value = await api(route + "/owner-invite");
      invitationArea.replaceChildren(
        node("code", value.invite, "secret"),
        button("Copy invitation", (item) => copy(value.invite, item)),
      );
    }, {trigger, reload: false})));
    contents.push(section("Realm invitation", [invitationArea]));
  }
  openDialog(service.name, contents);
}

function poolName(id) {
  if (!id) return undefined;
  return data.pools.find((pool) => pool.id === id)?.name || id;
}

function serviceName(id) {
  return data.services.find((service) => service.id === id)?.name || id;
}

function table(container, columns, rows, empty) {
  if (!rows.length) {
    container.replaceChildren(node("p", empty, "empty"));
    return;
  }
  const item = node("table");
  const header = item.createTHead().insertRow();
  for (const name of columns) {
    const heading = node("th", name, name === "Actions" ? "action-cell" : undefined);
    heading.scope = "col";
    header.append(heading);
  }
  const body = item.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    values.forEach((value, index) => {
      const cell = row.insertCell();
      if (columns[index] === "Actions") cell.className = "action-cell";
      if (typeof value === "string") cell.textContent = value;
      else cell.append(value);
    });
  }
  const wrapper = node("div", undefined, "table-wrap");
  wrapper.append(item);
  container.replaceChildren(wrapper);
}

function operationRows(items) {
  return items.map((op) => [
    summary(human(op.action), op.id, "mono"),
    serviceName(op.service_id),
    badge(human(op.phase), stateTone[op.phase]),
    node("span", op.detail || "—", "operation-detail"),
  ]);
}

function renderOperations() {
  const selected = byId("operation-filter").value;
  const operations = data.operations.filter((item) =>
    selected === "all" || (selected === "active" ? activeOperations.has(item.phase) : item.phase === selected),
  );
  table(byId("operation-table"), ["Operation", "Service", "Status", "Details"], operationRows(operations),
    selected === "all" ? "No operations yet." : "No operations match this status.");
}

function render() {
  const running = data.services.filter((service) => service.state === "running").length;
  const livePools = data.pools.filter((pool) => pool.online).length;
  const active = data.operations.filter((op) => activeOperations.has(op.phase)).length;
  const failures = data.operations.filter((op) => op.phase === "failed").length;
  const metricValues = [
    ["Online pools", livePools, data.pools.length + " registered"],
    ["Running services", running, data.services.filter((service) => service.state !== "deleted").length + " in inventory"],
    ["Open operations", active, failures + " failed"],
  ];
  byId("metrics").replaceChildren(...metricValues.map(([label, value, detail]) => {
    const item = node("section", undefined, "metric");
    item.append(node("p", label), node("strong", value), node("small", detail));
    return item;
  }));
  byId("pool-summary").replaceChildren(...(data.pools.length ? data.pools.map((pool) => {
    const row = node("div", undefined, "list-row");
    const scope = pool.capacity.kubernetes ? readyLabel(pool) : pool.capacity.architecture;
    row.append(summary(pool.name, backend(pool.capacity.backend) + " · " + scope), poolStatus(pool));
    return row;
  }) : [node("p", "No resource pools registered.", "empty")]));
  byId("catalog").replaceChildren(...Object.values(data.packages).map((pkg) => {
    const row = node("div", undefined, "list-row");
    row.append(summary(pkg.name, pkg.service.actor_type, "mono"), badge(profile(pkg.profile), "blue"));
    return row;
  }));
  const opColumns = ["Operation", "Service", "Status", "Details"];
  table(byId("recent"), opColumns, operationRows(data.operations.slice(0, 5)), "Deployment and lifecycle operations will appear here.");
  table(byId("pool-table"), ["Name", "Backend", "Observed cluster", "ASP deployment budget", "Status", "Actions"], data.pools.map((pool) => [
    summary(pool.name, pool.id, "mono"),
    summary(backend(pool.capacity.backend), pool.capacity.profiles.map(profile).join(", ") || "No supported profiles"),
    pool.capacity.kubernetes
      ? summary(resourcesLabel(clusterTotals(pool.capacity.kubernetes)), readyLabel(pool), "resource")
      : (pool.capacity.backend === "kubernetes" ? "Awaiting inventory" : "—"),
    summary(resourcesLabel(pool.capacity),
      gib(pool.capacity.storage_bytes) + " storage" + (pool.capacity.storage_class ? " · " + pool.capacity.storage_class : ""), "resource"),
    poolStatus(pool),
    button("Details", () => poolDetails(pool)),
  ]), "No resource pools registered. Add a pool to enroll an ASP Agent.");
  table(byId("publisher-table"), ["Publisher", "Console origin", "Verification key", "Actions"], data.publishers.map((publisher) => [
    publisher.name,
    node("span", publisher.url, "mono"),
    node("span", publisher.key_id, "mono"),
    button("Browse packages", () => prepare(publisher.id)),
  ]), "Add an actr publisher to prepare its release packages.");
  table(byId("service-table"), ["Service", "Resource pool", "Status", "Actions"], data.services.map((service) => [
    summary(service.name, service.package.service.actor_type, "mono"),
    poolName(service.pool_id) || "—",
    badge(human(service.state), stateTone[service.state]),
    button("Details", () => serviceDetails(service)),
  ]), "No Services yet. Prepare a package to create an instance.");
  renderOperations();
}

function showPage(focus = false) {
  const hash = location.hash.slice(1);
  const page = Object.hasOwn(pages, hash) ? hash : "overview";
  byId("page-title").textContent = pages[page][0];
  byId("page-description").textContent = pages[page][1];
  for (const view of document.querySelectorAll(".view")) view.hidden = view.id !== page;
  for (const link of byId("navigation").querySelectorAll("a")) {
    if (link.hash === "#" + page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const action = byId("page-action");
  action.hidden = page === "operations";
  if (!action.hidden) {
    action.textContent = page === "pools" ? "Add resource pool" : page === "publishers" ? "Add actr publisher" : "Prepare Service";
    action.onclick = page === "pools" ? invitation : page === "publishers" ? addPublisher : () => prepare();
  }
  if (focus && !byId("console").hidden) byId("page-title").focus();
}

function navigate(page) {
  if (location.hash !== "#" + page) location.hash = page;
  showPage();
}

function connection(label, tone) {
  const item = byId("connection");
  if (item.textContent !== label) item.textContent = label;
  item.dataset.tone = tone;
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  const revision = sessionRevision;
  try {
    const dashboard = await api("/v1/dashboard");
    if (revision !== sessionRevision) return;
    data = dashboard;
    byId("entry").hidden = true;
    byId("console").hidden = false;
    connection("Connected", "green");
    const next = JSON.stringify(data);
    if (fingerprint !== next) {
      render();
      fingerprint = next;
    }
  } catch (error) {
    if (revision !== sessionRevision) return;
    if (error.status === 401) signedOut(data ? "Your session ended. Sign in to continue." : "");
    else if (data) connection("Connection lost", "red");
    else signedOut("Unable to reach ASP. Reload to try again.");
  } finally {
    refreshing = false;
  }
}

byId("login").addEventListener("submit", (event) => {
  event.preventDefault();
  const values = Object.fromEntries(new FormData(event.currentTarget));
  void work(async () => {
    await api("/v1/login", values);
    byId("login").reset();
  }, {trigger: event.submitter, errorTarget: byId("entry-status")});
});
byId("refresh").addEventListener("click", () => refresh());
byId("quick-prepare").addEventListener("click", () => prepare());
byId("operation-filter").addEventListener("change", () => renderOperations());
byId("close-dialog").addEventListener("click", () => dialog.close());
dialog.addEventListener("close", () => byId("dialog-content").replaceChildren());
byId("logout").addEventListener("click", (event) =>
  work(async () => {
    await api("/v1/logout", {});
    signedOut();
  }, {trigger: event.currentTarget, reload: false}),
);
window.addEventListener("hashchange", () => showPage(true));
showPage();
void refresh();
window.setInterval(() => {
  if (!busy && data && !dialog.open && document.visibilityState === "visible") void refresh();
}, 5000);
