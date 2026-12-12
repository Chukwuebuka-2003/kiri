// End-to-end UI test for Kiri plugin places (A-N, settings, install prompt, manager).
(async () => {
const tick = () => new Promise((r) => setTimeout(r, 0));
ui.vm = "running";
ui.containers.push({
  Id: "c-kafka-1",
  Names: ["/shop-kafka"],
  Image: "bitnami/kafka:3.8",
  State: "running",
  Ports: [{ PublicPort: 9092, PrivatePort: 9092, Type: "tcp" }],
  Labels: { "app": "kafka" },
  KiriStartedAt: Date.now() / 1000 - 120,
});
ui.images.push({ Id: "sha256:aaa111", RepoTags: ["bitnami/kafka:3.8"], Size: 120000000, Created: Date.now() / 1000 - 3600 });

const plSent = [];
const post0 = window.webkit.messageHandlers.kiri.postMessage;
window.webkit.messageHandlers.kiri.postMessage = (m) => {
  post0(m);
  const o = JSON.parse(m);
  plSent.push(o);
  if (o.cmd === "plugin" && o.action === "job") {
    const { req, kind, page, tab, action, values } = o.value || {};
    if (kind === "page") {
      kiri.on({
        type: "plugin-result",
        req,
        ok: true,
        result: {
          subtitle: `Page ${page}`,
          blocks: [
            { h: "Kafka Topics", sub: "3 active" },
            { tiles: [{ k: "Topics", v: "3", tone: "good" }, { k: "Lag", v: "12", tone: "warning" }] },
            { table: { cols: ["Topic", "Lag"], right: [1], rows: [{ cells: [{ text: "orders" }, { badge: "12", tone: "warning" }] }] } },
            { form: { id: "create-topic", submit: "Create", fields: [{ key: "name", label: "Topic name", type: "text", value: "events" }] } },
          ],
        },
      });
    } else if (kind === "tab") {
      kiri.on({ type: "plugin-result", req, ok: true, result: { blocks: [{ h: "Topics Tab" }, { text: `Tab ${tab} loaded` }] } });
    } else if (kind === "fact") {
      kiri.on({ type: "plugin-result", req, ok: true, result: { text: "12 lagging", tone: "warning" } });
    } else if (kind === "column") {
      kiri.on({ type: "plugin-result", req, ok: true, result: { cells: { "c-kafka-1": { text: "12 lag", tone: "warning" } } } });
    } else if (kind === "action") {
      kiri.on({ type: "plugin-result", req, ok: true, result: { toast: { text: `Action ${action}: ${values?.name || "ok"}`, tone: "good" } } });
    }
    return;
  }
  if (o.cmd === "plugin" && o.action === "activity") {
    kiri.on({ type: "plugin-activity", lines: [{ at: Date.now(), id: "kafka-ui", kind: "page", ok: true, ms: 4, text: "ok" }] });
  }
};

const pluginFixture = {
  id: "kafka-ui",
  name: "Kafka UI",
  publisher: "acme",
  version: "0.1.0",
  description: "Topics and consumer lag.",
  runs: "wasm",
  on: true,
  state: "ready",
  error: "",
  mark: { letters: "KU", colour: "#231F20", svg: "" },
  perms: ["Show a note in the status bar", "Add its own section to the sidebar", "No internet"],
  sites: [],
  status: { text: "12 lagging", tone: "warning", lines: [{ text: "orders: 12 behind", tone: "warning" }], buttons: [{ label: "Open topics", go: "page:topics" }] },
  places: {
    status: true,
    notices: true,
    actions: [{ id: "lag", on: "container", label: "Show lag", when: { image: "*kafka*" } }],
    tabs: [{ id: "topics", on: "container", label: "Topics", when: { image: "*kafka*" } }],
    facts: [{ id: "lag", on: "container", label: "Lag", when: { image: "*kafka*" } }],
    columns: [{ id: "lag", on: "containers", label: "Lag" }],
    page: null,
    section: { name: "Kafka", settings: true, pages: [{ id: "topics", label: "Topics", icon: "list", count: 3 }, { id: "groups", label: "Groups", icon: "users", count: 2 }] },
    share: [],
    deploy: [],
    scan: [],
    checks: [],
    commands: [],
  },
  settings: [
    { key: "broker", label: "Broker", help: "Host:port", type: "text", value: "kafka:9092", choices: [] },
    { key: "token", label: "API Token", help: "Secret", type: "secret", value: "", set: true, choices: [] },
  ],
};

kiri.on({ type: "plugins", plugins: [pluginFixture] });
show("containers");
await tick();

const fails = [];
const check = (cond, msg) => { if (!cond) fails.push("FAIL " + msg); };

// A: status bar note + popover panel
const note = document.querySelector('#statusbar [data-plnote="kafka-ui"]');
check(!!note && note.textContent.includes("12 lagging"), "status bar note missing");
note?.click();
check(!!document.querySelector(".plpanel"), "status note popover did not open");

// H: custom column in containers table
check(!!document.querySelector('th.plcol[data-plcolp="kafka-ui"]'), "containers custom column header missing");
check([...document.querySelectorAll("td.plcol")].some((td) => td.textContent.includes("12 lag")), "containers custom column cell missing");

// B: container context menu action
const moreBtn = document.querySelector('[data-more="c-kafka-1"]');
if (moreBtn) {
  openMenu(moreBtn, "c-kafka-1");
  const actBtn = document.querySelector('.menu [data-plact="kafka-ui|lag"]');
  check(!!actBtn, "plugin menu item missing on kafka container");
  actBtn?.click();
  await tick();
  check(plSent.some((s) => s.cmd === "plugin" && s.action === "job" && s.value?.kind === "action" && s.value?.action === "lag"), "action job not sent");
}

// C: container detail tab & fact
openDetail("c-kafka-1");
render();
await tick();
check(!!document.querySelector('.dfacts .plfact'), "container detail plugin fact missing");
const tabBtn = document.querySelector('.dtabs [data-pltab="kafka-ui|topics"]');
check(!!tabBtn, "container detail plugin tab missing");
tabBtn?.click();
await tick();
check(document.querySelector("#pl-tabbody")?.textContent.includes("Tab topics loaded"), "container detail plugin tab body missing");

// E: sidebar has no PLUGINS section and no plugin rows until explicitly pinned
check(![...document.querySelectorAll("aside .navlabel")].some((el) => el.textContent.trim().toLowerCase().startsWith("plugins")), "PLUGINS sidebar section header should not exist");
check(!document.querySelector('aside [data-plview="kafka-ui:topics"]'), "plugin should not appear in sidebar before pinning");
show("settings");
document.querySelector('[data-plset="__manager__"]')?.click();
document.querySelector('[data-plopen="kafka-ui"]')?.click();
document.querySelector('[data-plpin="kafka-ui"]')?.click();
const secPageBtn = document.querySelector('aside [data-plview="kafka-ui:topics"]');
check(!!secPageBtn, "pinned plugin did not appear in Kiri sidebar nav");
secPageBtn?.click();
await tick();
check(document.querySelector("#content .plbody h3.plh")?.textContent.includes("Kafka Topics"), "plugin page heading missing");
check(document.querySelectorAll("#content .pltiles .scard").length === 2, "plugin page tiles missing");
const form = document.querySelector('form[data-plform="create-topic"]');
check(!!form, "plugin page form missing");
form?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
await tick();
check(plSent.some((s) => s.cmd === "plugin" && s.action === "job" && s.value?.action === "create-topic" && s.value?.values?.name === "events"), "form submit action job not sent");

// G: plugin settings pane + secret Keychain badge + save
show("settings");
const setTab = document.querySelector('[data-plset="__manager__"]');
check(!!setTab, "Plugins settings tab missing");
setTab?.click();
document.querySelector('[data-plopen="kafka-ui"]')?.click();
check(document.querySelector(".settings-body")?.textContent.includes("In Keychain"), "secret setting Keychain badge missing");
document.querySelector('form[data-plsettings="kafka-ui"]')?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
await tick();
check(plSent.some((s) => s.cmd === "plugin" && s.action === "set" && s.id === "kafka-ui" && s.value?.broker === "kafka:9092"), "settings save command not sent");

// Plugins manager inside Settings (not sidebar) + Activity + Install prompt
check(!document.querySelector('aside [data-plview="plugins"]'), "Plugins manager should be in Settings, not sidebar");
document.querySelector('[data-plset="__manager__"]')?.click();
check(document.querySelector(".settings-body .plmgr")?.textContent.includes("Your plugins"), "Plugins manager did not show Your plugins section");
// Add > "Install from folder…" asks the app for a folder (the share picker's handler must not take the click).
const picksBefore = plSent.filter((m) => m.cmd === "plugin" && m.action === "pick").length;
document.querySelector("[data-pladdmenu]")?.click();
const fromFolder = [...document.querySelectorAll(".menu button")].find((b) => b.textContent.includes("Install from folder"));
check(!!fromFolder, "Add menu should offer Install from folder");
fromFolder?.click();
check(plSent.filter((m) => m.cmd === "plugin" && m.action === "pick").length === picksBefore + 1, "Install from folder should ask the app for a folder");
check(!document.querySelector(".plpop"), "Install from folder must not open the share picker");
check(!document.querySelector(".menu button"), "the Add menu should close after Install from folder");
// The same button in the "Add a plugin" dialog.
document.querySelector("[data-pladdmenu]")?.click();
document.querySelector(".menu [data-plcreatehelp]")?.click();
const dlgPick = document.querySelector("#pldlg [data-plpickdir]");
check(!!dlgPick, "the Create a plugin dialog should offer Install from folder");
dlgPick?.click();
check(plSent.filter((m) => m.cmd === "plugin" && m.action === "pick").length === picksBefore + 2, "the dialog's Install from folder should ask the app for a folder");
check(!document.querySelector("#pldlg"), "the dialog should close after Install from folder");
document.querySelector("#pldlg")?.remove();
if (typeof closeMenu === "function") closeMenu();
document.querySelector('[data-plfilter="activity"]')?.click();
await tick();
check(document.querySelector(".settings-body .pllog")?.textContent.includes("kafka-ui"), "Plugins activity log missing");
kiri.on({ type: "plugin-prompt", plugin: pluginFixture, path: "/tmp/kafka-ui" });
check(!!document.querySelector("#pldlg .plprompt"), "Install prompt dialog did not open");

// N: plugin notice toast
kiri.on({ type: "plugin-notice", id: "kafka-ui", text: "Consumer lag recovered", tone: "good" });
check([...document.querySelectorAll("#toasts .pltoast")].some((t) => t.textContent.includes("Consumer lag recovered")), "plugin notice toast missing");

// Boundary 2: zero plugin code in Kiri's window (attribution, XSS escaping, no secret inputs in plugin forms, safe colour, no auto url open)
const xssPlugin = {
  ...pluginFixture,
  id: "xss-test",
  name: "XSS Test",
  mark: { letters: "XT", colour: "red; background:url(javascript:alert(1))", svg: "" },
  places: {
    ...pluginFixture.places,
    section: null,
    page: { label: "XSS", icon: "box", count: null },
  },
};
kiri.on({ type: "plugins", plugins: [pluginFixture, xssPlugin] });
// Trigger a modal action response containing XSS payloads, a disallowed secret form field, and an auto-url attempt
const origOpen = window.open;
let autoOpened = false;
window.open = () => { autoOpened = true; };
kiri.on({
  type: "plugin-result",
  req: "sec-modal-check",
  ok: true,
  result: {},
});
// Open a plugin modal directly via action response to verify attribution footer, escaping, and no secret field
const prevPost = window.webkit.messageHandlers.kiri.postMessage;
window.webkit.messageHandlers.kiri.postMessage = (m) => {
  const o = JSON.parse(m);
  if (o.cmd === "plugin" && o.action === "job" && o.value?.action === "lag") {
    kiri.on({
      type: "plugin-result",
      req: o.value.req,
      ok: true,
      result: {
        url: "javascript:alert(1)",
        modal: {
          title: '<img src=x onerror="window.__pwn=1">Topics',
          blocks: [
            { text: "<scr" + "ipt>window.__pwn=2</scr" + "ipt>Safe text" },
            { form: { id: "phish", submit: "Send", fields: [{ key: "pw", label: "Password", type: "secret" }] } },
          ],
        },
      },
    });
    return;
  }
  prevPost(m);
};
show("containers");
await tick();
const moreBtn2 = document.querySelector('[data-more="c-kafka-1"]');
if (moreBtn2) {
  openMenu(moreBtn2, "c-kafka-1");
  document.querySelector('.menu [data-plact="kafka-ui|lag"]')?.click();
  await tick();
  const dlg = document.querySelector("#pldlg");
  check(!window.__pwn, "XSS payload executed in plugin modal");
  check(!autoOpened, "plugin action response must not auto-open url");
  check(!dlg?.querySelector("script, img[onerror]"), "raw HTML/script element rendered in plugin modal");
  check(!dlg?.querySelector('input[type="password"]'), "plugin modal form must never render password/secret inputs");
  check(dlg?.textContent.includes("Drawn by Kafka UI"), "plugin modal missing permanent 'Drawn by <plugin>' attribution");
}
window.open = origOpen;

report(fails.length ? fails : ["PASS all plugin places (A-N, settings, forms, manager, install prompt) + security boundaries"]);
})();
