// A plugin's own container stays out of Containers and its counts, and shows
// under the plugin instead; a plugin share's address fits its cell.
(async () => {
const tick = () => new Promise((r) => setTimeout(r, 0));
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const ctr = (id, name, image, port) => ({ Id: id, Names: ["/" + name], Image: image, State: "running", Status: "Up 4 minutes", Created: Date.now() / 1000 - 240,
  Ports: port ? [{ PublicPort: port, PrivatePort: 80, Type: "tcp" }] : [], Labels: {} });
const plugin = {
  id: "cloudflare-tunnel", name: "Cloudflare Tunnel", publisher: "kiri", version: "0.3.0", description: "Share on Cloudflare.",
  runs: "container", on: true, state: "ready", error: "", mark: { letters: "CF", colour: "#F38020", svg: "" },
  perms: ["Be a way to share"], sites: ["api.cloudflare.com"], status: null,
  places: { status: true, notices: true, actions: [], tabs: [], facts: [], columns: [], page: null, section: null,
    share: [{ name: "cloudflare", label: "Cloudflare Tunnel", protocols: ["http"], options: [] }], deploy: [], scan: [], checks: [], commands: [] },
  settings: [],
  shares: { "shop-frontend": { target: "shop-frontend", port: 80, host_port: 8090, label: "Cloudflare", state: "live",
    url: "https://shop-frontend-80.a-rather-long-team-domain.example.com" } },
  containers: ["kiri-plugin-cloudflare-tunnel-3"],
};
const lists = {
  type: "lists", images: [], volumes: [], networks: [],
  containers: [
    ctr("p1", "kiri-plugin-cloudflare-tunnel-3", "sha256:5388f1a2765891debe44d56696354b84de", 0),
    // Named like a plugin's, but the engine doesn't list it: it's yours, and stays.
    ctr("p2", "kiri-plugin-cloudflare-tunnel-9", "alpine:3.21", 0),
    ctr("s1", "shop-frontend", "nginx:alpine", 8090),
  ],
};
const names = () => [...document.querySelectorAll("tr.row .link")].map((a) => a.textContent);

// The list can come before the plugins, or after: either way the plugin's container goes.
kiri.on(lists);
kiri.on({ type: "plugins", plugins: [plugin] });
show("containers"); await tick();
t("the plugin's own container isn't in Containers", () => eq(names().includes("kiri-plugin-cloudflare-tunnel-3"), false, "rows"));
t("a container only named like one stays", () => eq(names().includes("kiri-plugin-cloudflare-tunnel-9"), true, "rows"));
t("the sidebar count leaves it out", () => eq(document.getElementById("n-containers").textContent.trim(), "2", "count"));
kiri.on(lists); show("containers"); await tick();
t("a fresh list from the engine leaves it out too", () => eq(names().includes("kiri-plugin-cloudflare-tunnel-3"), false, "rows"));

t("a plugin share shows Live in the Share cell, whole URL in the title", () => {
  const go = document.querySelector(".shs.live .go");
  eq(!!go, true, "cell");
  eq(go.querySelector(".w").textContent, "Live", "text");
  eq(go.title, "https://shop-frontend-80.a-rather-long-team-domain.example.com", "title");
});
t("the share cell fits inside its table cell, start and end", () => {
  const cell = document.querySelector(".shs.live");
  const td = cell.closest("td");
  const a = cell.getBoundingClientRect(), b = td.getBoundingClientRect();
  if (a.left < b.left - 0.5 || a.right > b.right + 0.5) throw new Error(`cell ${a.left}-${a.right} outside its table cell ${b.left}-${b.right}`);
  eq(getComputedStyle(cell.querySelector(".go .w")).textOverflow, "ellipsis", "long text ends in …, never cut at the start");
});

// The Live window's "<way> settings" button closes the window and opens that plugin's settings.
document.querySelector(".shs.live .go").click(); await tick();
const setBtn = document.querySelector('.plpop [data-plgo="settings"]');
t("the Live window has the way's settings button", () => eq(!!setBtn, true, "button"));
setBtn?.click(); await tick();
t("that button closes the window and opens the plugin's settings", () => {
  eq(!!document.querySelector(".plpop"), false, "window still open");
  eq(window.KIRI_PLUGINS.state.set, "cloudflare-tunnel", "settings page");
});

show("settings");
window.KIRI_PLUGINS.state.set = "cloudflare-tunnel";
render(); await tick();
t("the plugin's page names its container and how long it's been up", () => {
  const el = document.querySelector('[data-plctr="kiri-plugin-cloudflare-tunnel-3"]');
  eq(!!el, true, "line");
  eq(el.textContent, "kiri-plugin-cloudflare-tunnel-3 · Up 4 minutes", "text");
});

report(R.some((r) => r.startsWith("FAIL")) ? R.filter((r) => r.startsWith("FAIL")) : ["PASS " + R.length + " plugin container and share cell checks"]);
})();
