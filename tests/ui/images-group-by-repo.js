// parity: macos windows linux
// window: 1100x600
// Images sharing a repository name are grouped into collapsible/expandable rows
// in the Images list (#1330). Single-tag repositories and untagged images stay
// as flat rows.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const now = Math.floor(Date.now() / 1000);
ui.vm = "running";
kiri.on({
  type: "lists",
  containers: [],
  images: [
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["nginx:alpine"], Size: 40_000_000, Created: now - 300, Pulled: now - 10 },
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["nginx:1.27-alpine"], Size: 40_000_000, Created: now - 300, Pulled: now - 20 },
    { Id: "sha256:" + "2".repeat(64), RepoTags: ["nginx:latest"], Size: 180_000_000, Created: now - 600, Pulled: now - 30 },
    { Id: "sha256:" + "3".repeat(64), RepoTags: ["redis:7"], Size: 110_000_000, Created: now - 900, Pulled: now - 40 },
    { Id: "sha256:" + "4".repeat(64), RepoTags: ["<none>:<none>"], Size: 15_000_000, Created: now - 1200, Pulled: now - 50 },
    { Id: "sha256:" + "5".repeat(64), RepoTags: [], Size: 10_000_000, Created: now - 1300, Pulled: now - 60 },
  ],
  volumes: [],
  networks: [],
});
show("images");

const grp = () => document.querySelector('#content tr.group[data-group="img:nginx"]');
const members = () => [...document.querySelectorAll("#content tr.row.member")];

t("multi-tag repository renders collapsible group row with deduplicated total size", () => {
  eq(!!grp(), true, "nginx group row exists");
  eq(grp().getAttribute("aria-expanded"), "true", "expanded by default");
  eq(grp().querySelector(".col-tag").textContent.trim(), "3 images", "image count");
  eq(grp().querySelector(".r.num").textContent.trim(), size(220_000_000), "deduplicated size");
  eq(members().map((r) => r.dataset.key), ["nginx:alpine", "nginx:1.27-alpine", "nginx:latest"], "member rows");
  eq(members().at(-1).querySelector(".tree").classList.contains("last"), true, "last member has tree.last");
});

t("single-tag repo and untagged images stay flat without a group row", () => {
  eq(!!document.querySelector('#content tr.group[data-group="img:redis"]'), false, "no redis group");
  eq(!!document.querySelector('#content tr[data-key="redis:7"]:not(.member)'), true, "redis flat");
  eq(!!document.querySelector(`#content tr[data-key="${"4".repeat(12)}"]:not(.member)`), true, "first untagged flat");
  eq(!!document.querySelector(`#content tr[data-key="${"5".repeat(12)}"]:not(.member)`), true, "second untagged flat");
});

t("clicking group header collapses and re-expands member rows", () => {
  grp().click();
  eq(grp().getAttribute("aria-expanded"), "false", "collapsed");
  eq(members().length, 0, "member rows hidden");
  eq(!!document.querySelector('#content tr[data-key="redis:7"]'), true, "other rows remain");

  grp().click();
  eq(grp().getAttribute("aria-expanded"), "true", "re-expanded");
  eq(members().length, 3, "member rows restored");
});

t("active filter auto-expands a collapsed group when a tag matches", () => {
  grp().click();
  eq(members().length, 0, "collapsed before filter");
  ui.filter = "nginx";
  render();
  eq(members().length, 3, "expanded while filtered");
  ui.filter = "";
  render();
  eq(members().length, 0, "returns to collapsed after clearing filter");
});

report(R);
