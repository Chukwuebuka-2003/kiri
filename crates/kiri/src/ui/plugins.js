/* Kiri plugin runtime for the window (api/plugins.md §3, §5).
   Spliced into index.html by assemble.rs and scripts/ui-test.py.
   Plugins never ship HTML: every place (A-N, settings, install prompt, manager)
   is rendered here in Kiri's own classes and tokens from plain JSON data. */
(() => {
"use strict";

const TONE = { good: "good", warning: "warning", bad: "bad", plain: "plain", info: "info" };
const PLACE_NAMES = {
  A: "Status bar note", B: "Menu items", C: "Tab or line on a page",
  D: "A page in the sidebar", E: "Its own section",
  F: "A choice in Share, Deploy or Scan", G: "Settings pane",
  H: "Column in a list", K: "Checks before pull, build or run", N: "Notices",
};

const P = {
  list: [],
  byId: {},
  folded: new Set(),
  pinned: new Set((() => { try { return JSON.parse(localStorage.getItem("kiri.pl.pinned") || "[]"); } catch { return []; } })()),
  shareFilter: "", // "" = Kiri Share, or "<pluginId>"
  shareTunnels: {}, // containerName -> [{ pluginId, label }]
  setFolded: false,
  hidden: new Set(),
  page: null,      // null | "plugins" | "plugins:activity" | "<id>" | "<id>:<pageId>"
  mgrTab: "installed",
  tab: null,       // null | "<id>|<tabId>"
  set: null,       // null | "<id>"
  panel: null,
  reqSeq: 1,
  pending: new Map(), // reqId -> { resolve, reject }
  cache: new Map(),   // cacheKey -> { state: "loading"|"ok"|"err", data, error }
  activity: [],
  catalog: [],
  search: "",
  filter: "all", // "all" | "providers" | "tools" | "activity"
  setErrors: {},
};

const plEsc = (s) => esc(String(s ?? ""));
const ic = (name, cls = "i") => `<svg class="${cls}" viewBox="0 0 256 256" aria-hidden="true"><path d="${PH[name] || PH.plug}"/></svg>`;
const enabled = () => P.list.filter((p) => p.on);
const ctrOf = (id) => (ui.containers || []).find((c) => c.Id === id || c.Names?.[0] === "/" + id);
const cname = (c) => (c?.Names?.[0] || c?.Id?.slice(0, 12) || "").replace(/^\//, "");

/* ---------- CSS for plugin places (uses Kiri's design tokens) ---------- */
const css = document.createElement("style");
css.textContent = `
.plmark{display:inline-grid;place-items:center;width:var(--ps);height:var(--ps);border-radius:calc(var(--ps)*.28);background:color-mix(in srgb,var(--pc) 18%,transparent);color:var(--pc);flex:none;box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--pc) 38%,transparent)}
.plmark svg{width:64%;height:64%;fill:currentColor}
.plmark svg.stroke{fill:none;stroke:currentColor;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}
.plmark b{font:700 calc(var(--ps)*.46)/1 var(--ui-font);color:var(--pc);letter-spacing:-.02em}
nav button .plmark{margin-inline:0}
.navlabel .plmark{margin-inline-end:7px}
.navlabel.plsec{display:flex;align-items:center}
.navlabel.plsec .plcaret{margin-inline-start:6px;color:var(--faint);font-size:var(--fs-small);text-transform:none}
nav.plside[hidden]{display:none}
#statusbar .plnote{display:inline-flex;align-items:center;gap:6px}
#statusbar .plnote i.t{width:6px;height:6px;border-radius:50%;display:inline-block}
#statusbar .plnote i.t.good{background:var(--moss)} #statusbar .plnote i.t.warning{background:var(--sun)} #statusbar .plnote i.t.bad{background:var(--red)} #statusbar .plnote i.t.info{background:var(--blue)}
#statusbar .plnote.warning span{color:var(--sun-text)} #statusbar .plnote.bad span{color:var(--red-text)}
#statusbar .plmore{font-weight:600}
.plpanel{position:fixed;z-index:9;width:300px;max-width:calc(100vw - 16px);background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:0 14px 40px rgba(0,0,0,.35);padding:12px 12px 10px;display:grid;gap:8px}
.plpanel .ph{display:flex;align-items:center;gap:8px;font-weight:600}
.plpanel .ph small{margin-inline-start:auto;color:var(--faint);font-weight:500;font-size:var(--fs-small);background:color-mix(in srgb,var(--text) 6%,transparent);padding:1px 6px;border-radius:4px}
.plpanel ul{list-style:none;padding:0;margin:0;display:grid;gap:5px}
.plpanel li{display:flex;gap:8px;align-items:baseline;color:var(--text);word-break:break-word;overflow-wrap:anywhere}
.plpanel li::before{content:"";width:5px;height:5px;border-radius:50%;background:var(--faint);flex:none;transform:translateY(-2px)}
.plpanel li.good::before{background:var(--moss)} .plpanel li.warning::before{background:var(--sun)} .plpanel li.bad::before{background:var(--red)} .plpanel li.info::before{background:var(--blue)}
.plpanel .pb{display:flex;gap:6px;justify-content:flex-end;padding-top:2px}
.plpanel .pfoot{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:var(--fs-small);color:var(--faint);border-top:1px solid var(--line);padding-top:7px}
.plpanel .pfoot .pa{display:inline-flex;gap:10px}
.plpanel .pfoot button{background:none;border:0;padding:0;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer}
.plpanel .pfoot button:hover{color:var(--text)}
.menu .plsep{height:1px;background:var(--line);margin:4px 6px}
.menu button.plitem,.menu button.plsub{display:flex;align-items:center;gap:8px}
.menu button.plsub::after{content:"›";margin-inline-start:auto;color:var(--faint);padding-inline-start:16px}
.menu.plsubmenu{z-index:8}
.menu button .kiriown{width:14px;height:14px;fill:var(--muted);flex:none}
.menu button small{color:var(--faint);margin-inline-start:auto;padding-inline-start:12px;font-size:var(--fs-small)}
.dtabs > button[data-pltab],.bl-tabs > button[data-pltab]{display:inline-flex;align-items:center;gap:6px}
.dfacts .plfact dt{display:flex;align-items:center;gap:6px}
.plheadfact{display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted);font-size:var(--fs-small);white-space:nowrap}
.plheadfact.good{color:var(--moss)} .plheadfact.warning{color:var(--sun-text)} .plheadfact.bad{color:var(--red-text)}
th.plcol .plth{display:inline-flex;align-items:center;gap:5px}
.plbadge{display:inline-flex;align-items:center;height:20px;padding:0 7px;border-radius:5px;font:600 var(--fs-small)/1 var(--ui-font);white-space:nowrap;background:color-mix(in srgb,var(--text) 7%,transparent);color:var(--muted)}
.plbadge.good{background:color-mix(in srgb,var(--moss) 16%,transparent);color:var(--moss)}
.plbadge.warning{background:color-mix(in srgb,var(--sun) 18%,transparent);color:var(--sun-text)}
.plbadge.bad{background:color-mix(in srgb,var(--red) 16%,transparent);color:var(--red-text)}
.plbadge.info{background:color-mix(in srgb,var(--blue) 16%,transparent);color:var(--blue-light)}
.plbody{display:grid;gap:14px;padding-bottom:24px;max-width:1100px}
.plbody h3.plh{font:600 var(--fs-head)/1.3 var(--ui-font);margin:6px 0 -6px;display:flex;align-items:baseline;gap:8px}
.plbody h3.plh small{font:400 var(--fs) var(--ui-font);color:var(--muted)}
.plbody p.pltext{color:var(--muted);max-width:720px;line-height:1.5}
.plnotice{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:8px;border:1px solid var(--line);background:var(--panel)}
.plnotice::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--faint);flex:none}
.plnotice.good::before{background:var(--moss)} .plnotice.warning::before{background:var(--sun)} .plnotice.bad::before{background:var(--red)} .plnotice.info::before{background:var(--blue)}
.plnotice.warning{border-color:color-mix(in srgb,var(--sun) 40%,var(--line))} .plnotice.bad{border-color:color-mix(in srgb,var(--red) 45%,var(--line))}
.plnotice span{flex:1}
.pltiles{display:grid;grid-template-columns:repeat(var(--n),minmax(0,1fr));gap:10px}
.pltiles .scard{display:grid;gap:3px;padding:11px 13px;border:1px solid var(--line);border-radius:9px;background:var(--panel)}
.pltiles .scard .k{color:var(--muted);font-size:var(--fs-small)}
.pltiles .scard b{font:600 var(--fs-title)/1.2 var(--ui-font)}
.pltiles .scard b.good{color:var(--moss)} .pltiles .scard b.warning{color:var(--sun-text)} .pltiles .scard b.bad{color:var(--red-text)} .pltiles .scard b.info{color:var(--blue-light)}
.pltiles .scard .sub{color:var(--faint);font-size:var(--fs-small)}
.pltable{width:100%;border-collapse:collapse;table-layout:auto}
.pltable th{text-align:start;font:600 var(--fs-small) var(--ui-font);color:var(--faint);text-transform:uppercase;letter-spacing:.05em;padding:0 10px 8px;border-bottom:1px solid var(--line)}
.pltable td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
.pltable tr:hover td{background:var(--row-hover)}
.pltable td.ra,.pltable th.ra{text-align:end;width:1%}
.pltable td .link{color:var(--blue-light);cursor:pointer;background:none;border:0;padding:0;font:inherit}
.pllog{font:var(--fs-log) var(--mono-font);background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px;max-height:280px;overflow:auto;display:grid;gap:2px;-webkit-user-select:text;user-select:text}
.pllog .lw{color:var(--sun-text)} .pllog .le{color:var(--red-text)}
.pllog .follow{color:var(--moss);font-family:var(--ui-font);font-size:var(--fs-small);margin-top:4px}
.plbtns{display:flex;gap:8px;flex-wrap:wrap}
.plform{display:grid;gap:0;border:1px solid var(--line);border-radius:9px;background:var(--panel);padding:4px 14px}
.plform .pref{border-bottom:1px solid var(--line)}
.plform .pref:last-of-type{border-bottom:0}
.plform .fsub{display:flex;justify-content:flex-end;gap:8px;padding:10px 0}
.plcols{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:16px;align-items:start}
.plcols > div{display:grid;gap:14px}
.plby{display:flex;align-items:center;gap:7px;color:var(--faint);font-size:var(--fs-small);margin-top:-4px}
.plby b{color:var(--muted);font-weight:600}
.plempty{display:grid;place-items:center;text-align:center;padding:48px 0;gap:8px;color:var(--muted)}
.plempty h3{color:var(--text);font:600 var(--fs-head) var(--ui-font)}
.plswitch{width:30px;height:18px;border-radius:9px;background:var(--line);position:relative;border:0;cursor:pointer;flex:none}
.plswitch::after{content:"";position:absolute;top:2px;inset-inline-start:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:inset-inline-start .15s}
.plswitch[aria-checked=true]{background:var(--blue)} .plswitch[aria-checked=true]::after{inset-inline-start:14px}
.toast.pltoast{grid-template-columns:auto minmax(0,1fr)}
.toast.pltoast .plth{display:flex;align-items:center;gap:7px;font-weight:600;margin-bottom:2px}
.toast.pltoast .plth small{color:var(--faint);font-weight:500}
.plprompt{width:520px;max-width:calc(100vw - 40px);background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plprompt .h{display:flex;gap:12px;align-items:center}
.plprompt .h h3{font:600 var(--fs-title)/1.2 var(--ui-font)}
.plprompt .h p{color:var(--muted);font-size:var(--fs-small);margin-top:3px}
.plprompt .lbl{font:600 var(--fs-small) var(--ui-font);color:var(--faint);text-transform:uppercase;letter-spacing:.05em}
.plprompt ul{list-style:none;padding:0;margin:0;display:grid;gap:7px}
.plprompt li{display:flex;gap:9px;align-items:flex-start;line-height:1.4}
.plprompt li svg{width:15px;height:15px;fill:var(--muted);flex:none;margin-top:1px}
.plprompt .sep{border-top:1px solid var(--line)}
.plprompt .f{display:flex;gap:8px;justify-content:flex-end;align-items:center}
.plprompt .f .grow{flex:1;color:var(--faint);font-size:var(--fs-small)}
.plcheck{width:440px;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plcheck h3{font:600 var(--fs-head)/1.3 var(--ui-font)}
.plcheck .why{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:9px;border:1px solid var(--line);background:var(--raised)}
.plcheck .why.block{border-color:color-mix(in srgb,var(--red) 45%,var(--line))}
.plcheck .why.warn{border-color:color-mix(in srgb,var(--sun) 45%,var(--line))}
.plcheck .f{display:flex;gap:8px;justify-content:flex-end}
.plmodal{width:520px;max-width:calc(100vw - 40px);max-height:85vh;overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plmodal .mh{display:flex;align-items:center;gap:10px}
.plmodal .mh h3{font:600 var(--fs-title)/1.2 var(--ui-font);margin:0}
.plmodal .mh small{display:block;color:var(--muted);font-size:var(--fs-small);margin-top:2px}
.plmodal .mh .x{margin-inline-start:auto}
.plmgr .who{display:flex;align-items:center;gap:10px}
.plmgr .who small{display:block;color:var(--faint);font-size:var(--fs-small)}
.plmgr tr.plclick{cursor:pointer}
.pltop{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}
.plsearch{flex:1;min-width:180px;position:relative;display:flex;align-items:center}
.plsearch svg{position:absolute;inset-inline-start:10px;width:14px;height:14px;fill:var(--faint);pointer-events:none}
.plsearch input{width:100%;height:32px;padding:0 10px 0 30px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:400 var(--fs) var(--ui-font)}
.plsearch input:focus{outline:none;border-color:var(--blue)}
.plsechd{display:flex;align-items:center;justify-content:space-between;margin:10px 0 4px}
.plsechd h4{font:600 var(--fs) var(--ui-font);color:var(--text);margin:0}
.plsechd span{font-size:var(--fs-small);color:var(--faint)}
.plyours{display:grid;gap:2px}
.plcard{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:10px;cursor:pointer;transition:background .12s;border:1px solid transparent;text-align:start;background:transparent;width:100%}
.plcard:hover{background:var(--row-hover)}
.plcard .meta{min-width:0;flex:1;display:grid;gap:2px}
.plcard .name{font:600 var(--fs)/1.25 var(--ui-font);color:var(--text);display:flex;align-items:center;gap:6px}
.plcard .desc{font-size:var(--fs-small);color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.plcard .sub{font-size:var(--fs-small);color:var(--faint)}
.plcard .acts{display:inline-flex;align-items:center;gap:8px;flex:none}
.plgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 14px}
@media (max-width:720px){.plgrid{grid-template-columns:1fr}}
.plset-sub{display:grid;gap:2px;padding-inline-start:18px;margin:2px 0 4px}
.plset-sub[hidden]{display:none}
.plset-sub button{font-size:var(--fs-small);padding-block:5px}
.plset-caret{margin-inline-start:4px;color:var(--faint);font-size:var(--fs-small)}
.plshots{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin:4px 0 8px}
.plshot{border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--panel);cursor:zoom-in;padding:0;display:block;width:100%}
.plshot img{display:block;width:100%;height:auto}
.pllightbox{max-width:min(92vw,960px);max-height:88vh;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;box-shadow:0 24px 64px rgba(0,0,0,.55);display:grid}
.pllightbox img{display:block;max-width:100%;max-height:80vh;object-fit:contain}
.pllightbox .f{display:flex;justify-content:flex-end;padding:10px 14px;border-top:1px solid var(--line)}
.plchips{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0 6px}
.plchips span{font-size:var(--fs-small);padding:3px 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:var(--panel)}
.pldetail-sec{margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.pldetail-sec h4{font:600 var(--fs-small) var(--ui-font);text-transform:uppercase;letter-spacing:.05em;color:var(--faint);margin:0 0 8px}
.pldgrid{display:grid;grid-template-columns:minmax(0,1fr) 220px;gap:24px;align-items:start}
@media (max-width:780px){.pldgrid{grid-template-columns:1fr}}
.pldside{display:grid;gap:14px;font-size:var(--fs-small)}
.pldside .k{color:var(--faint);font-weight:600;margin-bottom:3px}
.pldside .v{color:var(--text);line-height:1.45}
.pldside a,.pldside button.lnk{color:var(--blue-light);background:none;border:0;padding:0;font:inherit;cursor:pointer;text-align:start;display:block;margin-top:3px}
.pldside button.lnk:hover{text-decoration:underline}
.plback{display:inline-flex;align-items:center;gap:6px;background:none;border:0;padding:0;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer;margin-bottom:6px}
.plback:hover{color:var(--text)}
.plperms-inline{list-style:none;padding:0;margin:0;display:grid;gap:5px;color:var(--muted);font-size:var(--fs-small)}
.plperms-inline li{display:flex;align-items:center;gap:7px}
.plperms-inline li svg{width:13px;height:13px;fill:var(--faint);flex:none}
.plplaces{display:flex;gap:4px;flex-wrap:wrap}
.plplaces span{font:600 10.5px/1 var(--ui-font);padding:3px 5px;border-radius:4px;background:color-mix(in srgb,var(--text) 7%,transparent);color:var(--muted)}
.plerr{color:var(--red-text);font-size:var(--fs-small);margin-top:2px}
.pl-shwrap{display:inline-flex;align-items:center;gap:4px;max-width:100%}
.pl-shcaret{opacity:.65;font-size:var(--fs-small);margin-left:2px;line-height:1}
.pl-shtag{display:inline-flex;align-items:center;gap:4px;height:22px;padding:0 7px;border-radius:6px;border:1px solid color-mix(in srgb,var(--green,#3ecf8e) 30%,transparent);background:color-mix(in srgb,var(--green,#3ecf8e) 12%,transparent);color:var(--text);font:500 11.5px/1 var(--ui-font);cursor:pointer;white-space:nowrap}
.pl-shtag:hover{background:color-mix(in srgb,var(--green,#3ecf8e) 20%,transparent)}
.pl-shadd{display:inline-flex;align-items:center;justify-content:center;gap:2px;height:22px;padding:0 5px;border-radius:6px;border:1px solid var(--line);background:transparent;color:var(--muted);font:600 11px/1 var(--ui-font);cursor:pointer}
.pl-shadd:hover{color:var(--text);background:color-mix(in srgb,var(--text) 7%,transparent)}
`;
document.head.append(css);

/* ---------- Marks & wildcards ---------- */
const PL_ICONS = {
  "shield-ban": `<path d="M12 2 4 5v6c0 5 3.5 9.4 8 11 4.5-1.6 8-6 8-11V5l-8-3Z"/><path d="m9 9 6 6"/>`,
  pulse: `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>`,
  database: `<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/>`,
  globe: `<circle cx="12" cy="12" r="9"/><path d="M2 12h20"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18"/>`,
  bolt: `<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>`,
  plug: `<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>`,
};

function plMark(p, size = 16) {
  const m = p?.mark || {};
  const col = /^#[0-9a-f]{6}$/i.test(String(m.colour || "")) ? m.colour : "#5E6773";
  const safeSvg = typeof m.svg === "string" && /^<path d="[MmLlHhVvCcSsQqTtAaZz0-9.,\-+eE ]+"\/>$/.test(m.svg);
  const inner = safeSvg
    ? `<svg viewBox="${plEsc(m.vb || "0 0 24 24")}" aria-hidden="true">${m.svg}</svg>`
    : m.icon && PL_ICONS[m.icon]
      ? `<svg class="stroke" viewBox="0 0 24 24" aria-hidden="true">${PL_ICONS[m.icon]}</svg>`
      : m.icon && PH[m.icon]
        ? `<svg viewBox="0 0 256 256" aria-hidden="true"><path d="${PH[m.icon]}"/></svg>`
        : `<b>${plEsc((m.letters || (p?.name || "P").slice(0, 2)).slice(0, 2))}</b>`;
  return `<span class="plmark" style="--pc:${col};--ps:${size}px" title="${plEsc(p?.name || "")}">${inner}</span>`;
}

// Linear-time case-insensitive wildcard match (no regexes, immune to ReDoS / unescaped '?').
function globMatch(pat, text) {
  if (!pat) return true;
  const p = String(pat).toLowerCase(), s = String(text || "").toLowerCase();
  let pi = 0, si = 0, star = -1, match = 0;
  while (si < s.length) {
    if (pi < p.length && p[pi] === s[si]) { pi++; si++; }
    else if (pi < p.length && p[pi] === "*") { star = pi++; match = si; }
    else if (star !== -1) { pi = star + 1; si = ++match; }
    else return false;
  }
  while (pi < p.length && p[pi] === "*") pi++;
  return pi === p.length;
}

function matchesWhen(when, kind, target) {
  if (!when) return true;
  if (when.image && !globMatch(when.image, target?.Image || target?.image || target?.ref || "")) return false;
  if (when.name && !globMatch(when.name, kind === "container" ? cname(target) : (target?.name || target?.ref || ""))) return false;
  if (when.state && !globMatch(when.state, target?.State || target?.state || "")) return false;
  if (when.label) {
    const labels = target?.Labels || target?.labels || {};
    const eq = when.label.indexOf("=");
    if (eq >= 0) {
      const k = when.label.slice(0, eq), v = when.label.slice(eq + 1);
      if (!globMatch(v, labels[k] ?? "")) return false;
    } else if (!(when.label in labels)) return false;
  }
  return true;
}

function toTargetPayload(kind, target) {
  if (kind === "container" && target) {
    return {
      kind: "container",
      id: target.Id || target.id || "",
      name: cname(target),
      image: target.Image || target.image || "",
      state: target.State || target.state || "",
      labels: target.Labels || target.labels || {},
      ports: (target.Ports || []).map((x) => ({ public: x.PublicPort || 0, private: x.PrivatePort || 0, type: x.Type || "tcp" })),
      project: target.Labels?.["com.docker.compose.project"] || "",
    };
  }
  if (kind === "compose-project") {
    const services = (ui.containers || [])
      .filter((c) => c.Labels?.["com.docker.compose.project"] === target?.name)
      .map((c) => c.Labels?.["com.docker.compose.service"] || cname(c));
    return { kind: "compose-project", name: target?.name || "", services: [...new Set(services)] };
  }
  if (kind === "image") {
    return { kind: "image", id: target?.Id || target?.id || "", ref: target?.ref || target?.name || "", size: target?.Size || target?.size || 0 };
  }
  if (["volume", "network", "build", "pod", "service"].includes(kind) && target) {
    return { kind, id: target.id || target.Id || target.name || "", name: target.name || target.id || "" };
  }
  return null;
}

function lettersOf(p) {
  const pl = p.places || {}, L = [];
  if (pl.status) L.push("A");
  if (pl.actions?.length) L.push("B");
  if (pl.tabs?.length || pl.facts?.length) L.push("C");
  if (pl.page) L.push("D");
  if (pl.section) L.push("E");
  if (pl.share?.length || pl.deploy?.length || pl.scan?.length) L.push("F");
  if (p.settings?.length) L.push("G");
  if (pl.columns?.length) L.push("H");
  if (pl.checks?.length) L.push("K");
  if (pl.notices) L.push("N");
  return L;
}

/* ---------- Host bridge (send / job) ---------- */
function sendPlugin(action, id = "", value = {}) {
  send("plugin", { action, id, value });
}

function callJob(pluginId, job) {
  const req = `r${P.reqSeq++}`;
  return new Promise((resolve, reject) => {
    P.pending.set(req, { resolve, reject });
    sendPlugin("job", pluginId, { ...job, req });
    setTimeout(() => {
      if (P.pending.has(req)) {
        P.pending.delete(req);
        reject(new Error("Plugin timed out"));
      }
    }, 62000);
  });
}

function cachedJob(key, pluginId, job) {
  const hit = P.cache.get(key);
  if (hit) return hit;
  const entry = { state: "loading", data: null, error: "" };
  P.cache.set(key, entry);
  callJob(pluginId, job).then(
    (res) => { entry.state = "ok"; entry.data = res; render(); },
    (err) => { entry.state = "err"; entry.error = String(err?.message || err || "Failed"); render(); }
  );
  return entry;
}

function invalidateCache(prefix) {
  if (!prefix) { P.cache.clear(); return; }
  for (const k of [...P.cache.keys()]) {
    if (k.startsWith(prefix)) P.cache.delete(k);
  }
}

/* ---------- Blocks renderer (api/plugins.md §3) ---------- */
function renderCell(c, p) {
  if (c == null) return "";
  if (typeof c !== "object") return plEsc(c);
  if (c.badge != null) return `<span class="plbadge ${TONE[c.tone] || ""}">${plEsc(c.badge)}</span>`;
  if (c.mono != null) return `<span class="mono">${plEsc(c.mono)}</span>`;
  if (c.link != null) return `<button class="link" data-plgo="${plEsc(c.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(c.link)}</button>`;
  if (c.muted != null) return `<span class="muted">${plEsc(c.muted)}</span>`;
  if (c.text != null) return `<b>${plEsc(c.text)}</b>${c.sub ? `<div class="muted" style="font-size:var(--fs-small)">${plEsc(c.sub)}</div>` : ""}`;
  return "";
}

function settingVisible(f, vals) {
  if (!f.when || typeof f.when !== "object") return true;
  return Object.entries(f.when).every(([k, want]) => String(vals[k] ?? "") === String(want ?? ""));
}

function renderField(f, errMsg, allowSecret = false, allVals = null) {
  if (allVals && !settingVisible(f, allVals)) return "";
  const k = plEsc(f.key);
  let ctl = "";
  if (f.type === "switch") {
    ctl = `<button type="button" class="plswitch" role="switch" aria-checked="${f.value ? "true" : "false"}" data-plfield="${k}" data-plswitch></button>`;
  } else if (f.type === "choice" && f.style === "segmented") {
    ctl = `<div class="seg" role="radiogroup" data-plseg="${k}"><input type="hidden" data-plfield="${k}" value="${plEsc(f.value ?? "")}">${(f.choices || []).map((c) => `<button type="button" class="${c === f.value ? "on" : ""}" data-plsegopt="${plEsc(c)}">${plEsc(c)}</button>`).join("")}</div>`;
  } else if (f.type === "choice") {
    ctl = `<select class="field" data-plfield="${k}" style="height:32px;border-radius:9px;border:1px solid var(--line);background:var(--panel);color:var(--text);padding:0 8px">${(f.choices || []).map((c) => `<option value="${plEsc(c)}" ${c === f.value ? "selected" : ""}>${plEsc(c)}</option>`).join("")}</select>`;
  } else if (f.type === "secret" && allowSecret) {
    ctl = `<span style="display:flex;gap:6px;align-items:center"><input class="field" type="password" data-plfield="${k}" data-plsecret="1" value="" placeholder="${f.set ? "Enter new secret to replace" : "Paste a token"}" style="width:220px"><span class="plbadge ${f.set ? "good" : ""}">${f.set ? "In Keychain" : "Not set"}</span></span>`;
  } else {
    const t = f.type === "number" ? "number" : f.type === "url" ? "url" : "text";
    ctl = `<input class="field" type="${t}" data-plfield="${k}" value="${plEsc(f.value ?? "")}" style="width:${f.type === "number" ? 96 : 260}px">`;
  }
  const whenAttr = f.when && Object.keys(f.when).length ? ` data-plwhen="${plEsc(JSON.stringify(f.when))}"` : "";
  return `<div class="pref"${whenAttr}><span class="t">${plEsc(f.label)}</span><span class="d">${plEsc(f.help || "")}${errMsg ? `<div class="plerr">${plEsc(errMsg)}</div>` : ""}</span>${ctl}</div>`;
}

function renderGroupedSettings(p, errs) {
  const fields = p.settings || [];
  if (!fields.length) return "";
  const vals = Object.fromEntries(fields.map((f) => [f.key, f.value]));
  const groups = p.groups || [];
  let html = "";
  if (p.account?.service) {
    const secField = p.account.secret ? fields.find((f) => f.key === p.account.secret) : null;
    const connected = secField ? !!secField.set : false;
    html += `<div class="pref"><span class="t">${plEsc(p.account.service)} account</span><span class="d">${connected ? "Credentials stored in Keychain." : "Connect your account to enable named tunnels and zone sync."}</span><span style="display:inline-flex;align-items:center;gap:8px"><span class="plbadge ${connected ? "good" : ""}">${connected ? "Connected" : "Not connected"}</span>${p.account.check && p.on ? `<button type="button" class="btn sm" data-placctcheck="${plEsc(p.id)}">Check</button>` : ""}</span></div>`;
  }
  const ungrouped = fields.filter((f) => !f.group);
  html += ungrouped.map((f) => renderField(f, errs[f.key], true, vals)).join("");
  for (const g of groups) {
    const gf = fields.filter((f) => f.group === g.id);
    if (!gf.length) continue;
    html += `<div style="margin-top:12px;font:600 var(--fs-small) var(--ui-font);color:var(--faint);text-transform:uppercase;letter-spacing:.05em">${plEsc(g.title)}</div>`;
    html += gf.map((f) => renderField(f, errs[f.key], true, vals)).join("");
  }
  return html;
}

function renderBlocks(list, p) {
  return (list || []).map((b) => {
    if (!b || typeof b !== "object") return "";
    if (b.h) return `<h3 class="plh">${plEsc(b.h)}${b.sub ? `<small>${plEsc(b.sub)}</small>` : ""}</h3>`;
    if (b.text) return `<p class="pltext">${plEsc(b.text)}</p>`;
    if (b.notice) {
      return `<div class="plnotice ${TONE[b.tone] || ""}"><span>${plEsc(b.notice)}</span>${b.button ? `<button class="btn sm" data-plgo="${plEsc(b.button.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(b.button.label)}</button>` : ""}</div>`;
    }
    if (Array.isArray(b.tiles) && b.tiles.length) {
      const items = b.tiles.slice(0, 4);
      return `<div class="pltiles" style="--n:${items.length}">${items.map((t) => `<div class="scard"><span class="k">${plEsc(t.k)}</span><b class="num ${TONE[t.tone] || ""}">${plEsc(t.v)}</b>${t.sub ? `<span class="sub">${plEsc(t.sub)}</span>` : ""}</div>`).join("")}</div>`;
    }
    if (Array.isArray(b.facts) && b.facts.length) {
      return `<dl class="dfacts">${b.facts.slice(0, 24).map(([k, v]) => `<div><dt>${plEsc(k)}</dt><dd>${typeof v === "object" ? renderCell(v, p) : plEsc(v)}</dd></div>`).join("")}</dl>`;
    }
    if (b.table) {
      const t = b.table, cols = (t.cols || []).slice(0, 8), rows = (t.rows || []).slice(0, 500), right = t.right || [];
      if (!rows.length && t.empty) return `<p class="pltext">${plEsc(t.empty)}</p>`;
      const hasMenu = rows.some((r) => Array.isArray(r.menu) && r.menu.length);
      return `<table class="pltable"><thead><tr>${cols.map((c, i) => `<th class="${right.includes(i) ? "ra" : ""}">${plEsc(c)}</th>`).join("")}${hasMenu ? `<th class="ra"></th>` : ""}</tr></thead><tbody>${rows.map((r, ri) => {
        const cells = Array.isArray(r) ? r : (r.cells || []);
        const menu = Array.isArray(r.menu) ? r.menu : [];
        return `<tr>${cells.slice(0, cols.length).map((c, i) => `<td class="${right.includes(i) ? "ra num" : ""}">${renderCell(c, p)}</td>`).join("")}${hasMenu ? `<td class="ra">${menu.length ? `<button class="btn sm more" data-plrowmenu="${plEsc(p?.id || "")}" data-plmenujson="${plEsc(JSON.stringify(menu))}" aria-label="More">⋯</button>` : ""}</td>` : ""}</tr>`;
      }).join("")}</tbody></table>`;
    }
    if (Array.isArray(b.log)) {
      const lines = b.log.slice(-2000);
      return `<div class="pllog" role="log">${lines.map((l) => {
        const s = String(l), cls = /ERROR|FATAL|panic/.test(s) ? "le" : /WARN/.test(s) ? "lw" : "";
        return `<div class="${cls}">${plEsc(s)}</div>`;
      }).join("")}${b.follow ? `<div class="follow">● Following</div>` : ""}</div>`;
    }
    if (Array.isArray(b.buttons)) {
      return `<div class="plbtns">${b.buttons.slice(0, 3).map((x) => `<button class="btn sm ${x.primary ? "primary" : ""}" data-plgo="${plEsc(x.go || "")}" data-plask="${plEsc(x.ask || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(x.label)}</button>`).join("")}</div>`;
    }
    if (b.form) {
      const f = b.form;
      return `<form class="plform" data-plform="${plEsc(f.id || "")}" data-plowner="${plEsc(p?.id || "")}">${(f.fields || []).map((fld) => renderField(fld)).join("")}<div class="fsub"><button type="submit" class="btn sm primary">${plEsc(f.submit || "Save")}</button></div></form>`;
    }
    if (b.empty) {
      return `<div class="plempty">${plMark(p, 36)}<h3>${plEsc(b.empty.title)}</h3>${b.empty.text ? `<p>${plEsc(b.empty.text)}</p>` : ""}${b.empty.button ? `<button class="btn primary" data-plgo="${plEsc(b.empty.button.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(b.empty.button.label)}</button>` : ""}</div>`;
    }
    if (Array.isArray(b.cols)) {
      return `<div class="plcols">${b.cols.slice(0, 2).map((col) => `<div>${renderBlocks(col, p)}</div>`).join("")}</div>`;
    }
    return "";
  }).join("");
}

/* ---------- A: Status bar notes ---------- */
function renderStatusNotes() {
  const sb = $("statusbar");
  if (!sb) return;
  sb.querySelectorAll(".plnote, .plmore, .plnsep").forEach((e) => e.remove());
  const notes = enabled().filter((p) => p.places?.status && p.status && p.status.text && !P.hidden.has(p.id + ":note"));
  if (!notes.length) return;
  const vm = [...sb.querySelectorAll(".item")].find((x) => x.querySelector("i.dot"));
  const shown = notes.slice(0, notes.length > 3 ? 2 : 3), more = notes.length - shown.length;
  const html = shown.map((p) => {
    const s = p.status;
    return `<button class="item plnote ${TONE[s.tone] || ""}" data-plnote="${plEsc(p.id)}" title="${plEsc(p.name)}: ${plEsc(s.text)}">${plMark(p, 15)}<span>${plEsc(s.text.slice(0, 24))}</span></button><span class="sep plnsep">·</span>`;
  }).join("") + (more ? `<button class="item plmore" data-plnotemore title="${more} more plugin notes">+${more}</button><span class="sep plnsep">·</span>` : "");
  const tmp = document.createElement("template");
  tmp.innerHTML = html;
  sb.insertBefore(tmp.content, vm || null);
}

function openNotePanel(anchor, plugins) {
  closePanel();
  const el = document.createElement("div");
  el.className = "plpanel";
  el.setAttribute("role", "dialog");
  el.innerHTML = plugins.map((p) => {
    const s = p.status || {};
    const lines = s.lines?.length ? s.lines.slice(0, 5) : [{ text: s.text || "", tone: s.tone || "plain" }];
    return `<div class="ph">${plMark(p, 18)}<span>${plEsc(p.name)}</span><small>${plEsc(p.publisher || "local")}</small></div>
      <ul>${lines.map((l) => `<li class="${TONE[l.tone] || ""}">${plEsc(l.text || "")}</li>`).join("")}</ul>
      ${s.buttons?.length ? `<div class="pb">${s.buttons.slice(0, 2).map((b, i) => `<button class="btn sm ${i === s.buttons.length - 1 ? "primary" : ""}" data-plgo="${plEsc(b.go)}" data-plowner="${plEsc(p.id)}">${plEsc(b.label)}</button>`).join("")}</div>` : ""}`;
  }).join(`<div class="plsep" style="height:1px;background:var(--line)"></div>`) + (plugins.length === 1
    ? `<div class="pfoot"><span>${plEsc(plugins[0].status?.text || "")}</span><div class="pa"><button type="button" data-plhide="${plEsc(plugins[0].id)}:note" data-plclose>Hide</button><button type="button" data-plopen="${plEsc(plugins[0].id)}" data-plclose>Settings</button></div></div>`
    : `<div class="pfoot"><span>Right-click a note to hide it.</span></div>`);
  document.body.append(el);
  const r = anchor.getBoundingClientRect();
  const w = el.offsetWidth || 300;
  const h = el.offsetHeight || 120;
  el.style.left = `${Math.max(8, Math.min(r.right - w, innerWidth - w - 8))}px`;
  el.style.top = `${Math.max(8, r.top - h - 8)}px`;
  P.panel = el;
}

function closePanel() {
  P.panel?.remove();
  P.panel = null;
}

function savePinned() {
  try { localStorage.setItem("kiri.pl.pinned", JSON.stringify([...P.pinned])); } catch {}
}

/* ---------- Sidebar: opt-in only (no PLUGINS section; individual pinned rows only) ---------- */
function renderSidebar() {
  document.querySelectorAll(".plside").forEach((e) => e.remove());

  // If any share-provider plugin is enabled, ensure Share is reachable in the sidebar.
  const shareProviders = enabled().filter((p) => p.places?.share?.length);
  const shareBtn = document.querySelector('aside nav button[data-view="share"]');
  if (shareBtn && shareProviders.length) shareBtn.classList.remove("shareonly");

  // Only plugins the user explicitly pinned ("Show in sidebar") appear in the Kiri nav,
  // with no separate PLUGINS section header.
  const pinned = enabled().filter((p) => P.pinned.has(p.id) && (p.places?.page || p.places?.section));
  const kiriNav = document.querySelector('aside nav button[data-view="usb"]')?.closest("nav");
  if (pinned.length && kiriNav) {
    const rows = pinned.map((p) => {
      const sec = p.places?.section;
      const pg = p.places?.page;
      const label = sec ? sec.name : pg.label;
      const target = sec && sec.pages?.length ? `${p.id}:${sec.pages[0].id}` : p.id;
      const count = sec
        ? sec.pages?.reduce((sum, g) => sum + (typeof g.count === "number" ? g.count : 0), 0) || ""
        : (pg?.count != null ? pg.count : "");
      return `<button class="plside" data-plview="${plEsc(target)}" data-plglobal="${plEsc(p.id)}">${plMark(p, 16)}<span class="lbl">${plEsc(label)}</span><span class="count">${plEsc(count)}</span></button>`;
    }).join("");
    kiriNav.insertAdjacentHTML("beforeend", rows);
  }

  document.querySelectorAll("[data-plview]").forEach((b) => {
    const pid = b.dataset.plglobal;
    const active = P.page && (b.dataset.plview === P.page || (pid && (P.page === pid || P.page.startsWith(pid + ":"))));
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  if (P.page) document.querySelectorAll("aside nav button[data-view]").forEach((b) => b.removeAttribute("aria-current"));
}

function openPluginsManager(subTab) {
  if (subTab) P.mgrTab = subTab;
  P.page = null;
  P.set = "__manager__";
  if (P.mgrTab === "activity") sendPlugin("activity", "", {});
  if (P.mgrTab === "catalog" || !P.catalog.length) sendPlugin("catalog", "", {});
  show("settings");
  render();
}

function openPluginPage(key) {
  if (key === "plugins" || key.startsWith("plugins:")) {
    return openPluginsManager(key.split(":")[1] || P.mgrTab || "installed");
  }
  if (typeof closeDetail === "function") closeDetail();
  closePanel();
  if (typeof closeMenu === "function") closeMenu();
  P.page = key;
  P.tab = null;
  ui.detail = null;
  ui.imgd = null;
  render();
  const c = $("content");
  if (c) c.scrollTop = 0;
}

function drawPluginPage() {
  const key = P.page;
  const [pid, rawGid] = key.split(":");
  $("ltabs").hidden = true;
  setHTML($("hright"), "");
  $("subtitle").textContent = "";
  if (pid === "plugins") return openPluginsManager(rawGid || P.mgrTab || "installed");

  const p = P.byId[pid];
  if (!p || !p.on) { P.page = null; return render(); }
  const sec = p.places?.section;
  const gid = sec ? (rawGid || sec.pages?.[0]?.id || "") : "";
  const pg = sec ? sec.pages.find((g) => g.id === gid) : p.places?.page;
  if (!pg) { P.page = null; return render(); }

  setHTML($("title"), sec ? plEsc(sec.name) : plEsc(pg.label));
  if (sec && sec.pages?.length > 1) {
    $("ltabs").hidden = false;
    setHTML($("ltabs"), sec.pages.map((g) =>
      `<button class="ltab ${g.id === gid ? "on" : ""}" aria-pressed="${g.id === gid}" data-plview="${plEsc(p.id)}:${plEsc(g.id)}">${plEsc(g.label)}${g.count != null ? ` <span class="n">${plEsc(g.count)}</span>` : ""}</button>`
    ).join(""));
  }

  const pageId = gid || "main";
  const cacheKey = `page:${p.id}:${pageId}`;
  const res = p.state === "static"
    ? { state: "ok", data: { blocks: [{ empty: { title: pg.label, text: p.description || "Static plugin." } }] } }
    : cachedJob(cacheKey, p.id, { kind: "page", page: pageId });

  setHTML($("hright"), `${(sec?.settings || p.settings?.length) ? `<button class="btn sm" data-plgo="settings" data-plowner="${plEsc(p.id)}">${ic("wrench")} Settings</button>` : ""}<button class="btn sm" data-plrefresh="${plEsc(cacheKey)}">Refresh</button>`);
  if (res.state === "loading") {
    setHTML($("content"), `<div class="plbody"><p class="pltext">Loading ${plEsc(pg.label)}…</p></div>`);
    return;
  }
  if (res.state === "err") {
    setHTML($("content"), `<div class="plbody"><div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(cacheKey)}">Try again</button></div></div>`);
    return;
  }
  const d = res.data || {};
  $("subtitle").textContent = d.subtitle || "";
  setHTML($("content"), `<div class="plbody">${renderBlocks(d.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Drawn by Kiri from <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`);
}

function pluginKindLabel(p) {
  const pl = p.places || {};
  if (pl.share?.length) return "Share provider";
  if (pl.deploy?.length) return "Deploy provider";
  if (pl.scan?.length) return "Security scanner";
  if (pl.checks?.length) return "Policy & checks";
  if (pl.status && !pl.page && !pl.section) return "Status monitor";
  return p.runs === "container" ? "Container plugin" : "WebAssembly plugin";
}

function matchesFilter(p, filter, q) {
  if (q) {
    const hay = `${p.name} ${p.id} ${p.publisher || ""} ${p.description || ""}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  const pl = p.places || {};
  const isProvider = !!(pl.share?.length || pl.deploy?.length || pl.scan?.length);
  if (filter === "providers") return isProvider;
  if (filter === "tools") return !isProvider;
  return true;
}

function managerHTML(tab) {
  if (tab === "activity") P.filter = "activity";
  else if (tab === "catalog" && P.filter === "activity") P.filter = "all";
  P.mgrTab = tab;

  const q = (P.search || "").trim().toLowerCase();
  const f = P.filter || "all";
  const filters = [["all", "All"], ["providers", "Providers"], ["tools", "Tools"], ["activity", "Activity"]];

  const top = `<div class="pltop">
    <div class="plsearch">${ic("search")}<input type="search" data-plsearch value="${plEsc(P.search || "")}" placeholder="Search plugins"></div>
    <div class="ltabs" role="group" aria-label="Filter plugins">${filters.map(([k, l]) => `<button class="ltab ${f === k ? "on" : ""}" aria-pressed="${f === k}" data-plfilter="${k}">${l}</button>`).join("")}</div>
    <button class="btn sm primary" data-pladdmenu>Add ▾</button>
  </div>`;

  if (f === "activity") {
    const lines = P.activity.length
      ? P.activity.map((l) => `${new Date(l.at).toTimeString().slice(0, 8)}  ${l.ok ? "OK " : "ERR"}  ${l.id}  ${l.kind} (${l.ms}ms)  ${l.text}`)
      : ["No plugin activity yet."];
    return `<div class="pane plbody plmgr"><h3>Plugins</h3>${top}${renderBlocks([{ log: lines }, { text: "Every job and host call a plugin makes is recorded here: what it asked for, what Kiri allowed, and what it refused." }], null)}</div>`;
  }

  const yours = P.list.filter((p) => matchesFilter(p, f, q));
  const discover = P.catalog.filter((p) => !P.byId[p.id] && matchesFilter(p, f, q));

  const yoursHtml = yours.length
    ? `<div class="plsechd"><h4>Your plugins</h4><span>${yours.length} installed</span></div>
       <div class="plyours">${yours.map((p) => `
         <div class="plcard" data-plopen="${plEsc(p.id)}" role="button" tabindex="0">
           ${plMark(p, 34)}
           <div class="meta">
             <div class="name">${plEsc(p.name)}</div>
             <div class="sub">${plEsc(pluginKindLabel(p))} · By ${plEsc(p.publisher || "local")} · v${plEsc(p.version || "")}</div>
           </div>
           <div class="acts">
             <button type="button" class="plswitch" role="switch" aria-checked="${p.on ? "true" : "false"}" data-pltoggle="${plEsc(p.id)}" title="${p.on ? "Switch off" : "Switch on"}"></button>
             <button type="button" class="btn sm more" data-plmgrmenu="${plEsc(p.id)}" aria-label="More">⋯</button>
           </div>
         </div>`).join("")}</div>`
    : (!discover.length ? renderBlocks([{ empty: { title: q ? "No matching plugins" : "No plugins installed", text: q ? "Try a different search term." : "Install a plugin from the marketplace below or add one from a local folder." } }], { name: "Plugins", mark: { icon: "plug", colour: "#2563EB" } }) : "");

  const discoverHtml = discover.length
    ? `<div class="plsechd"><h4>Marketplace</h4><span>${discover.length} available</span></div>
       <div class="plgrid">${discover.map((p) => `
         <div class="plcard" data-plopen="${plEsc(p.id)}" role="button" tabindex="0">
           ${plMark(p, 34)}
           <div class="meta">
             <div class="name">${plEsc(p.name)}</div>
             ${p.description ? `<div class="desc">${plEsc(p.description)}</div>` : ""}
             <div class="sub">${plEsc(pluginKindLabel(p))} · By ${plEsc(p.publisher || "local")}</div>
           </div>
         </div>`).join("")}</div>`
    : "";

  return `<div class="pane plbody plmgr"><h3>Plugins</h3>${top}${yoursHtml}${discoverHtml}</div>`;
}

/* ---------- B / F: Context menus ---------- */
function decorateMenu(menu, kind, target) {
  if (!menu || !enabled().length) return;
  const danger = menu.querySelector("button.danger");
  const add = (html) => { const t = document.createElement("template"); t.innerHTML = html; menu.insertBefore(t.content, danger || null); };

  const choices = [];
  if (kind === "container" && target?.State === "running" && target.Ports?.length) choices.push(["share", "Share with", "globe"]);
  if (kind === "compose-project") choices.push(["deploy", "Deploy to", "send"]);
  if (kind === "image") choices.push(["scan", "Scan with", "shieldcheck"]);
  const chosen = choices.filter(([k]) => enabled().some((p) => p.places?.[k]?.length));
  if (chosen.length) {
    add(`<div class="plsep"></div>` + chosen.map(([k, l, i]) => `<button class="plsub" role="menuitem" data-plchoice="${k}">${ic(i, "kiriown")}${l}</button>`).join(""));
  }

  const mine = enabled()
    .map((p) => [p, (p.places?.actions || []).filter((a) => a.on === kind && matchesWhen(a.when, kind, target))])
    .filter(([, a]) => a.length);
  if (mine.length) {
    add(`<div class="plsep"></div>` + mine.map(([p, acts]) => acts.length > 2
      ? `<button class="plsub plitem" role="menuitem" data-plsubof="${plEsc(p.id)}">${plMark(p, 14)}${plEsc(p.name)}</button>`
      : acts.map((a) => `<button class="plitem" role="menuitem" data-plact="${plEsc(p.id)}|${plEsc(a.id)}">${plMark(p, 14)}${plEsc(a.label)}</button>`).join("")
    ).join(""));
  }
  if (danger && (chosen.length || mine.length)) add(`<div class="plsep"></div>`);
  menu._pl = { kind, target };

  const r = menu.getBoundingClientRect();
  if (r.bottom > innerHeight - 8) menu.style.top = `${Math.max(8, innerHeight - r.height - 8)}px`;
}

function openSubMenu(from, html) {
  document.querySelector(".plsubmenu")?.remove();
  const m = document.createElement("div");
  m.className = "menu plsubmenu";
  m.setAttribute("role", "menu");
  m.innerHTML = html;
  document.body.append(m);
  const r = from.getBoundingClientRect();
  const left = r.right + 4 + m.offsetWidth > innerWidth ? r.left - m.offsetWidth - 4 : r.right + 4;
  m.style.left = `${left}px`;
  m.style.top = `${Math.min(r.top - 4, innerHeight - m.offsetHeight - 8)}px`;
}

/* ---------- C / H: Detail tabs, facts, and list columns ---------- */
function decorateView() {
  renderSidebar();
  if (P.page || !enabled().length) return;
  const c = $("content");
  if (!c) return;

  if (ui.detail && c.querySelector("#dbody")) {
    const ctr = ctrOf(ui.detail.id);
    renderFacts(c.querySelector(".dfacts"), "container", ctr, false);
    renderTabBar(c.querySelector(".dtabs"), "container", ctr, () => c.querySelector("#dbody"), "dtab");
    return;
  }
  if (ui.view === "images" && ui.imgd) {
    const ref = ui.imgd.name;
    const img = (ui.images || []).find((i) => i.RepoTags?.includes(ref) || i.Id === ref);
    const target = { ref, Id: img?.Id || "", Size: img?.Size || 0 };
    renderFacts(c.querySelector(".dhead"), "image", target, true);
    renderTabBar(c.querySelector(".bl-tabs"), "image", target, null, "imgtab");
    return;
  }
  if (ui.view === "compose" && typeof cmp !== "undefined" && cmp.open && c.querySelector("#cmp-tabs")) {
    const target = { name: cmp.open };
    renderFacts(c.querySelector("#cmp-head"), "compose-project", target, true);
    renderTabBar(c.querySelector("#cmp-tabs"), "compose-project", target, () => c.querySelector("#cmp-tab"), "cmptab");
    return;
  }
  if (ui.view === "share") {
    renderShareProviders();
    return;
  }
  const tbl = c.querySelector("table[data-view]");
  if (tbl) {
    renderColumns(tbl, tbl.dataset.view);
    if (tbl.dataset.view === "containers") decorateShareCells(tbl);
  }
}

function decorateShareCells(tbl) {
  const providers = enabled().filter((p) => p.places?.share?.length);
  if (!providers.length) return;
  tbl.querySelectorAll("tbody tr[data-key]").forEach((tr) => {
    const key = tr.dataset.key;
    const ctr = ctrOf(key);
    const name = ctr ? (ctr.Names?.[0] || key).replace(/^\//, "") : key;
    const shBtn = tr.querySelector(".shc");
    if (!shBtn || shBtn.classList.contains("off") || shBtn.classList.contains("wait")) return;
    if (shBtn.dataset.plshdone) return;
    shBtn.dataset.plshdone = "1";
    const activePl = P.shareTunnels[name] || [];
    const kiriLive = shBtn.classList.contains("live");
    if (!kiriLive && !activePl.length) {
      // Unshared: add subtle dropdown caret to indicate tunnel picker
      shBtn.insertAdjacentHTML("beforeend", `<span class="pl-shcaret" aria-hidden="true">▾</span>`);
      return;
    }
    // Shared via Kiri Share, plugin tunnel(s), or both: show tunnel name(s) + right-side picker for additional tunnels
    const wrap = document.createElement("span");
    wrap.className = "pl-shwrap";
    shBtn.replaceWith(wrap);
    if (kiriLive) {
      const w = shBtn.querySelector(".shw");
      if (w) w.textContent = "Kiri Share";
      wrap.append(shBtn);
    }
    for (const t of activePl) {
      const p = P.byId[t.pluginId];
      if (!p) continue;
      const b = document.createElement("button");
      b.className = "pl-shtag";
      b.type = "button";
      b.dataset.plshare = p.id;
      b.dataset.plgo = `view:share:${p.id}`;
      const shortHost = t.url ? t.url.replace(/^https?:\/\//i, "").replace(/\/.*$/, "") : "";
      const text = shortHost || (t.state === "starting" ? `${t.label}…` : t.label);
      b.title = t.url
        ? `${t.label}: ${t.url} (click to manage)`
        : t.state === "starting"
          ? `${t.label} starting...`
          : `${t.label} active (click to manage)`;
      b.innerHTML = `${plMark(p, 12)}<span>${plEsc(text)}</span>`;
      wrap.append(b);
    }
    const add = document.createElement("button");
    add.className = "pl-shadd";
    add.type = "button";
    add.dataset.sharec = name;
    add.title = "Add or switch tunnel";
    add.setAttribute("aria-label", `Add another tunnel for ${name}`);
    add.innerHTML = `<span>+</span><span class="pl-shcaret" aria-hidden="true">▾</span>`;
    wrap.append(add);
  });
}

function renderShareProviders() {
  const providers = enabled().filter((p) => p.places?.share?.length);
  if (!providers.length) {
    P.shareFilter = "";
    return;
  }
  if (P.shareFilter && !providers.some((p) => p.id === P.shareFilter)) {
    P.shareFilter = "";
  }
  const tabs = [
    { id: "", label: "Kiri Share", mark: "" },
    ...providers.map((p) => ({ id: p.id, label: p.places.share[0]?.label || p.name, mark: plMark(p, 13) })),
  ];
  $("ltabs").hidden = false;
  setHTML($("ltabs"), tabs.map((t) =>
    `<button class="ltab ${P.shareFilter === t.id ? "on" : ""}" aria-pressed="${P.shareFilter === t.id}" data-plshare="${plEsc(t.id)}" style="display:inline-flex;align-items:center;gap:6px">${t.mark}${plEsc(t.label)}</button>`
  ).join(""));

  if (!P.shareFilter) return;
  const p = P.byId[P.shareFilter];
  if (!p) return;
  const ck = `page:${p.id}:share`;
  const res = cachedJob(ck, p.id, { kind: "page", page: "share" });
  setHTML($("hright"), `${p.settings?.length ? `<button class="btn sm" data-plgo="settings" data-plowner="${plEsc(p.id)}">${ic("wrench")} Settings</button>` : ""}<button class="btn sm" data-plrefresh="${plEsc(ck)}">Refresh</button>`);
  if (res.state === "loading") {
    setHTML($("content"), `<div class="plbody"><p class="pltext">Loading ${plEsc(p.name)}…</p></div>`);
    return;
  }
  if (res.state === "err") {
    setHTML($("content"), `<div class="plbody"><div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(ck)}">Try again</button></div></div>`);
    return;
  }
  const d = res.data || {};
  $("subtitle").textContent = d.subtitle || "";
  setHTML($("content"), `<div class="plbody">${renderBlocks(d.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Share provider: <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`);
}

function renderFacts(host, kind, target, isHead) {
  if (!host || !target) return;
  host.querySelectorAll(isHead ? ".plheadfact" : ".plfact").forEach((e) => e.remove());
  const payload = toTargetPayload(kind, target);
  const tkey = payload.id || payload.ref || payload.name || "";
  for (const p of enabled()) {
    for (const f of (p.places?.facts || []).filter((x) => x.on === kind && matchesWhen(x.when, kind, target))) {
      const ck = `fact:${p.id}:${f.id}:${tkey}`;
      const res = cachedJob(ck, p.id, { kind: "fact", fact: f.id, target: payload });
      if (res.state !== "ok" || !res.data || !res.data.text) continue;
      const tone = TONE[res.data.tone] || "";
      if (isHead) {
        const at = host.querySelector(".spacer");
        at?.insertAdjacentHTML("beforebegin", `<span class="plheadfact ${tone}" title="${plEsc(p.name)}">${plMark(p, 12)}${plEsc(res.data.text)}</span>`);
      } else {
        const color = tone === "good" ? "var(--moss)" : tone === "warning" ? "var(--sun-text)" : tone === "bad" ? "var(--red-text)" : "";
        host.insertAdjacentHTML("beforeend", `<div class="plfact"><dt>${plMark(p, 12)}${plEsc(f.label || p.name)}</dt><dd><span style="${color ? `color:${color}` : ""}">${plEsc(res.data.text)}</span></dd></div>`);
      }
    }
  }
}

function renderTabBar(bar, kind, target, bodyOf, attr) {
  if (!bar || !target) return;
  bar.querySelectorAll("[data-pltab]").forEach((e) => e.remove());
  const list = enabled().flatMap((p) => (p.places?.tabs || []).filter((t) => t.on === kind && matchesWhen(t.when, kind, target)).map((t) => [p, t]));
  const spacer = bar.querySelector(".spacer");
  const isImg = attr === "imgtab";
  for (const [p, t] of list) {
    const key = `${p.id}|${t.id}`;
    const active = P.tab === key;
    const html = `<button ${isImg ? 'role="tab"' : ""} data-pltab="${plEsc(key)}" ${isImg ? `aria-selected="${active}"` : `aria-current="${active}"`}>${plMark(p, 13)}${plEsc(t.label.slice(0, 16))}</button>`;
    spacer ? spacer.insertAdjacentHTML("beforebegin", html) : bar.insertAdjacentHTML("beforeend", html);
  }
  if (!P.tab || !list.some(([p, t]) => P.tab === `${p.id}|${t.id}`)) { P.tab = null; return; }
  bar.querySelectorAll(`[data-${attr}]`).forEach((b) => (isImg ? b.setAttribute("aria-selected", "false") : b.setAttribute("aria-current", "false")));

  const [pid, tid] = P.tab.split("|");
  const p = P.byId[pid];
  const payload = toTargetPayload(kind, target);
  const tkey = payload.id || payload.ref || payload.name || "";
  const ck = `tab:${pid}:${tid}:${tkey}`;
  const res = cachedJob(ck, pid, { kind: "tab", tab: tid, target: payload });
  let inner = "";
  if (res.state === "loading") inner = `<p class="pltext">Loading…</p>`;
  else if (res.state === "err") inner = `<div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(ck)}">Try again</button></div>`;
  else inner = renderBlocks(res.data?.blocks, p);

  const html = `<div class="plbody" id="pl-tabbody">${inner}<div class="plby">${plMark(p, 12)}<span>Tab added by <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`;
  if (bodyOf) {
    const body = bodyOf();
    if (body && body._plhtml !== html) { body.innerHTML = html; body._plhtml = html; }
  } else {
    let n = bar.nextElementSibling;
    while (n) { const nx = n.nextElementSibling; if (n.id !== "pl-tabbody") n.hidden = true; n = nx; }
    $("pl-tabbody")?.remove();
    bar.insertAdjacentHTML("afterend", html);
  }
}

function renderColumns(tbl, view) {
  const cols = enabled().flatMap((p) => (p.places?.columns || []).filter((c) => c.on === view && !P.hidden.has(`${p.id}:col:${view}`)).map((c) => [p, c]));
  tbl.querySelectorAll(".plcol").forEach((e) => e.remove());
  if (!cols.length) return;
  const headRow = tbl.querySelector("thead tr"), last = headRow?.lastElementChild;
  if (!last) return;
  for (const [p, c] of cols) {
    last.insertAdjacentHTML("beforebegin", `<th class="plcol" style="width:116px" data-plcolp="${plEsc(p.id)}" title="Added by ${plEsc(p.name)}. Right-click to hide."><span class="plth">${plMark(p, 12)}${plEsc(c.label.slice(0, 12))}</span></th>`);
  }
  const rows = [...tbl.querySelectorAll("tbody tr[data-key]")];
  const payloads = rows.map((tr) => {
    const k = tr.dataset.key;
    if (view === "containers") return toTargetPayload("container", ctrOf(k));
    const img = (ui.images || []).find((i) => (i.RepoTags?.[0] || i.Id) === k || i.Id === k);
    return toTargetPayload("image", { ref: k, Id: img?.Id || "", Size: img?.Size || 0 });
  }).filter(Boolean);

  const colData = cols.map(([p, c]) => {
    const sig = payloads.map((x) => x.id || x.ref).join(",");
    const ck = `col:${p.id}:${c.id}:${view}:${sig}`;
    return cachedJob(ck, p.id, { kind: "column", column: c.id, list: view, rows: payloads });
  });

  for (const tr of rows) {
    const key = tr.dataset.key, lastTd = tr.lastElementChild;
    if (!lastTd || tr.children.length < 3) continue;
    for (let i = 0; i < cols.length; i++) {
      const cells = colData[i].state === "ok" ? (colData[i].data?.cells || {}) : {};
      const v = cells[key];
      lastTd.insertAdjacentHTML("beforebegin", `<td class="plcol">${v && v.text ? `<span class="plbadge ${TONE[v.tone] || ""}">${plEsc(String(v.text).slice(0, 16))}</span>` : `<span class="muted">—</span>`}</td>`);
    }
  }
}

/* ---------- G: Plugins manager & collapsible plugin settings inside Settings ---------- */
function decorateSettings() {
  const tabs = document.querySelector(".settings .tabs");
  if (!tabs) return;
  tabs.querySelectorAll(".plside, .plset-sub, [data-plset]").forEach((e) => e.remove());

  const pluginsActive = !!P.set;
  const mgrHtml = `<button data-plset="__manager__" ${pluginsActive ? 'aria-current="true"' : ""} style="display:flex;align-items:center;gap:9px">${ic("plug")}<span>Plugins</span>${enabled().length ? `<span class="count" style="margin-inline-start:auto;color:var(--faint);font-size:var(--fs-small)">${enabled().length}</span>` : ""}</button>`;

  const aboutBtn = tabs.querySelector('[data-stab="about"]');
  if (aboutBtn) aboutBtn.insertAdjacentHTML("beforebegin", mgrHtml);
  else tabs.insertAdjacentHTML("beforeend", mgrHtml);

  if (!P.set) return;
  const body = document.querySelector(".settings-body");
  if (!body) return;
  tabs.querySelectorAll("[data-stab]").forEach((b) => b.removeAttribute("aria-current"));
  if (P.set === "__manager__") {
    body.innerHTML = managerHTML(P.mgrTab || "installed");
    return;
  }
  const installed = P.byId[P.set];
  const p = installed || P.catalog.find((x) => x.id === P.set);
  if (!p) { P.set = null; return; }
  const errs = P.setErrors[p.id] || {};
  const runs = p.runs === "container" ? "Container sandbox" : p.runs === "wasm" ? "WebAssembly sandbox" : "Static plugin";
  const moreUrl = p.homepage || `https://runkiri.com/plugins/${encodeURIComponent(p.id)}`;
  const placeNames = lettersOf(p).map((l) => PLACE_NAMES[l]).filter(Boolean);
  const shots = Array.isArray(p.screenshots) ? p.screenshots.filter((s) => typeof s === "string" && s.startsWith("data:image/")) : [];
  const hasPage = !!(p.places?.page || p.places?.section);
  const hasShare = !!(p.places?.share?.length);
  const openTarget = hasPage ? (p.places.section?.pages?.[0]?.id ? `${p.id}:${p.places.section.pages[0].id}` : p.id) : "";
  const isPinned = P.pinned.has(p.id);
  const sitesText = p.sites?.length ? `Can reach ${p.sites.join(", ")}` : "No internet access";
  const related = P.catalog.filter((x) => x.id !== p.id).slice(0, 4);

  body.innerHTML = `<form class="pane plbody" data-plsettings="${plEsc(p.id)}">
    <div>
      <button type="button" class="plback" data-plset="__manager__">← Plugins</button>
      <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">
        ${plMark(p, 40)}
        <div style="min-width:0;flex:1">
          <h3 style="margin:0;font-size:18px">${plEsc(p.name)}</h3>
          <div class="muted" style="font-size:var(--fs-small);margin-top:3px">By ${plEsc(p.publisher || "local")}${p.description ? ` · ${plEsc(p.description)}` : ""}</div>
        </div>
        ${installed
          ? `<span style="display:inline-flex;align-items:center;gap:8px">
               ${hasPage && p.on ? `<button type="button" class="btn sm primary" data-plview="${plEsc(openTarget)}">Open</button>` : ""}
               ${hasShare && p.on ? `<button type="button" class="btn sm primary" data-plgo="view:share:${plEsc(p.id)}">Open in Share</button>` : ""}
               <button type="button" class="plswitch" role="switch" aria-checked="${p.on ? "true" : "false"}" data-pltoggle="${plEsc(p.id)}" title="${p.on ? "Switch off" : "Switch on"}"></button>
             </span>`
          : `<button type="button" class="btn sm primary" data-plcatprompt="${plEsc(p.id)}">Add</button>`
        }
      </div>
    </div>

    <div class="pldgrid" style="border-top:1px solid var(--line);padding-top:16px">
      <div>
        ${p.description ? `<p class="pltext" style="margin:0 0 12px">${plEsc(p.description)}</p>` : ""}
        ${shots.length ? `<div class="plshots">${shots.map((src, i) => `<button type="button" class="plshot" data-plzoom="${plEsc(src)}" title="Click to enlarge"><img src="${plEsc(src)}" alt="${plEsc(p.name)} preview ${i + 1}"></button>`).join("")}</div>` : ""}
        ${installed ? `<div class="pldetail-sec">
          <h4>Settings</h4>
          ${hasPage ? `<div class="pref"><span class="t">Show in sidebar</span><span class="d">Pin a shortcut to ${plEsc(p.name)} in Kiri's sidebar.</span><button type="button" class="plswitch" role="switch" aria-checked="${isPinned ? "true" : "false"}" data-plpin="${plEsc(p.id)}"></button></div>` : ""}
          ${p.settings?.length ? renderGroupedSettings(p, errs) : (!hasPage ? `<div class="pref"><span class="t">No settings</span><span class="d">This plugin works out of the box with no configuration.</span></div>` : "")}
          ${p.settings?.length ? `<div style="display:flex;justify-content:flex-end;margin-top:8px"><button type="submit" class="btn sm primary">Save settings</button></div>` : ""}
        </div>` : ""}
        <div class="pldetail-sec">
          <h4>Permissions</h4>
          <ul class="plperms-inline">${(p.perms || []).map((t) => `<li>${ic("plug")}<span>${plEsc(t)}</span></li>`).join("")}</ul>
          ${installed ? `<div style="display:flex;justify-content:flex-end;margin-top:12px"><button type="button" class="btn sm danger" data-plrm="${plEsc(p.id)}">Remove plugin</button></div>` : ""}
        </div>
      </div>

      <aside class="pldside">
        <div><div class="k">Developer</div><div class="v">${plEsc(p.publisher || "local")}</div></div>
        <div><div class="k">Safety &amp; runtime</div><div class="v">${runs}<br><span class="muted">${plEsc(sitesText)}</span></div></div>
        ${placeNames.length ? `<div><div class="k">Capabilities</div><div class="plchips">${placeNames.map((n) => `<span>${plEsc(n)}</span>`).join("")}</div></div>` : ""}
        <div><div class="k">Version</div><div class="v num">${plEsc(p.version || "0.1.0")}</div></div>
        <div>
          <div class="k">More info</div>
          ${p.homepage ? `<button type="button" class="lnk" data-plgo="url:${plEsc(p.homepage)}" data-plowner="${plEsc(p.id)}">${plEsc((() => { try { return new URL(p.homepage).hostname; } catch { return "Homepage"; } })())} ↗</button>` : `<button type="button" class="lnk" data-plmore="${plEsc(moreUrl)}">Plugin page on runkiri.com ↗</button>`}
          <button type="button" class="lnk" data-plmore="https://runkiri.com">runkiri.com ↗</button>
        </div>
      </aside>
    </div>

    ${related.length ? `<div class="pldetail-sec">
      <h4>Related plugins</h4>
      <div class="plgrid">${related.map((r) => `
        <div class="plcard" data-plopen="${plEsc(r.id)}" role="button" tabindex="0">
          ${plMark(r, 30)}
          <div class="meta">
            <div class="name">${plEsc(r.name)}</div>
            ${r.description ? `<div class="desc">${plEsc(r.description)}</div>` : ""}
            <div class="sub">${plEsc(pluginKindLabel(r))} · By ${plEsc(r.publisher || "local")}</div>
          </div>
        </div>`).join("")}</div>
    </div>` : ""}
  </form>`;
}

/* ---------- N: Notices, Install prompt, Checks dialog ---------- */
function showNotice(pid, text, tone, button) {
  const p = P.byId[pid] || { name: "Kiri", mark: { letters: "K", colour: "#E0B420" } };
  const el = document.createElement("div");
  el.className = `toast ${tone === "bad" ? "error" : "ok"} pltoast`;
  el.setAttribute("role", "status");
  const ms = 7000;
  el.style.setProperty("--life", `${ms}ms`);
  el.innerHTML = `<div class="yard" aria-hidden="true" style="display:grid;place-items:center">${plMark(p, 22)}</div>
    <div class="txt"><div class="plth">${plEsc(p.name)}<small>plugin</small></div><div>${plEsc(String(text || "").slice(0, 120))}</div>
    ${button ? `<div class="dg-tacts"><button class="lnk" data-plgo="${plEsc(button.go || "")}" data-plowner="${plEsc(pid)}">${plEsc(button.label)}</button></div>` : ""}</div><div class="life"></div>`;
  $("toasts")?.append(el);
  if (typeof retire === "function") retire(el, ms);
}

function openDialog(html) {
  $("pldlg")?.remove();
  const s = document.createElement("div");
  s.className = "scrim";
  s.id = "pldlg";
  s.innerHTML = html;
  s.addEventListener("click", (ev) => { if (ev.target === s || ev.target.closest("[data-plclose]")) s.remove(); });
  document.body.append(s);
}

function showInstallPrompt(p, sourcePath) {
  const runs = p.runs === "container" ? "runs in a locked-down container" : p.runs === "wasm" ? "runs as WebAssembly, in a sandbox" : "static plugin";
  const pub = p.publisher ? `${plEsc(p.publisher)} (unverified)` : "local (unverified)";
  openDialog(`<div class="plprompt" role="dialog" aria-modal="true">
    <div class="h">${plMark(p, 40)}<div><h3>Install ${plEsc(p.name)}?</h3><p>By ${pub} · ${plEsc(p.version || "")} · ${runs}</p></div></div>
    <div class="lbl">It will be able to</div>
    <ul>${(p.perms || []).map((t) => `<li>${ic("plug")}<span>${plEsc(t)}</span></li>`).join("")}</ul>
    <div class="sep"></div>
    <div class="f"><span class="grow">Never: remove containers, read files, the Docker socket or other plugins.</span>
      <button class="btn" data-plclose>Cancel</button>
      ${sourcePath ? `<button class="btn primary" data-plinstall="${plEsc(sourcePath)}" data-plsha="${plEsc(p.digest || "")}" data-plclose>Install</button>` : `<button class="btn primary" data-plclose>Done</button>`}
    </div></div>`);
}

function showChecks(hook, ref, verb, answers, onProceed) {
  const block = answers.find((a) => a.answer === "block");
  openDialog(`<div class="plcheck" role="alertdialog" aria-modal="true">
    <h3>${block ? `${plEsc(verb)} stopped` : `${plEsc(verb)} ${plEsc(ref)}?`}</h3>
    ${answers.map((a) => {
      const p = P.byId[a.plugin_id] || { name: a.plugin_name || a.plugin_id, mark: { letters: "PL", colour: "#5E6773" } };
      return `<div class="why ${plEsc(a.answer)}">${plMark(p, 20)}<div><b>${plEsc(p.name)} ${a.answer === "block" ? "blocked it" : "warns"}</b><div class="muted" style="margin-top:2px">${plEsc(a.reason)}</div></div></div>`;
    }).join("")}
    <div class="f">${block
      ? `<button class="btn" data-plclose>Close</button><button class="btn" data-plproceed data-plclose>${plEsc(verb)} anyway</button>`
      : `<button class="btn" data-plclose>Cancel</button><button class="btn primary" data-plproceed data-plclose>${plEsc(verb)}</button>`}</div></div>`);
  if (onProceed) {
    $("pldlg")?.querySelector("[data-plproceed]")?.addEventListener("click", onProceed, { once: true });
  }
}

/* ---------- Navigation (`go` destinations) ---------- */
function navigate(go, ownerId) {
  if (!go) return;
  closePanel();
  if (typeof closeMenu === "function") closeMenu();
  document.querySelector(".plsubmenu")?.remove();

  const idx = go.indexOf(":");
  const kind = idx >= 0 ? go.slice(0, idx) : go;
  const arg = idx >= 0 ? go.slice(idx + 1) : "";

  if (kind === "settings") {
    P.page = null;
    P.set = ownerId || arg;
    show("settings");
    render();
    return;
  }
  if (kind === "plugins") {
    return openPluginPage(arg ? `plugins:${arg}` : "plugins");
  }
  if (kind === "page") {
    const pid = ownerId || arg.split(":")[0];
    return openPluginPage(arg && arg !== "main" ? `${pid}:${arg}` : pid);
  }
  if (kind === "view") {
    const [v, filter] = arg.split(":");
    if (v === "share") {
      P.shareFilter = filter || "";
      show("share");
      render();
      return;
    }
    if (["containers", "compose", "images", "volumes", "networks"].includes(v)) return show(v);
    return;
  }
  if (kind === "container") { if (typeof openDetail === "function") { openDetail(arg); render(); } return; }
  if (kind === "image") { show("images"); ui.imgd = { name: arg, tab: "layers" }; render(); return; }
  if (kind === "project") { show("compose"); if (typeof cmpOpen === "function") cmpOpen(arg); render(); return; }
  if (kind === "url") {
    if (arg.startsWith("https://") && ownerId) sendPlugin("open", ownerId, { url: arg });
    return;
  }
  if (kind === "action" && ownerId) {
    runAction(ownerId, arg, null, null);
  }
}

function showPluginModal(pluginId, modal) {
  const p = P.byId[pluginId] || { id: pluginId, name: pluginId };
  openDialog(`<div class="plmodal" role="dialog" aria-modal="true">
    <div class="mh">${plMark(p, 24)}<div><h3>${plEsc(modal.title || p.name)}</h3>${modal.subtitle ? `<small>${plEsc(modal.subtitle)}</small>` : ""}</div><button type="button" class="btn sm x" data-plclose aria-label="Close">✕</button></div>
    <div class="plbody" style="padding-bottom:0">${renderBlocks(modal.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Drawn by <b>${plEsc(p.name)}</b> (plugin)</span></div></div>
  </div>`);
}

function runAction(pluginId, actionId, target, values) {
  callJob(pluginId, { kind: "action", action: actionId, target: target || null, ...(values ? { values } : {}) }).then(
    (res) => {
      if (res?.modal) { showPluginModal(pluginId, res.modal); return; }
      if (res?.closeModal !== false && values) $("pldlg")?.remove();
      if (res?.toast) showNotice(pluginId, res.toast.text, res.toast.tone);
      if (res?.refresh) { invalidateCache(`page:${pluginId}:`); invalidateCache(`tab:${pluginId}:`); render(); }
      if (res?.open && !String(res.open).startsWith("url:")) navigate(res.open, pluginId);
    },
    (err) => showNotice(pluginId, String(err?.message || err || "Action failed"), "bad")
  );
}

function readFormValues(form) {
  const out = {};
  for (const el of form.querySelectorAll("[data-plfield]")) {
    const k = el.dataset.plfield;
    if (el.hasAttribute("data-plswitch")) {
      out[k] = el.getAttribute("aria-checked") === "true";
    } else if (el.dataset.plsecret === "1") {
      if (el.value) out[k] = el.value;
    } else if (el.type === "number") {
      out[k] = el.value === "" ? 0 : Number(el.value);
    } else {
      out[k] = el.value;
    }
  }
  return out;
}

/* ---------- Hook into Kiri's core render / show / menu functions ---------- */
const renderStatus0 = window.renderStatus;
window.renderStatus = function () {
  renderStatus0?.();
  renderStatusNotes();
};

const showMenu0 = window.showMenu;
window.showMenu = function (button, items) {
  showMenu0?.(button, items);
  const menu = document.querySelector(".menu");
  if (!menu || !button) return;
  const id = button.dataset?.more, project = button.dataset?.project || button.dataset?.gmore;
  const kind = project ? "compose-project" : id ? "container" : button.dataset?.plimg ? "image" : null;
  if (!kind) return;
  const target = kind === "container" ? ctrOf(id) : kind === "compose-project" ? { name: project } : { ref: button.dataset.plimg };
  decorateMenu(menu, kind, target);
};

const render0 = window.render;
window.render = function () {
  if (P.page) {
    window.renderStatus();
    document.querySelectorAll("aside nav button[data-view]").forEach((b) => b.removeAttribute("aria-current"));
    drawPluginPage();
    renderSidebar();
    return;
  }
  render0?.();
  decorateView();
};

const show0 = window.show;
window.show = function (view) {
  P.page = null;
  P.tab = null;
  if (view !== "settings") P.set = null;
  closePanel();
  return show0?.(view);
};

const renderSettings0 = window.renderSettings;
window.renderSettings = function () {
  renderSettings0?.();
  decorateSettings();
};

/* ---------- Delegated click, submit, and contextmenu handlers ---------- */
document.addEventListener("click", (ev) => {
  const t = (s) => ev.target.closest?.(s);
  let el;
  if ((el = t("[data-sharec]"))) {
    const shareProviders = enabled().filter((p) => p.places?.share?.length);
    if (shareProviders.length) {
      ev.stopPropagation(); ev.preventDefault();
      if (typeof closeMenu === "function") closeMenu();
      const name = el.dataset.sharec;
      const kiriActive = typeof shFor === "function" && !!shFor(name);
      const activePl = P.shareTunnels[name] || [];
      const items = [
        [`${ic("globe", "kiriown")}Kiri Share<small>${kiriActive ? "Active" : "Public link"}</small>`, `data-plshkiri="${plEsc(name)}"`],
        ...shareProviders.flatMap((p) => (p.places.share || []).map((s) => {
          const active = activePl.find((x) => x.pluginId === p.id);
          const hint = active
            ? (active.url ? active.url.replace(/^https?:\/\//i, "").replace(/\/.*$/, "") : active.state === "starting" ? "Starting..." : "Active")
            : (p.publisher || "");
          return [
            `${plMark(p, 14)}${plEsc(s.label)}<small>${plEsc(hint)}</small>`,
            `data-plshplug="${plEsc(p.id)}|${plEsc(s.name)}|${plEsc(name)}"`,
          ];
        })),
      ];
      showMenu0?.(el, items);
      return;
    }
  }
  if ((el = t("[data-plshkiri]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    if (typeof shShare === "function") shShare(el.dataset.plshkiri);
    return;
  }
  if ((el = t("[data-plshplug]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const [pid, sname, cnameArg] = el.dataset.plshplug.split("|");
    const p = P.byId[pid];
    if (p) {
      const label = (p.places?.share?.[0]?.label || p.name).replace(/\s+Tunnel$/i, "");
      const arr = P.shareTunnels[cnameArg] || (P.shareTunnels[cnameArg] = []);
      if (!arr.some((x) => x.pluginId === pid)) arr.push({ pluginId: pid, label });
    }
    const ctr = ctrOf(cnameArg);
    return runAction(pid, `share:${sname}`, ctr ? toTargetPayload("container", ctr) : { kind: "container", name: cnameArg }, null);
  }
  if ((el = t("[data-plsegopt]"))) {
    ev.stopPropagation();
    const seg = el.closest("[data-plseg]");
    if (seg) {
      const val = el.dataset.plsegopt;
      const inp = seg.querySelector("input[data-plfield]");
      if (inp) inp.value = val;
      seg.querySelectorAll("[data-plsegopt]").forEach((b) => b.classList.toggle("on", b === el));
      const form = seg.closest("form[data-plsettings]");
      if (form) {
        const pid = form.dataset.plsettings;
        const p = P.byId[pid];
        if (p?.settings) {
          const f = p.settings.find((x) => x.key === seg.dataset.plseg);
          if (f) f.value = val;
          render();
        }
      }
    }
    return;
  }
  if ((el = t("[data-placctcheck]"))) {
    ev.stopPropagation();
    const pid = el.dataset.placctcheck;
    return runJob(pid, { kind: "settings.check" }).then((res) => {
      if (res?.ok) toast?.(`${res.who || pid}: ${res.detail || "Connected"}`);
      else if (res?.error) toast?.(res.error);
    }).catch((e) => toast?.(String(e)));
  }
  if ((el = t("[data-plpin]"))) {
    ev.stopPropagation();
    const id = el.dataset.plpin;
    if (P.pinned.has(id)) P.pinned.delete(id);
    else P.pinned.add(id);
    savePinned();
    return render();
  }
  if ((el = t("[data-plshare]"))) {
    ev.stopPropagation();
    P.shareFilter = el.dataset.plshare;
    return render();
  }
  if ((el = t("[data-plfold]")) && !t("[data-plgo]")) {
    ev.stopPropagation();
    const id = el.dataset.plfold;
    P.folded.has(id) ? P.folded.delete(id) : P.folded.add(id);
    return renderSidebar();
  }
  if ((el = t("[data-plview]"))) {
    ev.stopPropagation(); ev.preventDefault();
    return openPluginPage(el.dataset.plview);
  }
  if ((el = t("[data-plnote]"))) {
    ev.stopPropagation();
    const p = P.byId[el.dataset.plnote];
    if (p) openNotePanel(el, [p]);
    return;
  }
  if ((el = t("[data-plnotemore]"))) {
    ev.stopPropagation();
    const all = enabled().filter((p) => p.places?.status && p.status && p.status.text);
    return openNotePanel(el, all.slice(2));
  }
  if ((el = t("[data-plchoice]"))) {
    ev.stopPropagation();
    const k = el.dataset.plchoice;
    const items = enabled().flatMap((p) => (p.places?.[k] || []).map((x) => [p, x]));
    return openSubMenu(el, items.map(([p, x]) => `<button class="plitem" role="menuitem" data-plchose="${plEsc(p.id)}|${plEsc(k)}|${plEsc(x.name)}">${plMark(p, 14)}${plEsc(x.label)}</button>`).join(""));
  }
  if ((el = t("[data-plsubof]"))) {
    ev.stopPropagation();
    const p = P.byId[el.dataset.plsubof], m = el.closest(".menu")?._pl;
    if (!p || !m) return;
    const acts = (p.places?.actions || []).filter((a) => a.on === m.kind && matchesWhen(a.when, m.kind, m.target));
    return openSubMenu(el, acts.map((a) => `<button class="plitem" role="menuitem" data-plact="${plEsc(p.id)}|${plEsc(a.id)}">${plEsc(a.label)}</button>`).join(""));
  }
  if ((el = t("[data-plact]"))) {
    ev.stopPropagation();
    const [pid, aid] = el.dataset.plact.split("|");
    const m = document.querySelector(".menu:not(.plsubmenu)")?._pl;
    if (typeof closeMenu === "function") closeMenu();
    document.querySelector(".plsubmenu")?.remove();
    return runAction(pid, aid, m ? toTargetPayload(m.kind, m.target) : null, null);
  }
  if ((el = t("[data-plchose]"))) {
    ev.stopPropagation();
    const [pid, k, name] = el.dataset.plchose.split("|");
    const m = document.querySelector(".menu:not(.plsubmenu)")?._pl;
    if (typeof closeMenu === "function") closeMenu();
    document.querySelector(".plsubmenu")?.remove();
    return runAction(pid, `${k}:${name}`, m ? toTargetPayload(m.kind, m.target) : null, null);
  }
  if ((el = t("[data-pltab]"))) {
    ev.stopPropagation(); ev.preventDefault();
    P.tab = el.dataset.pltab;
    return render();
  }
  if (t("[data-dtab],[data-cmptab],[data-imgtab]")) { P.tab = null; $("pl-tabbody")?.remove(); }
  if ((el = t("[data-plsetfold]"))) {
    ev.stopPropagation();
    P.setFolded = !P.setFolded;
    return render();
  }
  if ((el = t("[data-plset]"))) {
    ev.stopPropagation();
    const target = el.dataset.plset;
    if (target === "__marketplace__") {
      P.set = "__manager__";
      P.mgrTab = "catalog";
      P.setFolded = false;
      if (!P.catalog.length) sendPlugin("catalog", "", {});
      return render();
    }
    P.set = target;
    P.setFolded = false;
    if (P.set === "__manager__") {
      if (P.mgrTab === "catalog") P.mgrTab = "installed";
      if (P.mgrTab === "activity") sendPlugin("activity", "", {});
      if (!P.catalog.length) sendPlugin("catalog", "", {});
    }
    return render();
  }
  if ((el = t("[data-plmore]"))) {
    ev.stopPropagation();
    send("open", { name: el.dataset.plmore });
    return;
  }
  if ((el = t("[data-plzoom]"))) {
    ev.stopPropagation();
    openDialog(`<div class="pllightbox" role="dialog" aria-modal="true"><img src="${plEsc(el.dataset.plzoom)}" alt="Plugin preview"><div class="f"><button class="btn sm" data-plclose>Close</button></div></div>`);
    return;
  }
  if ((el = t("[data-plopen]")) && !t("button")) {
    ev.stopPropagation();
    P.set = el.dataset.plopen;
    P.setFolded = false;
    return render();
  }
  if (t("[data-stab]")) { P.set = null; }
  if ((el = t("[data-plfilter]"))) {
    ev.stopPropagation();
    P.filter = el.dataset.plfilter;
    if (P.filter === "activity") sendPlugin("activity", "", {});
    if (P.filter !== "activity" && !P.catalog.length) sendPlugin("catalog", "", {});
    return render();
  }
  if ((el = t("[data-plmgr]"))) {
    ev.stopPropagation();
    P.mgrTab = el.dataset.plmgr;
    if (P.mgrTab === "activity") sendPlugin("activity", "", {});
    if (P.mgrTab === "catalog") sendPlugin("catalog", "", {});
    return render();
  }
  if ((el = t("[data-plcatprompt]"))) {
    ev.stopPropagation();
    const p = P.catalog.find((x) => x.id === el.dataset.plcatprompt);
    if (p) showInstallPrompt(p, p.path || "");
    return;
  }
  if ((el = t("[data-pladdmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    showMenu0?.(el, [
      ["Install from folder…", "data-plpick"],
      ["Create a plugin…", "data-plcreatehelp"],
      ["Developer docs ↗", 'data-plmore="https://developer.runkiri.com/plugins/"'],
    ]);
    return;
  }
  if ((el = t("[data-plcreatehelp]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    openDialog(`<div class="plmodal" role="dialog" aria-modal="true">
      <div class="mh">${plMark({ name: "Kiri", mark: { icon: "plug", colour: "#2563EB" } }, 24)}<div><h3>Create a Kiri plugin</h3><small>WebAssembly or container sandbox</small></div><button type="button" class="btn sm x" data-plclose aria-label="Close">✕</button></div>
      <div class="plbody" style="padding-bottom:0">
        <p class="pltext" style="margin:0">Scaffold a ready-to-build Rust WebAssembly plugin with one command:</p>
        <div class="pllog"><div>kiri plugin new my-plugin</div><div>cd my-plugin &amp;&amp; cargo build --target wasm32-unknown-unknown --release</div><div>cp target/wasm32-unknown-unknown/release/*.wasm plugin.wasm</div><div>kiri plugin install .</div></div>
        <div class="plbtns"><button type="button" class="btn sm primary" data-plpick data-plclose>Install from folder…</button><button type="button" class="btn sm" data-plclose>Close</button></div>
      </div>
    </div>`);
    return;
  }
  if ((el = t("[data-plpick]"))) { ev.stopPropagation(); return sendPlugin("pick", "", {}); }
  if ((el = t("[data-plinstall]"))) {
    ev.stopPropagation();
    if (!el.dataset.plsha) return showNotice("kiri", "Missing plugin digest — reopen install prompt", "bad");
    return sendPlugin("install", "", { path: el.dataset.plinstall, sha256: el.dataset.plsha });
  }
  if ((el = t("[data-pltoggle]"))) {
    ev.stopPropagation();
    const id = el.dataset.pltoggle, next = el.getAttribute("aria-checked") !== "true";
    return sendPlugin(next ? "on" : "off", id, {});
  }
  if ((el = t("[data-plswitch]"))) {
    el.setAttribute("aria-checked", el.getAttribute("aria-checked") === "true" ? "false" : "true");
    return;
  }
  if ((el = t("[data-plrefresh]"))) {
    ev.stopPropagation();
    invalidateCache(el.dataset.plrefresh);
    return render();
  }
  if ((el = t("[data-plgo]")) && el.dataset.plgo) {
    ev.stopPropagation(); ev.preventDefault();
    const go = el.dataset.plgo, owner = el.dataset.plowner || "", ask = el.dataset.plask;
    if (ask && !window.confirm(ask)) return;
    return navigate(go, owner);
  }
  if ((el = t("[data-plrowmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const pid = el.dataset.plrowmenu;
    let items = [];
    try { items = JSON.parse(el.dataset.plmenujson || "[]"); } catch {}
    showMenu0?.(el, items.map((x) => [plEsc(x.label), `data-plgo="${plEsc(x.go || "")}" data-plask="${plEsc(x.ask || "")}" data-plowner="${plEsc(pid)}"`]));
    return;
  }
  if ((el = t("[data-plmgrmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const id = el.dataset.plmgrmenu, p = P.byId[id];
    if (!p) return;
    showMenu0?.(el, [
      ...(p.settings?.length ? [["Settings", `data-plgo="settings" data-plowner="${plEsc(id)}"`]] : []),
      ["Activity", `data-plview="plugins:activity"`],
      ["Permissions", `data-plshowperms="${plEsc(id)}"`],
      ["Remove…", `data-plrm="${plEsc(id)}"`, "danger"],
    ]);
    return;
  }
  if ((el = t("[data-plshowperms]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const p = P.byId[el.dataset.plshowperms];
    if (p) showInstallPrompt(p, null);
    return;
  }
  if ((el = t("[data-plrm]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const id = el.dataset.plrm;
    sendPlugin("remove", id, {});
    return;
  }
  if ((el = t("[data-plhide]"))) {
    P.hidden.add(el.dataset.plhide);
    if (typeof closeMenu === "function") closeMenu();
    return render();
  }
  if (P.panel && !t(".plpanel")) closePanel();
  if (!t(".plsubmenu") && !t("[data-plchoice],[data-plsubof]")) document.querySelector(".plsubmenu")?.remove();
}, true);

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest?.("[data-plsearch]");
  if (!inp) return;
  P.search = inp.value;
  const pos = inp.selectionStart;
  render();
  const next = document.querySelector("[data-plsearch]");
  if (next) { next.focus(); try { next.setSelectionRange(pos, pos); } catch {} }
}, true);

document.addEventListener("submit", (ev) => {
  const form = ev.target.closest?.("form[data-plform], form[data-plsettings]");
  if (!form) return;
  ev.preventDefault();
  if (form.dataset.plsettings) {
    const id = form.dataset.plsettings;
    P.setErrors[id] = {};
    sendPlugin("set", id, readFormValues(form));
    return;
  }
  if (form.dataset.plform) {
    runAction(form.dataset.plowner, form.dataset.plform, null, readFormValues(form));
  }
}, true);

document.addEventListener("contextmenu", (ev) => {
  const t = (s) => ev.target.closest?.(s);
  let el;
  if ((el = t("[data-plnote]"))) {
    ev.preventDefault(); ev.stopPropagation();
    const id = el.dataset.plnote;
    showMenu0?.(el, [["Hide note", `data-plhide="${plEsc(id)}:note"`], ["Plugin settings", `data-plgo="settings" data-plowner="${plEsc(id)}"`]]);
    return;
  }
  if ((el = t("th.plcol"))) {
    ev.preventDefault(); ev.stopPropagation();
    const id = el.dataset.plcolp, v = el.closest("table")?.dataset.view || "";
    showMenu0?.(el, [["Hide column", `data-plhide="${plEsc(id)}:col:${plEsc(v)}"`]]);
    return;
  }
  if ((el = t("#content tr.row[data-key], #content tbody tr[data-key]"))) {
    const more = el.querySelector("[data-more]");
    if (more && typeof openMenu === "function") {
      ev.preventDefault(); ev.stopPropagation();
      openMenu(more, more.dataset.more);
      const m = document.querySelector(".menu");
      if (m) {
        m.style.left = `${Math.min(ev.clientX, innerWidth - m.offsetWidth - 8)}px`;
        m.style.top = `${Math.min(ev.clientY, innerHeight - m.offsetHeight - 8)}px`;
      }
      return;
    }
    const tblView = el.closest("table[data-view]")?.dataset.view || ui.view;
    const kindMap = { containers: "container", images: "image", volumes: "volume", networks: "network", builds: "build", pods: "pod", services: "service", compose: "compose-project" };
    const rkind = kindMap[tblView];
    if (rkind) {
      const target = { kind: rkind, id: el.dataset.key, name: el.dataset.key };
      const acts = enabled().flatMap((p) => (p.places?.actions || []).filter((a) => a.on === rkind && matchesWhen(a.when, rkind, target)).map((a) => [p, a]));
      if (acts.length) {
        ev.preventDefault(); ev.stopPropagation();
        const items = acts.map(([p, a]) => [`${plMark(p, 14)}${plEsc(a.label)}`, `data-plact="${plEsc(p.id)}|${plEsc(a.id)}"`]);
        showMenu0?.(el, items);
        const m = document.querySelector(".menu");
        if (m) {
          m._pl = { kind: rkind, target };
          m.style.left = `${Math.min(ev.clientX, innerWidth - m.offsetWidth - 8)}px`;
          m.style.top = `${Math.min(ev.clientY, innerHeight - m.offsetHeight - 8)}px`;
        }
      }
    }
  }
}, true);

/* ---------- Incoming host events (api/plugins.md §5) ---------- */
function syncShareTunnels() {
  const next = {};
  for (const p of enabled()) {
    const sh = p.shares;
    if (!sh || typeof sh !== "object") continue;
    for (const [target, info] of Object.entries(sh)) {
      const arr = next[target] || (next[target] = []);
      arr.push({
        pluginId: p.id,
        label: (info?.label || p.places?.share?.[0]?.label || p.name).replace(/\s+Tunnel$/i, ""),
        url: info?.url || "",
        state: info?.state || (info?.url ? "live" : "starting"),
        hostPort: info?.host_port || 0,
      });
    }
  }
  P.shareTunnels = next;
}

function onEvent(e) {
  switch (e.type) {
    case "plugins":
      P.list = Array.isArray(e.plugins) ? e.plugins : [];
      P.byId = Object.fromEntries(P.list.map((p) => [p.id, p]));
      P.setErrors = {};
      syncShareTunnels();
      renderStatusNotes();
      renderSidebar();
      if (P.page || ui.view === "settings" || P.list.length) render();
      break;
    case "plugin-result": {
      const p = P.pending.get(e.req);
      if (p) {
        P.pending.delete(e.req);
        if (e.ok) p.resolve(e.result);
        else p.reject(new Error(e.error || "Plugin job failed"));
      }
      break;
    }
    case "plugin-notice":
      showNotice(e.id, e.text, e.tone, e.button);
      break;
    case "plugin-refresh":
      invalidateCache(e.place === "all" ? "" : `${e.place}:${e.id}:`);
      render();
      break;
    case "plugin-prompt":
      if (e.error) showNotice("kiri", e.error, "bad");
      else if (e.plugin) showInstallPrompt(e.plugin, e.path || "");
      break;
    case "plugin-activity":
      P.activity = Array.isArray(e.lines) ? e.lines : [];
      if (ui.view === "settings" && P.set === "__manager__" && (P.mgrTab === "activity" || P.filter === "activity")) render();
      break;
    case "plugin-catalog":
      P.catalog = Array.isArray(e.plugins) ? e.plugins : [];
      if (ui.view === "settings" && P.set === "__manager__") render();
      break;
    case "plugin-settings-error":
      if (e.id && e.errors) { P.setErrors[e.id] = e.errors; render(); }
      break;
  }
}

window.KIRI_PLUGINS = { onEvent, showChecks, showInstallPrompt, state: P };
})();
