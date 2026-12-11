# Kiri plugins: the contract, API 1

One contract, three parties: the **plugin** (a program in a box), the **engine**
(owns installed plugins and runs them) and the **window** (draws every place).
A plugin never draws: it declares places in `kiri-plugin.toml` and answers jobs
with plain data. Kiri checks every value and draws it in its own classes.
No HTML, script, image or font from a plugin enters the window.

Everything here is the same on macOS, Windows and Linux.

## 1. The manifest: `kiri-plugin.toml`

```toml
name = "kafka-ui"            # id: a-z 0-9 and "-", 2 to 32 chars, not a `kiri plugin` verb
version = "0.1.0"
publisher = "acme"
description = "Topics and consumer lag for Kafka containers."
api = "1"
mark = { letters = "KU", colour = "#231F20", icon = "mark.svg" }   # icon optional: one-colour SVG, 8 KB at most

[run]                        # absent: a plugin with no program (static places only)
wasm = "plugin.wasm"         # default: WebAssembly in Wasmtime sandbox (or image = "Dockerfile" for a container)
memory = "256MB"             # default 256MB, 1GB at most
while = "job"                # "job" (default: started for a job, stopped when idle 60 s) | "on" (runs while switched on)

[adds]
commands = [{ name = "topics", help = "List topics", args = "[--all]" }]
actions  = [{ id = "lag", on = "container", label = "Show consumer lag", when = { image = "*kafka*" } }]
share    = [{ name = "tunnel", label = "Acme Tunnel" }]
deploy   = [{ name = "acme", label = "Acme Cloud" }]
scan     = [{ name = "acme-scan", label = "Acme Scan" }]
checks   = [{ on = "before-pull", timeout = "2s" }]

[window]
status  = true                                              # A  one note in the status bar
tabs    = [{ id = "topics", on = "container", label = "Topics", when = { image = "*kafka*" } }]   # C
facts   = [{ id = "lag", on = "container", label = "Lag" }]                                      # C  a line in the page head
columns = [{ id = "lag", on = "containers", label = "Lag" }]                                     # H
page    = { label = "Kafka", icon = "stack" }                                                    # D  one page under Plugins
section = { name = "Kafka", settings = true, pages = [                                           # E  its own section
  { id = "topics", label = "Topics", icon = "list" },
  { id = "groups", label = "Consumer groups", icon = "users" } ] }
notices = true                                               # N  toasts in the window

[needs]
containers = "read"          # "read" | "manage"
images = "read"              # "read"
events = ["container.started", "container.stopped", "image.pulled"]
sites = ["api.example.com"]  # hosts `http.fetch` may reach; none listed: no internet

[[settings]]                 # G  drawn as the plugin's settings pane
key = "broker"
label = "Broker address"
help = "Host and port of the Kafka broker"
type = "text"                # text | url | number | switch | choice | secret
default = "kafka:9092"
choices = []                 # for type = "choice"
```

`on` for actions, tabs and facts: `container`, `compose-project`, `image`.
`on` for columns: `containers`, `images`. `when` keys (all optional, all must
match; `*` is a wildcard): `image`, `name`, `state`, `label` (`"key"` or `"key=value"`).
`page` and `section` cannot both be set. A section has 2 to 5 pages.
Limits: 2 actions per target kind shown in a menu (more go in a submenu named
after the plugin), 1 column per list, 1 status note, labels 24 characters.

Unknown keys are an error, so a typo is found at install and not at run time.

### Permission lines

The install prompt lists, in this order and in these words, what the manifest
asks for. A plugin gets nothing it did not list; a call it has no line for is
refused with the line it needs.

| Manifest | Line |
|---|---|
| `[window] status` | Show a note in the status bar |
| `[adds] actions` | Add items to the menus of containers, Compose projects and images |
| `[window] tabs`, `facts` | Add tabs and lines to detail pages |
| `[window] columns` | Add a column to lists |
| `[window] page` | Add a page under Plugins in the sidebar |
| `[window] section` | Add its own section to the sidebar |
| `[window] notices` | Show notices in the window |
| `[adds] commands` | Add commands under `kiri plugin NAME` |
| `[adds] share` / `deploy` / `scan` | Be a way to share / a place to deploy to / a scanner |
| `[adds] checks` | Check before pull, run or build, and answer allow, warn or block |
| `containers = "read"` | See your containers: names, images, state, ports and labels |
| `containers = "manage"` | Start, stop and restart your containers |
| `images = "read"` | See your images: names, tags and sizes |
| `sites` | Reach HOST, HOST and HOST (one line; "No internet" when none) |
| `type = "secret"` setting | Keep a secret you type |

## 2. Plugin ⇄ engine: jobs and calls

A plugin runs in one of two sandboxes, sharing the exact same JSON job and call
objects and the exact same permission gate:

1. **WebAssembly (`[run] wasm = "plugin.wasm"`, default):** runs in-process in
   Wasmtime with no filesystem, no sockets, memory cap (`memory`), and
   epoch-interruption timeouts. Exports `memory`, `kiri_alloc(len) -> ptr`, and
   `kiri_handle(ptr, len) -> (out_ptr << 32) | out_len`; imports
   `kiri.kiri_call(ptr, len) -> (res_ptr << 32) | res_len` for host calls.
2. **Container (`[run] image = "Dockerfile"` or image ref):** runs in a
   container the engine starts with no capabilities, read-only root, memory
   limit, no network at all, no Docker socket, and no mounts. Speaks JSON, one
   object per line, on stdin and stdout (stderr is its log, kept in Activity).

In both runtimes, anything the plugin reaches on the internet goes through
`http.fetch`, which the engine executes and checks against `sites`.

Engine → plugin, a **job**. Every job carries the plugin's current settings
(secrets left out) and the window's language tag:

```json
{"job":"j12","kind":"page","page":"topics","settings":{"broker":"kafka:9092"},"lang":"en"}
```

Plugin → engine, its **answer** (exactly one per job):

```json
{"job":"j12","result":{"count":3,"blocks":[{"text":"…"}]}}
{"job":"j12","error":"Can't reach the broker"}
```

| `kind` | Extra fields | `result` |
|---|---|---|
| `hello` | `version` (Kiri's) | `{}` (sent once after start; an answer within 10 s means ready) |
| `page` | `page` (`"main"` for `[window] page`, else the section page's id) | `{ count?, subtitle?, blocks }` |
| `tab` | `tab`, `target` | `{ blocks }` |
| `fact` | `fact`, `target` | `{ text, tone? }` or `null` (no line) |
| `column` | `column`, `list`, `rows: [target]` | `{ cells: { "<key>": { text, tone? } \| null } }` |
| `action` | `action`, `target` (or `null`), `values?` (a form's fields) | `{ toast?: { text, tone }, open?: go, refresh?: true, modal?: { title, subtitle?, blocks } }` |
| `command` | `name`, `args: [..]` | `{ out: "text", code: 0 }` |
| `settings.check` | `values` | `{ ok: true }` or `{ ok: false, errors: { key: "why" } }` |
| `event` | `event`, `data` | `{}` |
| `check` | `hook`, `ref` | `{ answer: "allow"\|"warn"\|"block", reason? }` |

A job has 10 s to answer (2 s for `check`, 60 s for `action` and `command`).
A job that fails or runs out of time is recorded in Activity and the place
shows Kiri's own error state; the window never waits on a plugin.

`target` is what a place is about:

```json
{"kind":"container","id":"a1…","name":"web","image":"nginx:alpine","state":"running","labels":{},"ports":[{"public":8080,"private":80,"type":"tcp"}],"project":"shop"}
{"kind":"compose-project","name":"shop","services":["web","db"]}
{"kind":"image","id":"sha256:…","ref":"nginx:alpine","size":52428800}
```
`key` for column cells: a container's `id`, an image's `ref`.

Plugin → engine, a **call** (any time while it runs), answered on stdin:

```json
{"call":"c3","op":"status.set","args":{"text":"3 lagging","tone":"warning"}}
{"call":"c3","result":{}}
{"call":"c3","refused":"Show a note in the status bar"}
```

| `op` | `args` | Needs |
|---|---|---|
| `status.set` | `{ text, tone?, lines?: [{text,tone?}], buttons?: [{label, go}] }`, or `null` to clear | `status` |
| `counts.set` | `{ "<pageId>": number \| null }` | `page` or `section` |
| `notify` | `{ text, tone?, button?: {label, go} }` (1 every 10 s, extras dropped and counted) | `notices` |
| `refresh` | `{ place: "page"\|"tab"\|"column"\|"fact"\|"all", id? }` (the window asks again if it is showing it) | the place |
| `containers.list` | `{}` → `[target]` | `containers` |
| `containers.act` | `{ id, do: "start"\|"stop"\|"restart" }` | `containers = "manage"` |
| `images.list` | `{}` → `[target]` | `images` |
| `store.get` / `store.set` | `{ key }` / `{ key, value }` (1 MB in all, kept per plugin) | — |
| `settings.get` | `{}` → `{ key: value }` (secrets as given: a secret is the plugin's own) | — |
| `http.fetch` | `{ method?, url, headers?, body? }` → `{ status, headers, body }` (https only; the host must be in `sites`; a redirect off the list is refused; 10 MB at most; 30 s) | `sites` |
| `log` | `{ text, level? }` | — |

Tones everywhere: `plain` (default), `good`, `warning`, `bad`, `info`.

`go` (a button's or note's destination), a string: `page:<pageId>` (the
plugin's own page), `tab:<tabId>`, `settings`, `action:<actionId>`,
`view:<kiri view>[:<pluginId>]` (`containers`, `compose`, `images`, `volumes`, `networks`, `share[:<pluginId>]`),
`container:<id>`, `image:<ref>`, `project:<name>`, `url:https://…` (opened in
the browser, only for hosts in `sites` or the manifest's `homepage`).
A plugin can't send the window anywhere else.

Sidebar rule: plugins do **not** add a `Plugins` sidebar section or sidebar rows
by default. Provider plugins (`[adds] share`, `[adds] scan`) integrate into
Kiri's native views via provider filter tabs (e.g. **Share → Cloudflare Tunnel**).
Global plugins with `page` or `section` open from **Settings → Plugins** (and
switch multi-page views in the top toolbar tabs); a user can opt in to **Show in
sidebar** per plugin in Settings, which pins one row inside Kiri's nav with no
separate sidebar section.

## 3. Blocks

What `page` and `tab` return. Kiri draws each in its own classes, in order.
An unknown block or a wrong field is dropped and recorded; the rest still draws.

```
{ h: "Heading", sub?: "small text" }
{ text: "Paragraph" }
{ notice: "Text", tone?, button?: { label, go } }
{ tiles: [{ k: "Label", v: "Value", sub?: "detail", tone? }] }                 up to 4
{ facts: [["Name", "Value"], …] }                                              up to 24
{ table: { cols: ["A","B"], rows: [{ key?, cells: [cell,…], menu?: [{label, go, ask?}] }], right?: [colIndex], empty?: "No rows" } }   up to 500 rows, 8 cols
    cell = "text" | { text, sub? } | { badge: "3 high", tone? } | { mono: "sha256:…" } | { link: "text", go } | { muted: "text" }
{ log: ["line", …], follow?: true }                                            up to 2000 lines
{ buttons: [{ label, go, primary?, ask? }] }                                   up to 3
{ form: { id, fields: [{ key, label, help?, type, value?, choices? }], submit: "Save" } }   submit sends job `action` with action = form id, values
{ empty: { title, text?, button?: { label, go } } }
{ cols: [[block,…],[block,…]] }                                                2 columns, no nesting
```
`ask` is a question Kiri asks before it runs the button ("Delete topic orders?").
Text is plain text: no markup of any kind is read from it.

## 4. Engine API (the window's hosts and the CLI use only this)

On the engine's own socket, beside the Docker API. JSON in and out.

| Route | Body | Answer |
|---|---|---|
| `GET /kiri/plugins` | | `{ plugins: [Plugin] }` |
| `GET /kiri/plugins/events` | | a stream, one JSON object per line (§5 events), first the `plugins` snapshot |
| `POST /kiri/plugins/prompt` | `{ path }` (a folder with `kiri-plugin.toml`) | `{ plugin: Plugin }` (not installed: for the install prompt) or `400 { message }` |
| `POST /kiri/plugins/install` | `{ path }` | `{ plugin: Plugin }` |
| `POST /kiri/plugins/{id}/on`, `…/off` | | `{ plugin }` |
| `DELETE /kiri/plugins/{id}` | | `{}` |
| `PUT /kiri/plugins/{id}/settings` | `{ key: value, … }` | `{ plugin }` or `400 { errors }` |
| `POST /kiri/plugins/{id}/job` | a job without `job`, `settings`, `lang` filled in | `{ result }` or `{ error }` |
| `GET /kiri/plugins/activity?id=` | | `{ lines: [{ at, id, kind, ok, ms, text }] }` (newest first, 500 kept) |

`Plugin` (also what the window gets in the `plugins` event):

```json
{ "id":"kafka-ui","name":"Kafka UI","publisher":"acme","version":"0.1.0","description":"…",
  "mark":{"letters":"KU","colour":"#231F20","svg":"<path d=…/>"},
  "on":true, "state":"ready", "error":"",
  "perms":["Show a note in the status bar","…"],
  "places":{ "status":true, "notices":true,
    "actions":[{"id":"lag","on":"container","label":"Show consumer lag","when":{"image":"*kafka*"}}],
    "tabs":[…], "facts":[…], "columns":[…],
    "page":{"label":"Kafka","icon":"stack","count":3},
    "section":null, "share":[], "deploy":[], "scan":[], "checks":[], "commands":[…] },
  "settings":[{"key":"broker","label":"…","help":"…","type":"text","value":"kafka:9092","choices":[]}],
  "status":{"text":"3 lagging","tone":"warning","lines":[],"buttons":[]} }
```
`state`: `ready` (answers jobs), `starting`, `off`, `failed` (with `error`), `static` (no program).
A secret setting's `value` is `""` with `"set": true|false`; its text never leaves the engine for the window.
`mark.svg` is the icon's path data only, already checked (one `<path>`, no script, no links).

## 5. Window ⇄ host

Host → page, through `kiri.on(e)`:

| `e.type` | Fields | When |
|---|---|---|
| `plugins` | `plugins: [Plugin]` | at start and after every change (install, switch, settings, status, counts) |
| `plugin-result` | `req`, `ok`, `result` \| `error` | the answer to a `job` the page sent |
| `plugin-notice` | `id`, `text`, `tone`, `button?` | a plugin's `notify` |
| `plugin-refresh` | `id`, `place`, `what?` | a plugin's `refresh`: ask again if showing |
| `plugin-prompt` | `req`, `plugin` \| `error` | the answer to `prompt` |
| `plugin-activity` | `lines` | the answer to `activity` |

Page → host, `send("plugin", { action, id, value })`:

| `action` | `id` | `value` |
|---|---|---|
| `list` | | (asks for a fresh `plugins`) |
| `job` | plugin id | `{ req, kind, … }` (§2 job fields) → `plugin-result` |
| `on` / `off` / `remove` | plugin id | |
| `set` | plugin id | `{ key: value }` |
| `pick` | | (the host opens a folder picker, then sends `plugin-prompt`) |
| `prompt` | | `{ req, path }` → `plugin-prompt` |
| `install` | | `{ path }` |
| `open` | plugin id | `{ url }` (checked against the plugin's `sites` and `homepage`) |
| `activity` | plugin id or `""` | → `plugin-activity` |

## 6. Command line

```
kiri plugin ls                      installed plugins, their state and places
kiri plugin install PATH [--yes]    shows the prompt, asks, installs
kiri plugin rm NAME
kiri plugin on NAME | off NAME
kiri plugin show NAME               the manifest's places and permission lines
kiri plugin set NAME KEY VALUE      a setting
kiri plugin activity [NAME]
kiri plugin check [PATH]            reads kiri-plugin.toml and says what is wrong
kiri plugin new NAME                a starter folder: manifest, Dockerfile, program
kiri plugin NAME COMMAND [ARGS…]    a plugin's own command
```

## 7. Security model & hard boundaries

The primary threat in a desktop plugin ecosystem is **silent credential or local-data exfiltration** via a lookalike plugin, a compromised update, or UI spoofing — not exotic sandbox escapes. Kiri enforces six non-negotiable boundaries:

1. **Zero host, kernel, or socket access — ever.** Plugins never receive the Docker socket, host filesystem paths, raw sockets, arbitrary subprocess execution, or any kernel/VM/guest-agent hook. Every capability is a narrow, typed host call gated by `kiri-plugin.toml`.
2. **Zero plugin code in Kiri's window — ever.** No plugin HTML, JavaScript, CSS, or iframes enter the WebView. Kiri renders declarative JSON blocks natively under strict CSP, marks plugin modals with an unremovable `"Drawn by <plugin>"` attribution, and restricts secret inputs strictly to Kiri's native Settings pane (never plugin-drawn forms).
3. **Immutable, verified artifacts.** WebAssembly (`.wasm`) is the default runtime; every plugin folder is staged first (rejecting symlinks and enforcing file/size caps), hashed with SHA-256, and verified against the digest approved at prompt time. Container plugins must use `--network=none` builds and digest-pinned images (`image@sha256:…`) before public distribution; Marketplace releases require Ed25519 publisher signatures so publisher identity is cryptographic rather than self-declared text.
4. **Permission escalation resets secrets.** Any reinstall/upgrade that changes publisher identity or expands `[needs] sites` clears stored secrets (and deletes them from OS Keychain) and requires fresh user consent. Secrets are stored in OS Keychain (passed over stdin via `security -i`, never in `argv`) with atomic `0600` fallback only when Keychain is unavailable.
5. **Default-deny networking & strict target isolation.**
   - Outbound `http.fetch` is HTTPS-only, allowlisted to declared `sites` (dynamic `$url_setting` entries may not declare a manifest `default`), IP-pinned per redirect hop via a custom resolver (blocking loopback, cloud metadata `169.254.169.254`, NAT64/6to4, reserved ranges, and private LAN on static sites), and strips hop-by-hop/`Host`/`Proxy-*` headers.
   - Local container access (`container.http`, `container.tcp`, `containers.act`) is scoped strictly to non-internal user containers' published TCP ports — never `kiri-*` containers, never other plugins, never arbitrary host ports.
   - Containers given the Docker socket are refused all `/kiri/plugins/*` routes and cannot send `X-Kiri-Anyway` or forge Kiri's per-boot `kiri.plugin.token` check-exemption nonce; WSL callers are refused all mutating `/kiri/plugins/*` routes.
6. **Blast-radius isolation.** Wasmtime enforces memory, table-element, single-memory, epoch-timeout, and per-job host-call caps; container plugins run with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64 --cpus=1` and bounded stdio/writer queues (Share provider container plugins that declare `[adds] share` and `[needs] containers = "connect"|"manage"` receive scoped bridge networking + `host.kiri.internal` and `--pids-limit=128`; image scanner plugins declaring `[needs] images = "scan"` receive a scoped persistent cache volume at `/var/cache/kiri-plugin`). Stalled plugins are killed on deadline so a misbehaving plugin can never hang `docker start`, `docker pull`, or Kiri's UI.

## 8. Share providers, grouped settings, and image scanning

Plugins never ship HTML, CSS, or JavaScript. Kiri draws every Share picker, live tunnel pill, and Settings pane natively from declarative manifest metadata and JSON job replies:

- **`[adds] share`**: each entry may declare `protocols = ["http"]` (values: `http`, `https`, `tcp`, `udp`) and `options = ["kind", ...]` (setting keys Kiri draws inline in the Share picker).
- **`[account]`**: `{ service = "Cloudflare", secret = "token", check = true }` renders a native account status card and a `Check` action that invokes `{ kind: "settings.check" }`.
- **`[[groups]]` & conditional settings**: settings may declare `group = "<group_id>"`, `style = "segmented"` (for `type = "choice"`), and `when = { key = "value" }` so dependent fields appear only when they apply.
- **Share jobs & host ops**:
  - Jobs: `settings.check`, `share.preview`, `share.open`, `share.close`, `share.list`.
  - Host ops: `tunnel.start` (returns `host_port`, `local_url`, `target_addr`, `target_url`, and `state`), `tunnel.stop`, and `share.changed` (`{ id, state: "starting"|"live"|"down", why }`).
  - Stale share records are pruned automatically when the target container stops or is removed.
- **Image scanning (`[needs] images = "scan"`)**: grants `image.scan` and mounts a plugin-scoped persistent cache volume (`kiri-plugin-cache-<id>:/var/cache/kiri-plugin`) for vulnerability databases such as Trivy's.
- **Catalogue install (`kiri plugin install <name>`)**: when the argument is a valid plugin ID rather than a local path, Kiri fetches the signed official directory (`runkiri.com/plugins/index.json` + `.sig`), verifies the root Ed25519 signature, downloads the `.kpkg`, verifies its SHA-256 and publisher signature, and runs the standard permission prompt before installing.

