//! `kiri ui`: a tiny native window over `kiri daemon`.
//!
//! The system's own WebKit in a native window: AppKit through objc2 on the
//! Mac (`mac.rs`), GTK on Linux (`gtk.rs`). No UI framework and no bundled
//! browser. The page is a single embedded HTML file
//! with hand-written CSS. It sends JSON commands with
//! `webkit.messageHandlers.kiri.postMessage('{"cmd":"start"}')`, and the
//! engine thread pushes JSON events back with `kiri.on({...})`.

use std::fmt::Write as _;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

// The window itself, per system; everything else here is shared.
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
mod macsetup;
#[cfg(target_os = "macos")]
use mac as window;
#[cfg(target_os = "linux")]
mod gtk;
#[cfg(any(target_os = "linux", test))]
mod sni;
#[cfg(target_os = "linux")]
use gtk as window;
pub use window::run;
#[cfg(target_os = "macos")]
use crate::{import, setup, update};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{import, setup, update};

mod announce;
mod assemble;
// Linux's window never updates itself: only untouched (fresh) is used there.
// update.rs's tests check the file `kiri update --when-away` makes with it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod away;
mod lang;
#[cfg(unix)]
mod term;
mod termwire;
mod brands;
mod compose;
mod composetech;
mod recheck;
mod detail;
mod hub;
mod k8s;
mod lastlogs;
mod storage_prune;
mod logins;
mod weblogin;
mod needs;
mod sharing;
mod usage;

use crate::client;
use crate::diag;

const PAGE: &str = include_str!("index.html");

/// How often the VM panel's figures refresh. The lists refresh on events.
const TICK: Duration = Duration::from_secs(2);
/// The lists also come again this often without an event, so "Up 5 min" and
/// "3 min ago" keep counting. Background requests: they don't keep the VM awake.
const LIST_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
enum Cmd {
    /// Make sure the daemon runs and the VM is awake.
    Start,
    /// Stop every container and let the VM sleep.
    Stop,
    /// The window opened: make sure the engine service runs, so docker and
    /// the lists work, without waking the VM. It stays asleep (Ready) until
    /// something needs it; only Start wakes it on purpose.
    Connect,
    Quit,
    /// Something changed: send the lists again.
    Refresh,
    Pull(String),
    /// An image, after the stopped containers made from it (their ids).
    RemoveImage(String, Vec<String>),
    /// Run an image detached with its own command.
    /// An image, and the environment the Run popover asked for.
    Run(String, Vec<String>),
    /// `start`, `stop`, `restart`, `pause`, `unpause` or `remove`.
    Container { action: String, id: String },
    RemoveVolume(String),
    RemoveNetwork(String),
    /// Settings → About: the engine's details.
    About,
    /// Settings → Domains: turn `*.kiri.local` on or off (asks for the password).
    Domains(bool),
    /// Settings → Network: link `/var/run/docker.sock` to Kiri when free (macOS).
    TakeSocket,
    /// New published ports for a container: `[{container_port, host_port, proto, host_ip}]`.
    Ports { id: String, ports: serde_json::Value },
    Env { id: String, env: Vec<String> },
}

impl Cmd {
    /// What an action is called in the log (and its op id), and what it acts on.
    fn op(&self) -> Option<(&str, String)> {
        Some(match self {
            Cmd::Start => ("start", String::new()),
            Cmd::Stop => ("stop", String::new()),
            Cmd::Pull(name) => ("pull", name.clone()),
            Cmd::RemoveImage(name, _) => ("rmi", name.clone()),
            Cmd::Run(name, _) => ("run", name.clone()),
            Cmd::Container { action, id } => (action.as_str(), id.chars().take(12).collect()),
            Cmd::RemoveVolume(name) => ("rmvol", name.clone()),
            Cmd::RemoveNetwork(id) => ("rmnet", id.chars().take(12).collect()),
            Cmd::Ports { id, .. } => ("ports", id.chars().take(12).collect()),
            Cmd::Env { id, .. } => ("env", id.chars().take(12).collect()),
            Cmd::Domains(on) => ("domains", on.to_string()),
            Cmd::TakeSocket => ("takesocket", String::new()),
            Cmd::Quit | Cmd::Refresh | Cmd::About | Cmd::Connect => return None,
        })
    }
}

/// A command as the page sends it.
#[derive(serde::Deserialize)]
struct PageCmd {
    cmd: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    source: String,
    /// A container's ID, or a share's number: the page sends either as text
    /// or as a number.
    #[serde(default, deserialize_with = "text_or_number")]
    id: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    ports: serde_json::Value,
    /// A command line (`exec`) or a path in a container (`files`, `preview`, `reveal`).
    #[serde(default)]
    path: String,
    /// A setting's value (`setpref`).
    #[serde(default)]
    value: serde_json::Value,
}

fn text_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    use serde::Deserialize;
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => s,
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    })
}


/// What the menu bar menu shows, as of the engine thread's last refresh.
struct MenuState {
    vm: &'static str,
    /// Running containers: id, name, local address when it has a web port.
    running: Vec<(String, String, Option<String>)>,
}

static MENU: std::sync::Mutex<MenuState> = std::sync::Mutex::new(MenuState { vm: "Not running", running: Vec::new() });

fn menu_state() -> std::sync::MutexGuard<'static, MenuState> {
    MENU.lock().unwrap_or_else(|e| e.into_inner())
}

/// A container's local address, as the page builds it: its chosen
/// `dev.kiri.domain`, else Compose's service.project, else its name. None
/// unless that is a plain host name (weburl::plain_name): a label is
/// anyone's text, and the address is opened from the menu. When HTTPS is on,
/// names `tls::ours` refuses fall back to HTTP if the HTTP router serves,
/// else None.
fn local_url(c: &serde_json::Value, rports: Option<&serde_json::Value>) -> Option<String> {
    let suffix = if crate::daemon::dns::installed() { "kiri.local" } else { "kiri.localhost" };
    local_url_with(c, suffix, crate::daemon::tls::trusted(), rports)
}

fn local_url_with(c: &serde_json::Value, suffix: &str, https: bool, rports: Option<&serde_json::Value>) -> Option<String> {
    if c["Ports"].as_array().is_none_or(|p| p.is_empty()) {
        return None;
    }
    let fqdn = format!("{}.{suffix}", local_name(c)?);
    let scheme = if https && crate::daemon::tls::ours(&fqdn) { "https" } else { "http" };
    let r = rports.and_then(|v| v.get(scheme)).filter(|v| v.is_object());
    if r.is_some_and(|r| r["running"].as_bool() == Some(false) || r["serving"].as_bool() == Some(false)) {
        return None;
    }
    let port = r
        .and_then(|r| {
            let p = r["port"].as_u64()?;
            (p > 0 && r["default"].as_u64() != Some(p)).then(|| format!(":{p}"))
        })
        .unwrap_or_default();
    Some(format!("{scheme}://{fqdn}{port}"))
}

/// The name part of [`local_url`], lower-cased, or None when it is not a
/// plain host name. A `dev.kiri.domain` that is not one gives no address
/// rather than falling back to another name.
fn local_name(c: &serde_json::Value) -> Option<String> {
    let label = |k: &str| c["Labels"][k].as_str().unwrap_or("");
    let host = if !label("dev.kiri.domain").trim().is_empty() {
        crate::weburl::chosen_domain(label("dev.kiri.domain"))
    } else if !label("com.docker.compose.project").is_empty() && !label("com.docker.compose.service").is_empty() {
        format!("{}.{}", label("com.docker.compose.service"), label("com.docker.compose.project")).to_ascii_lowercase()
    } else {
        c["Names"][0].as_str().unwrap_or("").trim_start_matches('/').to_ascii_lowercase()
    };
    crate::weburl::plain_name(&host).then_some(host)
}

/// Whether the Mac or Linux window may go to `url`: only the page itself,
/// in the one load the host just started (`host_load`), into the main
/// frame, from memory (`about:blank`). A link, a dropped file, a form or a
/// script sending the window elsewhere is cancelled, as Windows' page.rs
/// may_navigate does; links open through the "open" command instead.
#[cfg_attr(not(any(target_os = "macos", feature = "window")), allow(dead_code))]
fn may_navigate(host_load: bool, main_frame: bool, url: &str) -> bool {
    host_load && main_frame && url == "about:blank"
}

/// Delivers one JSON event to the page. Callable from any thread.
fn emit(json: String) {
    window::eval(format!("window.kiri && kiri.on({json})"));
}

fn state(name: &str, error: Option<&str>) -> String {
    let mut s = format!(r#"{{"type":"state","state":"{name}""#);
    if let Some(e) = error {
        s.push_str(r#","error":"#);
        json_str(&mut s, e);
    }
    s.push('}');
    s
}

/// Appends `v` as a JSON string literal.
fn json_str(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn spawn_op(f: impl FnOnce() + Send + 'static) {
    let op = diag::op();
    std::thread::spawn(move || {
        let _op = op.map(diag::enter_op);
        f();
    });
}

/// The engine thread: a client of `kiri daemon`. It answers the window's
/// commands and sends it the daemon's lists whenever an event says they
/// changed, so the page never polls.
fn engine(rx: Receiver<Cmd>, tx: Sender<Cmd>) {
    watch(tx.clone());
    watch_plugins();
    let mut connected = false;
    // A command that came while a burst of refreshes was being gathered: it's next.
    let mut next = None;
    loop {
        let cmd = next.take().map_or_else(|| rx.recv_timeout(TICK), Ok);
        // An action the person started works under an op id: its log lines,
        // the engine's for its requests and its error notice all carry it.
        let _op = cmd.as_ref().ok().and_then(Cmd::op).map(|(kind, target)| {
            let op = diag::enter_op(diag::new_op(kind));
            diag::info!("action started", action = kind, target = target);
            op
        });
        match cmd {
            Ok(Cmd::Start) => {
                emit(state("booting", None));
                match ensure_daemon().and_then(|()| expect_ok(client::request("POST", "/kiri/wake", None))) {
                    Ok(()) => {
                        // `docker build` through Kiri, if setup ran before the daemon was up.
                        std::thread::spawn(setup::ensure_builder);
                        refresh(&mut connected);
                    }
                    Err(e) => {
                        diag::warn!("action failed", action = "start", error = e);
                        emit(state("stopped", Some(&e.to_string())));
                    }
                }
            }
            Ok(Cmd::Connect) => match ensure_daemon() {
                Ok(()) => {
                    std::thread::spawn(setup::ensure_builder);
                    refresh(&mut connected);
                }
                Err(e) => {
                    diag::warn!("engine not reached", error = e);
                    emit(state("stopped", Some(&e.to_string())));
                }
            },
            // Stop means off: every container stopped, the VM off until Start
            // (nothing wakes it meanwhile), and this window's shares closed.
            Ok(Cmd::Stop) => {
                emit(state("stopping", None));
                sharing::close_all();
                if let Err(e) = stop_engine() {
                    emit(notice("error", &e.to_string()));
                }
                refresh(&mut connected);
            }
            Ok(Cmd::Refresh) => {
                // Events come in bursts (create, start, …): one refresh per burst. Anything
                // else ends the burst and runs after it, so a removal among the events (58
                // failed ones going 60 ms apart) isn't lost and each shows as it's done.
                loop {
                    match rx.recv_timeout(Duration::from_millis(60)) {
                        Ok(Cmd::Refresh) => {}
                        Ok(other) => break next = Some(other),
                        Err(_) => break,
                    }
                }
                refresh(&mut connected);
            }
            Ok(Cmd::Pull(name)) => pull(name),
            Ok(Cmd::Run(name, env)) => spawn_op(move || {
                // The page shows Starting… until this says how it went.
                let result = run_image(&name, &env);
                emit(serde_json::json!({"type": "ran", "name": name, "error": result.is_err()}).to_string());
                act("run", result);
            }),
            Ok(Cmd::RemoveImage(name, with)) => {
                let tx = tx.clone();
                spawn_op(move || {
                    // The stopped containers made from it go first, never forced: a
                    // running one refuses, and then the image stays too.
                    let mut blocked = None;
                    for id in &with {
                        match client::request("DELETE", &format!("/containers/{}", path_escape(id)), None) {
                            Ok(r) if r.ok() || r.status == 404 => {}
                            Ok(r) => blocked = Some(trf("Kept {name}: {container} couldn't be removed ({error})", &[("name", &name), ("container", &container_name(id)), ("error", &r.error())])),
                            Err(e) => blocked = Some(trf("Kept {name}: {error}", &[("name", &name), ("error", &e)])),
                        }
                        if blocked.is_some() {
                            break;
                        }
                    }
                    match blocked {
                        Some(why) => emit(notice("error", &why)),
                        None => match client::request("DELETE", &format!("/images/{}", path_escape(&name)), None) {
                            Ok(r) if r.ok() => {
                                // Only untagged when another name still points at it: nothing freed.
                                let deleted = r.json().as_array().is_some_and(|a| a.iter().any(|v| v.get("Deleted").is_some()));
                                emit(serde_json::json!({"type": "removed", "name": name, "deleted": deleted}).to_string());
                            }
                            Ok(r) => emit(notice("error", &image_refusal(&name, &r.error()))),
                            Err(e) => emit(notice("error", &e.to_string())),
                        },
                    }
                    // Older daemons send no image events: refresh by hand.
                    let _ = tx.send(Cmd::Refresh);
                });
            }
            Ok(Cmd::Container { action, id }) => {
                let (method, path) = match action.as_str() {
                    "remove" => ("DELETE", format!("/containers/{id}?force=1&v=1")),
                    a @ ("start" | "stop" | "restart" | "pause" | "unpause") => ("POST", format!("/containers/{id}/{a}")),
                    _ => continue,
                };
                spawn_op(move || {
                    let result = expect_done(&action, client::request(method, &path, None));
                    // Refused to start (a port taken): the container's page says why.
                    if let (Err(e), "start") = (&result, action.as_str()) {
                        emit(serde_json::json!({"type": "startfailed", "id": id, "error": e.to_string()}).to_string());
                    }
                    act(&action, result);
                });
            }
            Ok(Cmd::RemoveVolume(name)) => spawn_op(move || act("rmvol", expect_ok(client::request("DELETE", &format!("/volumes/{}", path_escape(&name)), None)))),
            Ok(Cmd::Ports { id, ports }) => spawn_op(move || act("ports", set_ports(&id, ports))),
            Ok(Cmd::Env { id, env }) => spawn_op(move || act("env", set_env(&id, env))),
            Ok(Cmd::About) => spawn_op(about),
            Ok(Cmd::Domains(on)) => {
                let tx = tx.clone();
                spawn_op(move || {
                    let result = if on { setup::domains() } else { setup::remove_domains() };
                    // Cancelling macOS's password prompt is a choice, not an error.
                    match result {
                        Err(e) if !e.to_string().contains("-128") => emit(notice("error", &trf("Could not change container names: {error}", &[("error", &e)]))),
                        _ if crate::daemon::dns::installed() => emit(notice("ok", &tr("Containers now answer at <name>.kiri.local"))),
                        _ if !on => emit(notice("ok", &tr("Containers answer at <name>.kiri.localhost"))),
                        _ => {}
                    }
                    // /var/run/docker.sock was asked for with the same password.
                    if let Some(note) = setup::docker_socket_note().filter(|_| on) {
                        emit(notice("ok", &note));
                    }
                    emit(domains_event());
                    emit_docker_state();
                    let _ = tx.send(Cmd::Refresh);
                });
            }
            Ok(Cmd::TakeSocket) => spawn_op(|| {
                match setup::docker_socket() {
                    Ok(()) if setup::docker_sock() == crate::dockerctx::Endpoint::Kiri => {
                        emit(notice("ok", &tr("/var/run/docker.sock now points to Kiri")));
                    }
                    Ok(()) => {
                        if let Some(note) = setup::docker_socket_note() {
                            emit(notice("ok", &note));
                        }
                    }
                    // Cancelling macOS's password prompt is a choice, not an error.
                    Err(e) if !e.to_string().contains("-128") => emit(notice("error", &trf("Could not link /var/run/docker.sock: {error}", &[("error", &e)]))),
                    Err(_) => {}
                }
                emit_docker_state();
            }),
            Ok(Cmd::RemoveNetwork(id)) => spawn_op(move || act("rmnet", expect_ok(client::request("DELETE", &format!("/networks/{id}"), None)))),
            Ok(Cmd::Quit) | Err(RecvTimeoutError::Disconnected) => {
                quit_with(
                    stop_on_quit(),
                    sharing::close_all,
                    stop_engine,
                    write_stopped_marker,
                    stop_daemon_on_quit,
                );
                return;
            }
            Err(RecvTimeoutError::Timeout) => {
                vm_panel(&mut connected);
                emit_docker_state_if_changed();
                if connected && LISTED.lock().unwrap_or_else(|e| e.into_inner()).elapsed() >= LIST_EVERY {
                    refresh(&mut connected);
                }
            }
        }
    }
}

/// Whether an engine `/events` line can alter container, image, volume or
/// network state shown in the window (`exec_*` lifecycle events never do).
fn event_changes_state(ev: &serde_json::Value) -> bool {
    !ev["Action"].as_str().is_some_and(|a| a.starts_with("exec_"))
}

/// Follows the daemon's event stream on its own thread; each state-changing
/// event asks the engine for a refresh. Reconnects when the daemon comes back.
fn watch(tx: Sender<Cmd>) {
    let _ = std::thread::Builder::new().name("kiri-ui-events".into()).spawn(move || loop {
        if client::alive() {
            if tx.send(Cmd::Refresh).is_err() {
                return;
            }
            let _ = client::events(|ev| !event_changes_state(&ev) || tx.send(Cmd::Refresh).is_ok());
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

/// Streams `/kiri/plugins/events` from the engine and forwards every plugin
/// event (`plugins`, `plugin-notice`, `plugin-refresh`) straight to the page.
fn watch_plugins() {
    let _ = std::thread::Builder::new().name("kiri-ui-plugins".into()).spawn(move || loop {
        if client::alive() {
            let _ = client::stream_json_lines("/kiri/plugins/events", |ev| {
                emit(ev.to_string());
                true
            });
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

fn handle_plugin_cmd(action: String, id: String, value: serde_json::Value) {
    if action == "pick" {
        window::pick_folder(&tr("Choose a plugin folder"), |path| {
            if let Some(p) = path {
                let p_str = p.to_string_lossy().into_owned();
                std::thread::spawn(move || {
                    let body = serde_json::json!({ "path": p_str });
                    let ev = match client::request("POST", "/kiri/plugins/prompt", Some(&body)) {
                        Ok(r) if r.ok() => {
                            let v = r.json();
                            serde_json::json!({ "type": "plugin-prompt", "plugin": v["plugin"], "path": p_str })
                        }
                        Ok(r) => serde_json::json!({ "type": "plugin-prompt", "error": r.error() }),
                        Err(e) => serde_json::json!({ "type": "plugin-prompt", "error": e.to_string() }),
                    };
                    emit(ev.to_string());
                });
            }
        });
        return;
    }
    std::thread::spawn(move || match action.as_str() {
        "list" => {
            if let Ok(r) = client::request("GET", "/kiri/plugins", None) {
                if r.ok() {
                    let v = r.json();
                    emit(serde_json::json!({ "type": "plugins", "plugins": v["plugins"] }).to_string());
                }
            }
        }
        "job" => {
            let req = value["req"].as_str().unwrap_or("").to_owned();
            if !crate::plugins::manifest::valid_id(&id) {
                emit(serde_json::json!({ "type": "plugin-result", "req": req, "ok": false, "error": "invalid plugin id" }).to_string());
                return;
            }
            let ev = match client::request("POST", &format!("/kiri/plugins/{id}/job"), Some(&value)) {
                Ok(r) if r.ok() => {
                    let v = r.json();
                    if let Some(err) = v.get("error").and_then(serde_json::Value::as_str) {
                        serde_json::json!({ "type": "plugin-result", "req": req, "ok": false, "error": err })
                    } else {
                        serde_json::json!({ "type": "plugin-result", "req": req, "ok": true, "result": v["result"] })
                    }
                }
                Ok(r) => serde_json::json!({ "type": "plugin-result", "req": req, "ok": false, "error": r.error() }),
                Err(e) => serde_json::json!({ "type": "plugin-result", "req": req, "ok": false, "error": e.to_string() }),
            };
            emit(ev.to_string());
        }
        "on" | "off" => {
            if crate::plugins::manifest::valid_id(&id) {
                let _ = client::request("POST", &format!("/kiri/plugins/{id}/{action}"), None);
            }
        }
        "remove" => {
            if crate::plugins::manifest::valid_id(&id) {
                let _ = client::request("DELETE", &format!("/kiri/plugins/{id}"), None);
            }
        }
        "set" => {
            if !crate::plugins::manifest::valid_id(&id) {
                return;
            }
            if let Ok(r) = client::request("PUT", &format!("/kiri/plugins/{id}/settings"), Some(&value)) {
                if !r.ok() {
                    let v = r.json();
                    if let Some(errs) = v.get("errors") {
                        emit(serde_json::json!({ "type": "plugin-settings-error", "id": id, "errors": errs }).to_string());
                    } else {
                        emit(toast("error", &r.error()));
                    }
                }
            }
        }
        "prompt" => {
            let req = value["req"].as_str().unwrap_or("").to_owned();
            let path = value["path"].as_str().unwrap_or("").to_owned();
            let ev = match client::request("POST", "/kiri/plugins/prompt", Some(&value)) {
                Ok(r) if r.ok() => serde_json::json!({ "type": "plugin-prompt", "req": req, "plugin": r.json()["plugin"], "path": path }),
                Ok(r) => serde_json::json!({ "type": "plugin-prompt", "req": req, "error": r.error() }),
                Err(e) => serde_json::json!({ "type": "plugin-prompt", "req": req, "error": e.to_string() }),
            };
            emit(ev.to_string());
        }
        "install" => {
            if let Ok(r) = client::request("POST", "/kiri/plugins/install", Some(&value)) {
                if !r.ok() {
                    emit(toast("error", &r.error()));
                }
            }
        }
        "open" => {
            let url = value["url"].as_str().unwrap_or("");
            if !url.is_empty() && crate::plugins::is_safe_url(url) {
                if let Ok(r) = client::request("GET", "/kiri/plugins", None) {
                    if r.ok() {
                        let allowed = r.json()["plugins"].as_array().is_some_and(|arr| {
                            arr.iter().any(|p| {
                                p["id"] == id
                                    && p["on"] == true
                                    && crate::plugins::manifest::url_host(url).is_some_and(|h| {
                                        p["sites"].as_array().is_some_and(|s| s.iter().any(|x| x == &h))
                                            || p["homepage"].as_str().and_then(crate::plugins::manifest::url_host).is_some_and(|home| home == h)
                                            || plugin_share_host(p, &id, &h)
                                    })
                            })
                        });
                        if allowed {
                            open(url);
                        }
                    }
                }
            }
        }
        "activity" => {
            let path = if id.is_empty() {
                "/kiri/plugins/activity".to_owned()
            } else if crate::plugins::manifest::valid_id(&id) {
                format!("/kiri/plugins/activity?id={id}")
            } else {
                return;
            };
            if let Ok(r) = client::request("GET", &path, None) {
                if r.ok() {
                    emit(serde_json::json!({ "type": "plugin-activity", "lines": r.json()["lines"] }).to_string());
                }
            }
        }
        "catalog" => {
            if let Ok(r) = client::request("GET", "/kiri/plugins/catalog", None) {
                if r.ok() {
                    emit(serde_json::json!({ "type": "plugin-catalog", "plugins": r.json()["plugins"] }).to_string());
                }
            }
        }
        _ => {}
    });
}

fn expect_ok(r: io::Result<client::Response>) -> io::Result<()> {
    let r = r?;
    if r.ok() { Ok(()) } else { Err(io::Error::other(r.error())) }
}

/// A container action's answer. Docker's 304 is "already so": Stop on a
/// stopped container, or Start on a running one, as a second click while a
/// stop waits its turn, or `docker` getting there first. Stop on a `--rm`
/// container that already exited and removed itself answers 404, which is
/// likewise already stopped.
fn expect_done(action: &str, r: io::Result<client::Response>) -> io::Result<()> {
    let r = r?;
    if r.ok() || r.status == 304 || (action == "stop" && r.status == 404) {
        Ok(())
    } else {
        Err(io::Error::other(r.error()))
    }
}

/// An action's outcome: errors become a toast, and a log line saying what
/// was attempted; success shows in the next refresh, which its event triggers.
fn act(what: &str, result: io::Result<()>) {
    if let Err(e) = result {
        diag::warn!("action failed", action = what, error = e);
        emit(toast("error", &e.to_string()));
    }
}

fn path_escape(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~:/@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Opens a URL, file or folder the way the system would on a double-click.
pub(crate) fn open(target: impl AsRef<std::ffi::OsStr>) {
    let opener = if cfg!(target_os = "macos") { "/usr/bin/open" } else { "xdg-open" };
    let mut cmd = std::process::Command::new(opener);
    cmd.arg(target);
    #[cfg(target_os = "linux")]
    crate::fontconfig::restore_user_env(&mut cmd);
    let _ = cmd.spawn();
}

/// Shows a file selected in its folder: Finder on the Mac, the file manager
/// on Linux (or just the folder, when it can't select).
pub(crate) fn reveal(path: &std::path::Path) {
    if cfg!(target_os = "macos") {
        let _ = std::process::Command::new("/usr/bin/open").arg("-R").arg(path).spawn();
        return;
    }
    let uri = format!("file://{}", path.display());
    let shown = std::process::Command::new("gdbus")
        .args(["call", "--session", "--dest", "org.freedesktop.FileManager1", "--object-path", "/org/freedesktop/FileManager1"])
        .args(["--method", "org.freedesktop.FileManager1.ShowItems", &format!("['{uri}']"), ""])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !shown && let Some(dir) = path.parent() {
        open(dir);
    }
}

/// Kiri's folder in the home directory, ~/.kiri: the window's settings and
/// files. On the Mac the engine's socket is in it too; on Linux the engine is
/// a system service with its socket in /run/kiri. `KIRI_SOCKET` moves it, as
/// on the Mac (the tests use that).
pub(crate) fn state_dir() -> Option<std::path::PathBuf> {
    if cfg!(target_os = "linux") && std::env::var_os("KIRI_SOCKET").is_none() {
        return std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(crate::flavor::STATE.get()));
    }
    client::socket().ok()?.parent()?.parent().map(std::path::Path::to_path_buf)
}

/// Kiri opening for the first time on this account: no settings were saved
/// before this run (when the window was last on screen and `kiri update
/// --when-away` don't count: away.rs, untouched). Worked out on the first
/// read, before anything is saved.
fn fresh() -> bool {
    static FRESH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FRESH.get_or_init(|| prefs_path().is_some_and(|p| !p.exists() || std::fs::read(&p).is_ok_and(|b| away::untouched(&b))))
}

/// The language step, once: on a first start, or after an update that
/// brings this computer's language (lang::should_ask). The welcome waits behind it.
fn ask_language() {
    static ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if lang::should_ask(fresh(), &prefs(), &lang::os_languages()) && !ASKED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        emit(r#"{"type":"langpick"}"#.to_owned());
    }
}

/// The settings file, for `kiri star-prompt`.
pub(crate) fn prefs_file() -> Option<std::path::PathBuf> {
    prefs_path()
}

/// The window's settings, kept in ~/.kiri/ui.json: font, mono, scale.
fn prefs_path() -> Option<std::path::PathBuf> {
    let dir = state_dir()?;
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join("ui.json"))
}

/// Raw settings from ~/.kiri/ui.json without spawning `launchctl`.
fn prefs_raw() -> serde_json::Value {
    fresh();
    let mut p: serde_json::Value = prefs_path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| serde_json::json!({}));
    if !p.is_object() {
        p = serde_json::json!({});
    }
    p
}

/// The settings, with the defaults for what the person hasn't picked: Kiri
/// starts dark until Settings → Appearance says otherwise.
pub(crate) fn prefs() -> serde_json::Value {
    let mut p = prefs_raw();
    if p.get("theme").is_none() {
        p["theme"] = "dark".into();
    }
    if p.get("startAtLogin").is_none() {
        p["startAtLogin"] = setup::start_at_login().into();
    }
    if p.get("stopOnQuit").is_none() {
        p["stopOnQuit"] = false.into();
    }
    p
}

pub(crate) fn stop_on_quit() -> bool {
    prefs()["stopOnQuit"] == true
}

/// The XDG configuration directory: `$XDG_CONFIG_HOME`, else `$HOME/.config`.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn xdg_config_dir(xdg: Option<&std::path::Path>, home: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    if let Some(dir) = xdg.filter(|p| !p.as_os_str().is_empty()) {
        return Some(dir.to_path_buf());
    }
    home.filter(|p| !p.as_os_str().is_empty()).map(|h| h.join(".config"))
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) const AUTOSTART_DESKTOP: &str = "\
[Desktop Entry]
Type=Application
Name=Kiri
GenericName=Containers
Comment=Run and share containers
Exec=kiri ui
Icon=kiri
Terminal=false
Categories=Development;
StartupWMClass=kiri
";

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn linux_autostart_at(config_dir: &std::path::Path) -> bool {
    config_dir.join("autostart/kiri.desktop").is_file()
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn set_linux_autostart_at(config_dir: &std::path::Path, on: bool) -> io::Result<()> {
    let path = config_dir.join("autostart/kiri.desktop");
    if on {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, AUTOSTART_DESKTOP)
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// `host` is a public DNS host of one of share-capable plugin `p`'s own live
/// shares. An address a plugin only previews is shown as text and never opened.
fn plugin_share_host(p: &serde_json::Value, id: &str, host: &str) -> bool {
    let adds_share = p["places"]["share"].as_array().is_some_and(|a| !a.is_empty());
    if p["id"] != id || !adds_share || !crate::plugins::manifest::public_host(host) {
        return false;
    }
    p["shares"].as_object().is_some_and(|m| {
        m.values().any(|s| {
            s["state"] == "live"
                && s["url"].as_str().and_then(crate::plugins::manifest::url_host).is_some_and(|h| h == host)
        })
    })
}

fn quit_with(
    stop_on_quit: bool,
    close_shares: impl FnOnce(),
    stop_containers: impl FnOnce() -> io::Result<()>,
    mark_stopped: impl FnOnce(),
    stop_daemon: impl FnOnce(),
) {
    if !stop_on_quit {
        return;
    }
    close_shares();
    let _ = stop_containers();
    mark_stopped();
    stop_daemon();
}

fn write_stopped_marker() {
    if let Some(dir) = state_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("stopped"), b"");
    }
}

fn clear_stopped_marker() {
    if let Some(dir) = state_dir() {
        let _ = std::fs::remove_file(dir.join("stopped"));
    }
}

fn stop_daemon_on_quit() {
    if let Err(e) = update::stop_engine() {
        diag::warn!("engine did not stop on quit", error = e);
    }
    setup::bootout_agent();
}

/// The USB view's note under the list, in the window's language
/// (crate::usb words it in English; these are its notes).
fn usb_words(mut v: serde_json::Value) -> serde_json::Value {
    let note = match v["note"].as_str() {
        Some("A device in Kiri is gone from the Mac until you detach it. In a container: --device /dev/ttyUSB0 (serial), /dev/input (HID) or /dev/bus/usb (raw).") => {
            tr("A device in Kiri is gone from the Mac until you detach it. In a container: --device /dev/ttyUSB0 (serial), /dev/input (HID) or /dev/bus/usb (raw).")
        }
        Some("Containers run on this computer's own kernel, so they see its USB devices as they are: docker run --device with the path shown.") => {
            tr("Containers run on this computer's own kernel, so they see its USB devices as they are: docker run --device with the path shown.")
        }
        _ => return v,
    };
    v["note"] = note.into();
    v
}

/// Attach's and Detach's word back, in the window's language.
fn usb_text(text: &str) -> String {
    match text.strip_suffix(" is in Kiri") {
        Some(name) => trf("{name} is in Kiri", &[("name", &name)]),
        None if text == "Given back to the Mac" => tr("Given back to the Mac"),
        None => text.to_owned(),
    }
}

/// `en` in the window's language, for words the app sends the page (notices).
fn tr(en: &str) -> String {
    lang::tr(lang::resolve(prefs()["lang"].as_str()), en)
}

/// [`tr`] with `{name}` placeholders filled.
fn trf(en: &str, vars: &[(&str, &dyn std::fmt::Display)]) -> String {
    lang::fill(tr(en), vars)
}

/// The window let go of its page (mac.rs / gtk.rs, Settings → Closing the
/// window → Close, or renderer termination): the terminals, the logs and the
/// live figures it followed end with it, as when the window quits. The page
/// asks for what it needs again when it next loads.
fn page_gone() {
    term::handle("closeall", "", &serde_json::Value::Null, emit);
    detail::stop_logs();
    detail::stop_stats();
    k8s::stop_logs();
    *STORAGE_RO_SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Maximum scripts queued while a WebView reloads before `"ready"` arrives.
const MAX_QUEUED: usize = 64;

/// Queues `js` when the page is mid-reload (`slot` is `Some`), or returns it
/// for immediate evaluation when the page is live (`slot` is `None`).
pub(super) fn queue_or_pass(slot: &mut Option<std::collections::VecDeque<String>>, js: String) -> Option<String> {
    let Some(queued) = slot.as_mut() else {
        return Some(js);
    };
    if queued.len() >= MAX_QUEUED {
        queued.pop_front();
    }
    queued.push_back(js);
    None
}

/// Caps automatic WebView renderer reloads after OS process termination so an
/// immediate crash loop stops instead of spinning endlessly.
///
/// Uses wall-clock timestamps (`SystemTime`) rather than monotonic `Instant`,
/// because macOS and Linux monotonic clocks pause during system sleep while
/// overnight wake/memory-pressure kills happen hours apart.
#[derive(Debug)]
pub(super) struct ReloadGuard {
    max_reloads: usize,
    window: Duration,
    recent: std::collections::VecDeque<std::time::SystemTime>,
}

impl ReloadGuard {
    pub(super) const MAX_RELOADS: usize = 3;
    pub(super) const WINDOW: Duration = Duration::from_secs(60);

    pub(super) const fn new() -> Self {
        Self::with_limits(Self::MAX_RELOADS, Self::WINDOW)
    }

    pub(super) const fn with_limits(max_reloads: usize, window: Duration) -> Self {
        Self { max_reloads, window, recent: std::collections::VecDeque::new() }
    }

    pub(super) fn allow(&mut self) -> bool {
        self.allow_at(std::time::SystemTime::now())
    }

    pub(super) fn allow_at(&mut self, now: std::time::SystemTime) -> bool {
        // Drop timestamps outside the sliding window, or ahead of `now` if
        // the system clock moved backwards so reloads cannot wedge.
        self.recent.retain(|&at| now.duration_since(at).is_ok_and(|elapsed| elapsed < self.window));
        if self.recent.len() >= self.max_reloads {
            return false;
        }
        self.recent.push_back(now);
        true
    }

    pub(super) fn reset(&mut self) {
        self.recent.clear();
    }
}

/// Transitions host-side page state when the WebView renderer process ends:
/// cleans up active streams/terminals first (before borrowing thread-local
/// `RefCell` state), then checks [`ReloadGuard`] and updates `queued` /
/// `needs_reload` via [`begin_terminated_reload`].
pub(super) fn prepare_terminated_reload(
    guard: &std::cell::RefCell<ReloadGuard>,
    queued: &std::cell::RefCell<Option<std::collections::VecDeque<String>>>,
    needs_reload: &std::cell::Cell<bool>,
) -> bool {
    page_gone();
    begin_terminated_reload(&mut guard.borrow_mut(), &mut queued.borrow_mut(), needs_reload)
}

/// Updates `queued` / `needs_reload` against `guard` for a renderer process
/// termination: allows an immediate reload (`true`) or defers to reopen (`false`).
pub(super) fn begin_terminated_reload(
    guard: &mut ReloadGuard,
    queued: &mut Option<std::collections::VecDeque<String>>,
    needs_reload: &std::cell::Cell<bool>,
) -> bool {
    if !guard.allow() {
        *queued = None;
        needs_reload.set(true);
        return false;
    }
    queued.get_or_insert_with(std::collections::VecDeque::new);
    needs_reload.set(false);
    true
}

fn emit_opt(ev: Option<String>) {
    if let Some(ev) = ev {
        emit(ev);
    }
}

/// The page's `star` command (star.rs). Counting and the answer take turns
/// with the other settings writes (star::settings_lock). Under the test hook
/// nothing is counted or kept, and only the hook asks.
fn star(action: &str) {
    use crate::star::{self, Use};
    let path = if star::hook().is_some() { None } else { prefs_path() };
    match action {
        "use" | "start" => {
            let what = if action == "start" { Use::Start } else { Use::Day };
            let due = match path.as_deref().map(|p| star::record_in(p, what, star::today())) {
                Some(Ok(due)) => due,
                Some(Err(e)) => {
                    diag::warn!("star prompt: settings not saved, so it never asks", error = e);
                    false
                }
                None => false,
            };
            if due && star::claim_check() {
                std::thread::spawn(move || emit_opt(star::ask_event(path.as_deref(), None, &star_unsaved)));
            }
        }
        "star" => {
            std::thread::spawn(move || emit(star::star_event(path.as_deref(), &star_unsaved)));
        }
        "dismiss" => {
            if let Some(Err(e)) = path.as_deref().map(|p| star::set_asked(p, true)) {
                star_unsaved(&e);
            }
        }
        _ => {}
    }
}

fn star_unsaved(e: &std::io::Error) {
    diag::warn!("star prompt: the answer was not saved", error = e);
}

fn set_pref(name: &str, value: serde_json::Value) {
    if !matches!(name, "announceSeen" | "announceOffered" | "font" | "mono" | "scale" | "termH" | "termFs" | "termFont" | "domainsAsked" | "theme" | "accent" | "importSeen" | "updateAuto" | "updateAway" | "updateSkip" | "updateSnoozeUntil" | "forgeSkip" | "forgeSnoozeUntil" | "forgeOutClosed" | "columnWidths" | "crashReports" | "ctxSnooze" | "ctxBack" | "logSize" | "starAsked" | "setupSkip" | "lang" | "langAsked" | "closeButton" | "startAtLogin" | "stopOnQuit") {
        return;
    }
    let Some(path) = prefs_path() else { return };
    // Its writes, the star prompt's and `kiri star-prompt`'s take turns
    // (star.rs). Where the OS can't lock the file it still saves, as it did
    // before the lock, and says so in the log once.
    let (held, unlocked) = crate::star::settings_lock_or_here(&path);
    if let Some(e) = unlocked {
        diag::warn!("settings: saved without the file lock", error = e);
    }
    let mut all = prefs();
    if !all.is_object() {
        all = serde_json::json!({});
    }
    // Crash reports go from when they're turned on: crashes from before that
    // wait for the person to pick them.
    if name == "crashReports" {
        if value != true {
            if let Some(o) = all.as_object_mut() {
                o.remove("crashReportsSince");
            }
        } else if all[name] != true {
            all["crashReportsSince"] = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()).into();
        }
    }
    all[name] = value;
    let saved = crate::star::write(&path, &all);
    drop(held);
    if saved.is_err() {
        emit(notice("error", &tr("Could not save the setting to ~/.kiri/ui.json")));
    }
    if name == "lang" {
        window::relang();
    }
}

/// The Mac's window is on screen: shown, and not closed since (mac.rs).
/// Minimised or hidden with ⌘H still counts. What "seen" means for
/// `lastSeen` (away.rs); Windows keeps its own (kiri-win's app.rs).
#[cfg(target_os = "macos")]
static ON_SCREEN: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// In-memory `lastSeen` seeded once at startup so the AppKit main thread never
/// reads `ui.json`, spawns `launchctl`, or takes the file lock in [`window_shown`].
#[cfg(target_os = "macos")]
static LAST_SEEN: std::sync::Mutex<Option<Option<u64>>> = std::sync::Mutex::new(None);
#[cfg(target_os = "macos")]
static PENDING_LAST_SEEN: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);
#[cfg(target_os = "macos")]
static LAST_SEEN_SAVING: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
pub(super) fn seed_last_seen() {
    static SEEDED: std::sync::Once = std::sync::Once::new();
    SEEDED.call_once(|| {
        let val = prefs_raw()["lastSeen"].as_u64();
        let mut slot = LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(val);
        }
    });
}

#[cfg(target_os = "macos")]
fn current_last_seen() -> Option<u64> {
    seed_last_seen();
    LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).flatten()
}

#[cfg(target_os = "macos")]
fn swap_last_seen(now: u64) -> Option<u64> {
    seed_last_seen();
    let mut slot = LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = slot.flatten();
    *slot = Some(Some(now));
    prev
}

/// Persists `lastSeen` asynchronously through a coalescing single-flight worker
/// so UI threads stay non-blocking and later timestamps never get overwritten by earlier ones.
#[cfg(target_os = "macos")]
fn enqueue_last_seen(now: u64) {
    *PENDING_LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now);
    if LAST_SEEN_SAVING.swap(true, Ordering::AcqRel) {
        return;
    }
    if std::thread::Builder::new()
        .name("kiri-last-seen".into())
        .spawn(|| loop {
            let next = PENDING_LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
            let Some(ts) = next else {
                LAST_SEEN_SAVING.store(false, Ordering::Release);
                if PENDING_LAST_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
                    && !LAST_SEEN_SAVING.swap(true, Ordering::AcqRel)
                {
                    continue;
                }
                return;
            };
            save_last_seen(ts);
        })
        .is_err()
    {
        LAST_SEEN_SAVING.store(false, Ordering::Release);
    }
}

/// The window came on screen (mac.rs: at launch and in show_window). Keeps
/// when it was last seen for the check that follows, then writes now
/// (away.rs). A page that stayed loaded while the window was closed
/// (`page_kept`) has nothing coming that would check, so after two weeks away
/// it checks now; a new page checks when it loads.
#[cfg(target_os = "macos")]
pub(super) fn window_shown(page_kept: bool) {
    if ON_SCREEN.swap(true, Ordering::SeqCst) {
        return;
    }
    let now = now_ms();
    let before = swap_last_seen(now);
    let away = away::shown(before, now);
    enqueue_last_seen(now);
    if away && page_kept {
        std::thread::spawn(|| feed_check(false));
    }
}

/// The window closed (mac.rs, `windowWillClose:`).
#[cfg(target_os = "macos")]
pub(super) fn window_closed() {
    ON_SCREEN.store(false, Ordering::SeqCst);
}

/// `lastSeen` in ui.json, quietly: no notice when it can't be saved, none of
/// the defaults prefs() fills in, and not through set_pref, whose names are
/// the page's to save.
#[cfg(target_os = "macos")]
fn save_last_seen(now: u64) {
    let Some(path) = prefs_path() else { return };
    // A first start is told apart before the file first exists.
    fresh();
    save_last_seen_at(&path, now);
}

/// Writes `lastSeen` at `path` only when `ui.json` is missing (`NotFound`) or a
/// valid JSON object; leaves corrupted, unreadable, or non-object files untouched.
#[cfg(target_os = "macos")]
fn save_last_seen_at(path: &std::path::Path, now: u64) {
    let (_held, unlocked) = crate::star::settings_lock_or_here(path);
    if let Some(e) = unlocked {
        diag::warn!("lastSeen: saved without the file lock", error = e);
    }
    let mut all = match crate::star::read(path) {
        Ok(v) => v,
        Err(e) => {
            diag::warn!("lastSeen: not saved so existing settings stay untouched", path = path.display(), error = e);
            return;
        }
    };
    all["lastSeen"] = now.into();
    if let Err(e) = crate::star::write(path, &all) {
        diag::warn!("lastSeen: could not write settings", path = path.display(), error = e);
    }
}

/// An automatic check's `away`: the whole days since the window was last on
/// screen, when that is two weeks or more and the person lets Kiri update first
/// (Settings → About; `kiri update --when-away`). Never triggers while the window
/// is off screen. Read before this check notes the window on screen again.
#[cfg(target_os = "macos")]
fn away_now() -> Option<u64> {
    if !ON_SCREEN.load(Ordering::SeqCst) {
        return None;
    }
    let p = prefs_raw();
    let now = now_ms();
    let saved = current_last_seen().or_else(|| p["lastSeen"].as_u64());
    let days = away::days(away::since(saved, now), now);
    if !ON_SCREEN.load(Ordering::SeqCst) {
        return None;
    }
    let _ = swap_last_seen(now);
    enqueue_last_seen(now);
    days.filter(|_| p["updateAway"] != false && p["updateAuto"] != false)
}

/// An update event with `away` when there is one; without the field
/// otherwise, as before.
fn with_away(mut ev: serde_json::Value, away: Option<u64>) -> String {
    if let Some(days) = away {
        ev["away"] = days.into();
    }
    ev.to_string()
}


/// Reads (or saves, then reads) the proxy settings and what is in effect.
fn proxy(save: Option<serde_json::Value>) {
    if let Some(body) = save {
        match client::request("POST", "/kiri/proxy", Some(&body)) {
            Ok(r) if r.ok() => emit(notice("ok", &tr("Proxy settings saved"))),
            Ok(r) => emit(notice("error", &r.error())),
            Err(e) => emit(notice("error", &e.to_string())),
        }
    }
    match client::get("/kiri/proxy") {
        Ok(mut v) => {
            v["type"] = "proxy".into();
            emit(v.to_string());
        }
        Err(e) => emit(serde_json::json!({"type": "proxy", "error": e.to_string()}).to_string()),
    }
}

/// Settings → Registries: reads (or saves, then reads) daemon.json's
/// insecure registries and Docker Hub mirrors. The answer to a save says
/// whether it was saved (`saved`), so the page knows its own save's answer
/// from a read that crossed it.
fn registry_config(save: Option<serde_json::Value>) {
    let saved = save.map(|body| match client::request("POST", "/kiri/registries", Some(&body)) {
        Ok(r) if r.ok() => {
            emit(notice("ok", &tr("Registry settings saved")));
            true
        }
        Ok(r) => {
            emit(notice("error", &trf("Could not save the registry settings: {error}", &[("error", &r.error())])));
            false
        }
        Err(e) => {
            emit(notice("error", &trf("Could not save the registry settings: {error}", &[("error", &e)])));
            false
        }
    });
    let mut v = match client::get("/kiri/registries") {
        Ok(v) => v,
        Err(e) => serde_json::json!({"error": e.to_string()}),
    };
    v["type"] = "registryconfig".into();
    if let Some(saved) = saved {
        v["saved"] = saved.into();
    }
    emit(v.to_string());
}

/// Settings → Builds: whether `kiri build` uses Forge, Kiri's own build engine (the
/// engine's setting, as `kiri builder use` sets it); with a value, switches
/// it first.
fn native_build(set: Option<bool>) {
    if let Some(on) = set
        && let Err(e) = expect_ok(client::request("POST", "/kiri/builder", Some(&serde_json::json!({"native": on}))))
    {
        emit(notice("error", &trf("Couldn't change the builder kiri build uses: {error}", &[("error", &e)])));
    }
    let mut v = client::get("/kiri/builder").unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
    v["type"] = "nativebuild".into();
    emit(v.to_string());
}

fn forge_check() {
    match client::request("GET", "/kiri/builder/check", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            let has_upd = v["update_available"].as_bool() == Some(true);
            v["type"] = "forgecheck".into();
            v["manual"] = true.into();
            emit(v.to_string());
            if has_upd {
                native_build(None);
            }
        }
        Ok(r) => emit(serde_json::json!({"type": "forgecheck", "manual": true, "error": r.error()}).to_string()),
        Err(e) => emit(serde_json::json!({"type": "forgecheck", "manual": true, "error": e.to_string()}).to_string()),
    }
}

/// Checks for a standalone `kiri-forge` update in the background without waking
/// an idle VM or showing transient errors when the daemon isn't running.
fn forge_check_bg(manual: bool) {
    if !manual && prefs()["updateAuto"] == false {
        return;
    }
    if let Ok(mut v) = client::get_background("/kiri/builder/check") {
        let has_upd = v["update_available"].as_bool() == Some(true);
        v["type"] = "forgecheck".into();
        v["manual"] = manual.into();
        emit(v.to_string());
        if has_upd && let Ok(mut nv) = client::get_background("/kiri/builder") {
            nv["type"] = "nativebuild".into();
            emit(nv.to_string());
        }
    }
}

fn forge_update() {
    let began = std::time::Instant::now();
    match client::request("POST", "/kiri/builder/update", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            let ver = v["updated_to"].as_str().or_else(|| v["forge"]["version"].as_str()).unwrap_or_default().to_owned();
            v["type"] = "nativebuild".into();
            emit(v.to_string());
            emit(serde_json::json!({"type": "forgeupdated", "updated_to": ver, "ms": began.elapsed().as_millis() as u64}).to_string());
            emit(notice("ok", &format!("Forge {ver} · {}", tr("Installed"))));
        }
        Ok(r) => {
            let err = r.error();
            emit(serde_json::json!({"type": "forgeupdated", "error": err}).to_string());
            emit(notice("error", &trf("Couldn't download it: {error}", &[("error", &err)])));
        }
        Err(e) => {
            let err = e.to_string();
            emit(serde_json::json!({"type": "forgeupdated", "error": err}).to_string());
            emit(notice("error", &trf("Couldn't download it: {error}", &[("error", &err)])));
        }
    }
}

/// Settings → Domains: reads (or moves, then reads) the routers' ports.
fn router_ports(set: Option<serde_json::Value>) {
    if let Some(body) = set {
        match client::request("POST", "/kiri/domains", Some(&body)) {
            Ok(r) if r.ok() => emit(notice("ok", &tr("Ports changed"))),
            Ok(r) => emit(notice("error", &trf("Could not change the ports: {error}", &[("error", &r.error())]))),
            Err(e) => emit(notice("error", &trf("Could not change the ports: {error}", &[("error", &e)]))),
        }
    }
    let mut v = client::get("/kiri/domains").unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
    v["type"] = "routerports".into();
    emit(v.to_string());
}

/// Settings → Storage: reads current location, space, and migration state.
fn storage_status() {
    match client::get_background("/kiri/storage") {
        Ok(mut v) => {
            v["type"] = "storage".into();
            emit(v.to_string());
        }
        Err(e) => emit(serde_json::json!({"type": "storage", "error": e.to_string()}).to_string()),
    }
}

/// Settings > Storage: the engine's disk usage (images, containers, volumes,
/// build cache), as `docker system df` reports it, for the usage bar.
fn disk_usage() {
    let mut v = client::get_background("/kiri/disk-usage").unwrap_or_else(|_| serde_json::json!({}));
    v["type"] = "diskusage".into();
    emit(v.to_string());
}

/// Volumes view: reads each volume's disk usage asynchronously without waking
/// a sleeping VM or blocking `refresh()`. Single-flight with coalesced re-run
/// so repeated UI messages never accumulate background threads.
fn spawn_volume_sizes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    static RERUN: AtomicBool = AtomicBool::new(false);

    if BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        RERUN.store(true, Ordering::Release);
        return;
    }
    std::thread::spawn(|| {
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = Guard(&BUSY);
        loop {
            RERUN.store(false, Ordering::Release);
            let sizes = client::get_background("/kiri/volumes/sizes")
                .ok()
                .and_then(|v| v.get("sizes").filter(|s| s.is_object()).cloned())
                .unwrap_or_else(|| serde_json::json!({}));
            emit(serde_json::json!({"type": "volumesizes", "sizes": sizes}).to_string());
            if !RERUN.swap(false, Ordering::AcqRel) {
                break;
            }
        }
    });
}

static BUILDS: crate::builds::singleflight::SingleFlight =
    crate::builds::singleflight::SingleFlight::new();

fn emit_builds() {
    emit(
        match crate::builds::list() {
            Ok(b) => serde_json::json!({"type": "builds", "builds": b}),
            Err(e) => serde_json::json!({"type": "builds", "error": e.to_string()}),
        }
        .to_string(),
    );
}

/// Builds view: reads BuildKit's build history single-flight with one
/// coalesced re-run so slow `docker buildx` queries never pile up or drop a
/// refresh asked for mid-flight (#1016). The page asks only while the Builds
/// view is open and visible.
fn spawn_builds() {
    BUILDS.spawn(emit_builds);
}

/// Validates a proposed storage folder and emits `storagecheck` to the page.
fn storage_check(path: Option<String>, fresh: bool, reset: bool) {
    let mut body = serde_json::json!({"fresh": fresh});
    if let Some(p) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        body["path"] = p.into();
    }
    let shown_path = path.unwrap_or_default();
    let ev = match client::request("POST", "/kiri/storage/check", Some(&body)) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            v["type"] = "storagecheck".into();
            v["reset"] = reset.into();
            v
        }
        Ok(r) => serde_json::json!({"type": "storagecheck", "path": shown_path, "error": r.error(), "reset": reset}),
        Err(e) => serde_json::json!({"type": "storagecheck", "path": shown_path, "error": e.to_string(), "reset": reset}),
    };
    emit(ev.to_string());
}

/// Polls `GET /kiri/storage` until a move finishes (surviving the brief
/// socket gap while the daemon execs itself onto the new folder).
fn watch_storage_move(tx: Sender<Cmd>) {
    let mut disconnected = 0u32;
    for _ in 0..7200 {
        std::thread::sleep(Duration::from_millis(400));
        match client::get_background("/kiri/storage") {
            Ok(mut v) => {
                disconnected = 0;
                let state = v["state"].as_str().unwrap_or("").to_owned();
                let err = v["error"].as_str().map(str::to_owned);
                let path = v["path"].as_str().unwrap_or("").to_owned();
                v["type"] = "storage".into();
                emit(v.to_string());
                if state != "moving" {
                    if let Some(e) = err {
                        emit(notice("error", &e));
                    } else if state == "ok" && !path.is_empty() {
                        emit(notice("ok", &trf("Kiri's data moved to {path}", &[("path", &path)])));
                    }
                    let _ = tx.send(Cmd::Refresh);
                    return;
                }
            }
            Err(_) => {
                disconnected += 1;
                if disconnected > 75 {
                    storage_status();
                    let _ = tx.send(Cmd::Refresh);
                    return;
                }
            }
        }
    }
}

/// Starts moving Kiri's data to `path` (or back to default when None).
fn storage_move(path: Option<String>, fresh: bool, tx: Sender<Cmd>) {
    let mut body = serde_json::json!({"fresh": fresh});
    if let Some(p) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        body["path"] = p.into();
    }
    match client::request("POST", "/kiri/storage", Some(&body)) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            v["type"] = "storage".into();
            emit(v.to_string());
            watch_storage_move(tx);
        }
        Ok(r) => {
            emit(notice("error", &r.error()));
            storage_status();
        }
        Err(e) => {
            emit(notice("error", &e.to_string()));
            storage_status();
        }
    }
}

fn storage_reset(tx: Sender<Cmd>) {
    match client::request("POST", "/kiri/storage/reset", None) {
        Ok(r) if r.ok() => {
            if r.status == 204 {
                // Unavailable mode: daemon restarts on default folder.
                watch_storage_move(tx);
            } else {
                let mut v = r.json();
                v["type"] = "storage".into();
                emit(v.to_string());
                watch_storage_move(tx);
            }
        }
        Ok(r) => {
            emit(notice("error", &r.error()));
            storage_status();
        }
        Err(e) => {
            emit(notice("error", &e.to_string()));
            storage_status();
        }
    }
}

fn storage_retry(tx: Sender<Cmd>) {
    match client::request("POST", "/kiri/storage/retry", None) {
        Ok(r) if r.ok() => {
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(200));
                if let Ok(mut v) = client::get_background("/kiri/storage")
                    && v["state"] != "unavailable"
                {
                    v["type"] = "storage".into();
                    emit(v.to_string());
                    emit(notice("ok", &tr("Storage is available again")));
                    let _ = tx.send(Cmd::Refresh);
                    return;
                }
            }
            storage_status();
        }
        Ok(r) => {
            emit(notice("error", &r.error()));
            storage_status();
        }
        Err(e) => {
            emit(notice("error", &e.to_string()));
            storage_status();
        }
    }
}

fn storage_remove_old() {
    match client::request("DELETE", "/kiri/storage/old", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            v["type"] = "storage".into();
            emit(v.to_string());
            emit(notice("ok", &tr("Old data removed")));
        }
        Ok(r) => emit(notice("error", &r.error())),
        Err(e) => emit(notice("error", &e.to_string())),
    }
}

fn storage_reclaim(tx: Sender<Cmd>) {
    match client::request("POST", "/kiri/storage/reclaim", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            v["type"] = "storagereclaimed".into();
            emit(v.to_string());
            storage_status();
            let _ = tx.send(Cmd::Refresh);
        }
        Ok(r) => {
            emit(serde_json::json!({"type": "storagereclaimed", "error": r.error()}).to_string());
            storage_status();
        }
        Err(e) => {
            emit(serde_json::json!({"type": "storagereclaimed", "error": e.to_string()}).to_string());
            storage_status();
        }
    }
}

fn storage_prune(tx: Sender<Cmd>) {
    let ev = storage_prune::run_with(|endpoint| match client::request("POST", endpoint, None) {
        Ok(r) if r.ok() => Ok(r.json()),
        Ok(r) => Err(r.error()),
        Err(e) => Err(e.to_string()),
    });
    emit(ev.to_string());
    storage_status();
    let _ = tx.send(Cmd::Refresh);
}

fn builder_settings(save: Option<serde_json::Value>) {
    if let Some(body) = save {
        match client::request("POST", "/kiri/builder", Some(&body)) {
            Ok(r) if r.ok() => {
                let mut v = r.json();
                v["type"] = "buildersettings".into();
                emit(v.to_string());
                emit(notice("ok", &tr("Builder settings saved")));
                return;
            }
            Ok(r) => emit(notice("error", &trf("Could not save builder settings: {error}", &[("error", &r.error())]))),
            Err(e) => emit(notice("error", &trf("Could not save builder settings: {error}", &[("error", &e)]))),
        }
    }
    let mut v = client::get_background("/kiri/builder").unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
    v["type"] = "buildersettings".into();
    emit(v.to_string());
}

#[cfg(target_os = "macos")]
fn vm_net(save: Option<serde_json::Value>) {
    let saved = save.and_then(|body| body["shared_nat"].as_bool().map(crate::vm_cli::set_shared_nat));
    let configured = crate::daemon::engine::vm_shared_nat_config();
    let env_override = crate::daemon::engine::shared_nat_env();
    let effective = env_override.or(configured).unwrap_or(true);
    let info = client::get_background("/info").ok();
    let awake = info.as_ref().is_some_and(|i| i["KiriVmAwake"] == true);
    let running = info.as_ref().is_some_and(|i| awake || i["KiriStopped"] != true);
    let running_shared_nat = awake.then(|| info.as_ref().and_then(|i| i["KiriVmUplink"]["mode"].as_str()).is_none_or(|m| m != "host-egress"));
    match saved {
        Some(Ok(())) => emit(serde_json::json!({"type": "notice", "kind": "ok", "text": tr("Outbound VM traffic setting saved. Restart the VM to apply."), "act": if running { "restartvm" } else { "" }}).to_string()),
        Some(Err(e)) => emit(notice("error", &trf("Could not save VM networking setting: {error}", &[("error", &e)]))),
        None => {}
    }
    emit(
        serde_json::json!({
            "type": "vmnet",
            "supported": true,
            "shared_nat": effective,
            "configured": configured,
            "env": env_override.is_some(),
            "awake": awake,
            "running_shared_nat": running_shared_nat,
        })
        .to_string(),
    );
}

#[cfg(not(target_os = "macos"))]
fn vm_net(_save: Option<serde_json::Value>) {
    emit(serde_json::json!({"type": "vmnet", "supported": false}).to_string());
}

#[cfg(target_os = "macos")]
fn shell_path(save: Option<serde_json::Value>) {
    if let Some(body) = save {
        if let Some(enabled) = body["enabled"].as_bool() {
            match crate::setup::set_shell_path(enabled) {
                Ok(()) => emit(notice("ok", &if enabled { tr("Added Kiri command-line tools to shell profiles") } else { tr("Removed Kiri command-line tools from shell profiles") })),
                Err(e) => emit(notice("error", &trf("Could not update shell profiles: {error}", &[("error", &e)]))),
            }
        }
    }
    emit(serde_json::json!({"type": "shellpath", "supported": true, "enabled": crate::setup::shell_path_enabled()}).to_string());
}

#[cfg(not(target_os = "macos"))]
fn shell_path(_save: Option<serde_json::Value>) {
    emit(serde_json::json!({"type": "shellpath", "supported": false}).to_string());
}

#[cfg(target_os = "macos")]
fn run_uninstall() {
    match std::env::current_exe().and_then(|exe| {
        std::process::Command::new(exe)
            .args(["setup", "--uninstall"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
    }) {
        Ok(_) => emit(notice("ok", &tr("Uninstalling Kiri…"))),
        Err(e) => emit(notice("error", &trf("Could not uninstall Kiri: {error}", &[("error", &e)]))),
    }
}

#[cfg(not(target_os = "macos"))]
fn run_uninstall() {
    emit(notice("error", &tr("Uninstall Kiri using your system package manager")));
}

/// Reads (or saves, then reads) the VM's CPUs and memory for Settings.
fn resources(save: Option<serde_json::Value>) {
    let saved = save.map(|body| client::request("POST", "/kiri/resources", Some(&body)));
    let now = client::get("/kiri/resources");
    match saved {
        // While the engine is on (awake or resting), the toast offers to restart it now.
        Some(Ok(r)) if r.ok() => {
            let running = now.as_ref().is_ok_and(|v| v["awake"] == true || !engine_stopped());
            #[cfg(target_os = "linux")]
            let text = tr("Saved. The engine uses these from its next start");
            #[cfg(not(target_os = "linux"))]
            let text = tr("Saved. The VM uses these from its next start");
            emit(serde_json::json!({"type": "notice", "kind": "ok", "text": text, "act": if running { "restartvm" } else { "" }}).to_string());
        }
        Some(Ok(r)) => emit(notice("error", &r.error())),
        Some(Err(e)) => emit(notice("error", &e.to_string())),
        None => {}
    }
    match now {
        Ok(mut v) => {
            v["type"] = "resources".into();
            emit(v.to_string());
        }
        Err(e) => emit(serde_json::json!({"type": "resources", "error": e.to_string()}).to_string()),
    }
}

/// A docker CLI from elsewhere (Docker Desktop, OrbStack, Homebrew): Kiri
/// Lite then has nothing to download. An app opened from Finder has a short
/// PATH, so the usual places are looked at too.
fn other_docker_cli() -> bool {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_default();
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    dirs.extend([std::path::PathBuf::from("/usr/local/bin"), std::path::PathBuf::from("/opt/homebrew/bin"), home.join(".orbstack/bin")]);
    dirs.iter().any(|d| d.join("docker").is_file())
}

/// Downloads Kiri Lite's tools in the background, with progress for the page.
fn setup_tools() {
    std::thread::spawn(|| {
        let mut last = std::time::Instant::now();
        let result = crate::tools::ensure(&mut |file, index, count, pct| {
            if pct == 100 || last.elapsed() > Duration::from_millis(150) {
                last = std::time::Instant::now();
                emit(serde_json::json!({"type": "tools", "state": "downloading", "file": file, "index": index, "count": count, "pct": pct}).to_string());
            }
        });
        match result.and_then(|()| setup::after_tools()) {
            Ok(()) => emit(serde_json::json!({"type": "tools", "state": "done"}).to_string()),
            Err(e) => emit(serde_json::json!({"type": "tools", "state": "error", "error": e.to_string()}).to_string()),
        }
    });
}

/// The status bar's left side: this build, and which engine `docker` talks
/// to by default (`DOCKER_CONTEXT`, else the CLI config's current context).
/// Set by the card's ×-in-the-chip: stops a download in progress.
static UPDATE_CANCEL: AtomicBool = AtomicBool::new(false);
/// A download or staged-update install is running; overlapping calls skip.
static UPDATE_RUNNING: AtomicBool = AtomicBool::new(false);
/// Background (`!manual`) update check single-flight guard (`ready_background` + `recheck`).
static BG_UPDATE_CHECK_RUNNING: AtomicBool = AtomicBool::new(false);
/// Manual (`Check for Updates…` / `Check now`) update check single-flight guard.
static MANUAL_UPDATE_CHECK_RUNNING: AtomicBool = AtomicBool::new(false);
/// Engine restart single-flight guard across `restart_engine_now` and `update_restart`.
static ENGINE_RESTART_RUNNING: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
pub(super) fn update_in_flight() -> bool {
    UPDATE_RUNNING.load(Ordering::Acquire) || ENGINE_RESTART_RUNNING.load(Ordering::Acquire)
}

/// About's update row: what the last check found. `state` is uptodate,
/// available, package (Linux: a new .deb or .rpm), test, dev or error.
fn update_state(state: &str, latest: Option<&str>, error: Option<String>) {
    let checked = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    emit(serde_json::json!({"type": "updatestate", "state": state, "current": env!("CARGO_PKG_VERSION"), "latest": latest, "error": error, "checked": checked}).to_string());
}

/// Tells the page what there is: a staged update ("updateready"), else a
/// newer release ("update"); and whether the engine runs an older build than
/// the app ("enginestale"). `manual` (Check for Updates…, About's Check now)
/// also says when there is nothing new, and shows a skipped or snoozed
/// version again. With "Check for updates automatically" off, only a manual
/// check asks the feed.
fn update_check(manual: bool) {
    let flag = if manual { &MANUAL_UPDATE_CHECK_RUNNING } else { &BG_UPDATE_CHECK_RUNNING };
    let Some(_check_guard) = crate::update::try_enter_single_flight(flag) else {
        return;
    };
    // Once, when the window opens: an older `kiri` that terminals run instead
    // of this one is how an update or reinstall seems not to have happened.
    if !manual && !crate::flavor::dev()
        && let Some(p) = crate::stale::stale_kiri()
    {
        emit(notice("error", &trf("{path} comes first on your PATH, so terminals run it instead of this Kiri. If it's an older Kiri, remove it: rm {path}", &[("path", &p.display())])));
    }
    if let Some(v) = crate::client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| crate::client::kiri_version(&r.json()).map(str::to_owned))
        && update::newer(env!("CARGO_PKG_VERSION"), &v)
    {
        // An update went in and the engine still runs the old build: move it
        // over now, rather than asking. The card shows only if that fails.
        if manual {
            emit(serde_json::json!({"type": "enginestale", "version": v}).to_string());
        } else {
            diag::info!("the engine runs an older Kiri; restarting it", engine = v, app = env!("CARGO_PKG_VERSION"));
            restart_engine_now();
        }
    }
    std::thread::spawn(move || forge_check_bg(manual));
    feed_check_inner(manual);
}

/// Restarts the engine on this build, and tells the page: the engine toast
/// once it answers as this version, else the error and the card again.
fn restart_engine_now() {
    let Some(_restart_guard) = crate::update::try_enter_single_flight(&ENGINE_RESTART_RUNNING) else {
        return;
    };
    let began = std::time::Instant::now();
    match update::restart_engine(env!("CARGO_PKG_VERSION")) {
        Ok(v) => {
            emit(r#"{"type":"enginestale","version":null}"#.to_owned());
            emit(serde_json::json!({"type": "enginerestarted", "version": v, "ms": began.elapsed().as_millis() as u64}).to_string());
        }
        Err(e) => {
            diag::error!("the engine did not restart", error = e);
            emit(serde_json::json!({"type": "enginerestarted", "error": e.to_string()}).to_string());
            emit(notice("error", &trf("Could not restart the engine: {error}", &[("error", &e)])));
            if let Some(v) = client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| client::kiri_version(&r.json()).map(str::to_owned))
                && update::newer(env!("CARGO_PKG_VERSION"), &v)
            {
                emit(serde_json::json!({"type": "enginestale", "version": v}).to_string());
            }
        }
    }
}

/// Whether the feed has a newer release, and one already staged; the
/// window's check and the 6-hourly one (recheck.rs).
fn feed_check(manual: bool) {
    let flag = if manual { &MANUAL_UPDATE_CHECK_RUNNING } else { &BG_UPDATE_CHECK_RUNNING };
    let Some(_check_guard) = crate::update::try_enter_single_flight(flag) else {
        return;
    };
    feed_check_inner(manual);
}

fn feed_check_inner(manual: bool) {
    // Two weeks away from the window (away.rs), read before this check counts
    // as the window being seen. The Mac only: Linux's window never updates itself.
    #[cfg(target_os = "macos")]
    let away = if manual { None } else { away_now() };
    #[cfg(not(target_os = "macos"))]
    let away: Option<u64> = None;
    // Kiri Dev is rebuilt from source, never updated from the feed, unless
    // KIRI_UPDATE_URL names a test feed (to try the update card and What's new).
    if crate::flavor::dev() && std::env::var_os("KIRI_UPDATE_URL").is_none() {
        if manual {
            emit(notice("ok", &trf("{app} doesn't update itself: rebuild it with cargo xtask app-dev", &[("app", &crate::flavor::APP)])));
        }
        update_state("dev", None, None);
        return;
    }
    // A test or RC build (0.3.1-rc.1028, or legacy 0.1.8-dev.42, scripts/ci/test-version.sh)
    // isn't updated from the feed either: it would update away from the build under test.
    if update::is_test_build(env!("CARGO_PKG_VERSION")) {
        if manual {
            emit(notice("ok", &trf("Kiri {version} is a test build: it doesn't update itself", &[("version", &env!("CARGO_PKG_VERSION"))])));
        }
        update_state("test", None, None);
        return;
    }
    if let Some(v) = update::staged() {
        emit(with_away(serde_json::json!({"type": "updateready", "version": v}), away));
        return;
    }
    if !manual && prefs()["updateAuto"] == false {
        return;
    }
    recheck::checked();
    // Linux's kiri comes from a .deb or .rpm, and Homebrew's formula lives in
    // Cellar: the feed only says whether a newer one exists, so no self-update
    // card is shown.
    #[cfg(target_os = "macos")]
    let package_managed = update::managed_by_homebrew_formula();
    #[cfg(not(target_os = "macos"))]
    let package_managed = cfg!(target_os = "linux");
    if package_managed {
        match update::latest() {
            Ok(r) => update_state("package", update::newer(&r.version, env!("CARGO_PKG_VERSION")).then_some(r.version.as_str()), None),
            Err(e) => update_state("error", None, Some(e.to_string())),
        }
        announce_installed(None);
        return;
    }
    match update::latest() {
        Ok(r) if update::newer(&r.version, env!("CARGO_PKG_VERSION")) => {
            let r = with_announce(r);
            update_state("available", Some(&r.version), None);
            emit(with_away(serde_json::json!({"type": "update", "release": r, "current": env!("CARGO_PKG_VERSION"), "manual": manual}), away));
        }
        Ok(r) => {
            update_state("uptodate", None, None);
            if manual {
                emit(notice("ok", &trf("Kiri {version} is the newest version", &[("version", &env!("CARGO_PKG_VERSION"))])));
            }
            announce_installed(Some(r));
        }
        Err(e) => {
            update_state("error", None, Some(e.to_string()));
            if manual {
                emit(notice("error", &trf("Couldn't check for updates: {error}", &[("error", &e)])));
            }
        }
    }
}

/// The release with its announcement's pictures fetched and checked.
#[cfg(target_os = "macos")]
fn with_announce(mut r: update::Release) -> update::Release {
    announce::prepare(&mut r);
    r
}
/// Linux's window offers no update, so nothing is announced before one.
#[cfg(not(target_os = "macos"))]
fn with_announce(r: update::Release) -> update::Release {
    r
}

/// Once after an update: what the feed announces for the Kiri now running.
#[cfg(target_os = "macos")]
fn announce_installed(r: Option<update::Release>) {
    announce::after_update(r);
}
/// Linux's window reads no release of its own, so the feed is asked here.
#[cfg(not(target_os = "macos"))]
fn announce_installed(_: Option<update::Release>) {
    announce::after_update(None);
}

/// Download on the card: fetches, checks and stages the release in the
/// background, reporting progress a few times a second.
fn update_download() {
    update_download_with(emit);
}

fn update_download_with(emit_fn: fn(String)) {
    let Some(run_guard) = crate::update::try_enter_single_flight(&UPDATE_RUNNING) else {
        emit_fn(serde_json::json!({"type": "updateerror", "error": "an update is already in progress"}).to_string());
        return;
    };
    UPDATE_CANCEL.store(false, Ordering::Relaxed);
    if let Err(e) = std::thread::Builder::new().name("kiri-update".into()).spawn(move || {
        let result = {
            let _guard = run_guard;
            update::latest().and_then(|r| {
                let mut last = std::time::Instant::now() - Duration::from_secs(1);
                update::download(
                    &r,
                    &mut |got, total| {
                        if last.elapsed() >= Duration::from_millis(250) {
                            last = std::time::Instant::now();
                            emit_fn(serde_json::json!({"type": "updateprogress", "got": got, "total": total}).to_string());
                        }
                    },
                    &UPDATE_CANCEL,
                )
                .map(|()| r.version)
            })
        };
        emit_fn(match result {
            Ok(v) => serde_json::json!({"type": "updateready", "version": v}).to_string(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => r#"{"type":"updatecancelled"}"#.to_owned(),
            Err(e) => serde_json::json!({"type": "updateerror", "error": e.to_string()}).to_string(),
        });
    }) {
        emit_fn(serde_json::json!({"type": "updateerror", "error": format!("could not start the update download: {e}")}).to_string());
    }
}

/// Restart now: the staged app goes in, the engine restarts on it, and the
/// new window opens once this one has quit.
fn update_restart() {
    update_restart_with(emit);
}

fn update_restart_with(emit_fn: fn(String)) {
    let Some(_run_guard) = crate::update::try_enter_single_flight(&UPDATE_RUNNING) else {
        emit_fn(serde_json::json!({"type": "updateerror", "error": "an update is already in progress"}).to_string());
        return;
    };
    let Some(_restart_guard) = crate::update::try_enter_single_flight(&ENGINE_RESTART_RUNNING) else {
        emit_fn(serde_json::json!({"type": "updateerror", "error": "an engine restart is already in progress"}).to_string());
        return;
    };
    match update::install_staged() {
        Ok(version) => {
            // The new window restarts it too if this doesn't work out.
            if let Err(e) = update::restart_engine(&version) {
                diag::error!("the engine did not restart on the update", version = version, error = e);
            }
            reopen_after_exit();
            window::quit();
        }
        Err(e) => emit_fn(serde_json::json!({"type": "updateerror", "error": e.to_string()}).to_string()),
    }
}

/// Opens the app (by then the new one) as soon as this process has gone.
fn reopen_after_exit() {
    let Ok(app) = update::app() else { return };
    let script = "while /bin/kill -0 \"$1\" 2>/dev/null; do /bin/sleep 0.2; done; exec /usr/bin/open \"$2\"";
    let _ = std::process::Command::new("/bin/sh").args(["-c", script, "sh", &std::process::id().to_string()]).arg(&app).spawn();
}

fn docker_state() -> (String, String) {
    #[cfg(target_os = "macos")]
    let cli = {
        let endpoint = setup::docker_sock();
        let ours = crate::daemon::socket_path().map(|p| format!("unix://{}", p.display())).unwrap_or_default();
        let hosts: Vec<&str> = (!ours.is_empty()).then_some(ours.as_str()).into_iter().collect();
        crate::dockerctx::current_cli(crate::flavor::CONTEXT.get(), &hosts, &endpoint)
    };
    #[cfg(target_os = "linux")]
    let cli = setup::current_cli(&setup::docker_sock());
    let status = crate::dockerctx::status_event(env!("CARGO_PKG_VERSION"), crate::flavor::dev(), crate::flavor::APP.get(), crate::flavor::CONTEXT.get(), &cli).to_string();
    let sock = setup::docker_sock_event().to_string();
    (status, sock)
}

static LAST_DOCKER_STATE: std::sync::Mutex<(String, String)> = std::sync::Mutex::new((String::new(), String::new()));

fn emit_docker_state() {
    let (status, sock) = docker_state();
    *LAST_DOCKER_STATE.lock().unwrap_or_else(|e| e.into_inner()) = (status.clone(), sock.clone());
    emit(status);
    emit(sock);
}

fn emit_docker_state_if_changed() {
    let (status, sock) = docker_state();
    let (send_status, send_sock) = {
        let mut last = LAST_DOCKER_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let ss = if last.0 != status { last.0 = status.clone(); true } else { false };
        let sd = if last.1 != sock { last.1 = sock.clone(); true } else { false };
        (ss, sd)
    };
    if send_status {
        emit(status);
    }
    if send_sock {
        emit(sock);
    }
}

/// Which names containers answer at now.
fn domains_event() -> String {
    let on = crate::daemon::dns::installed();
    serde_json::json!({"type": "domains", "on": on, "suffix": if on { "kiri.local" } else { "kiri.localhost" }, "https": crate::daemon::tls::trusted()}).to_string()
}

/// Settings → About: this build, and the engine as the daemon reports it.
fn about() {
    let info = client::get("/info").unwrap_or(serde_json::Value::Null);
    let version = client::get("/version").unwrap_or(serde_json::Value::Null);
    emit(
        serde_json::json!({
            "type": "about",
            "app": env!("CARGO_PKG_VERSION"),
            "running": !info.is_null(),
            "engine": crate::client::kiri_version(&version),
            "api": version["ApiVersion"],
            "kernel": info["KernelVersion"],
            "cpus": info["NCPU"],
            "memory": info["MemTotal"],
            "awake": info["KiriVmAwake"],
            "os": info["OperatingSystem"],
            "can_uninstall": cfg!(target_os = "macos"),
        })
        .to_string(),
    );
}

/// Where a published port answers: `localhost:<port>`, the handy URL, noting
/// that the bind is every interface (the default, as Docker's), or else the
/// address it was bound to (`-p 127.0.0.1:8080:80`).
fn published(b: &serde_json::Value) -> Option<String> {
    let p = b["HostPort"].as_str()?;
    Some(match b["HostIp"].as_str().unwrap_or("") {
        "" | "0.0.0.0" | "::" => format!("localhost:{p} (all interfaces)"),
        ip => format!("{ip}:{p}"),
    })
}

/// Saves a container's ports and says where it is reachable now.
fn set_ports(id: &str, ports: serde_json::Value) -> io::Result<()> {
    expect_ok(client::request("POST", &format!("/kiri/containers/{id}/ports"), Some(&serde_json::json!({"ports": ports}))))?;
    let info = client::get(&format!("/containers/{id}/json"))?;
    let mut now: Vec<String> = Vec::new();
    if let Some(map) = info["NetworkSettings"]["Ports"].as_object() {
        for (inner, list) in map {
            for b in list.as_array().into_iter().flatten() {
                if let Some(at) = published(b) {
                    now.push(format!("{at} → {inner}"));
                }
            }
        }
    }
    let text = if now.is_empty() { tr("Ports removed") } else { trf("Ports saved: {ports}", &[("ports", &now.join(", "))]) };
    emit(notice("ok", &text));
    Ok(())
}

/// A container's new environment. The engine keeps the container, files and
/// all, and restarts it if it was running.
fn set_env(id: &str, env: Vec<String>) -> io::Result<()> {
    let r = client::request("POST", &format!("/kiri/containers/{id}/env"), Some(&serde_json::json!({"env": env})))?;
    if r.status == 404 && !r.error().contains("No such container") {
        return Err(io::Error::other("This engine can't change a container's environment yet. Restart the engine (Settings → Engine) and try again."));
    }
    expect_ok(Ok(r))?;
    let info = client::get(&format!("/containers/{id}/json"))?;
    let name = info["Name"].as_str().unwrap_or_default().trim_start_matches('/');
    let text = if info["State"]["Running"].as_bool() == Some(true) { trf("{name} restarted with the new environment", &[("name", &name)]) } else { trf("{name} has the new environment", &[("name", &name)]) };
    emit(notice("ok", &text));
    emit(serde_json::json!({"type": "inspect", "id": id, "info": info}).to_string());
    Ok(())
}

/// The window's Run: the image with its own command, detached, then the
/// Containers view and a note saying where to open it. Each port the image
/// declares is published on the same port of the Mac when that is free
/// (gallerybox's 4567 on localhost:4567), otherwise on a free one, as
/// `docker run -P` does. An image that declares none gets an offer to
/// publish what it turns out to listen on.
fn run_image(image: &str, env: &[String]) -> io::Result<()> {
    let own = same_ports(image);
    let began = std::time::Instant::now();
    let id = match create_and_start(image, &own, env) {
        // Taken between the check and the start: let the engine pick.
        Err(e) if !own.is_empty() && e.to_string().contains("already allocated") => create_and_start(image, &[], env)?,
        r => r?,
    };
    let info = client::get(&format!("/containers/{id}/json"))?;
    let name = info["Name"].as_str().unwrap_or_default().trim_start_matches('/').to_owned();
    // Just the name: the container's page says where it answers.
    let published = info["NetworkSettings"]["Ports"].as_object().is_some_and(|m| m.values().any(|l| l.as_array().is_some_and(|l| !l.is_empty())));
    let text = trf("Started {name}", &[("name", &name)]);
    // View on the toast opens the container's page; `image` puts it beside
    // that image's Run button when the list shows it; `ms` is create and start.
    let ms = began.elapsed().as_millis() as u64;
    emit(serde_json::json!({"type": "notice", "kind": "ok", "text": text, "open": id, "image": image, "ms": ms}).to_string());
    if !published {
        offer_listening(id, name);
    }
    Ok(())
}

/// Asks a container that publishes nothing what it listens on, for up to
/// 10 s since apps take a moment to bind, and offers to publish that. Quiet
/// if it never listens, stops, or the engine is too old to say.
fn offer_listening(id: String, name: String) {
    std::thread::spawn(move || {
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(500));
            match listening(&id) {
                None => return,
                Some(ports) if !ports.is_empty() => return emit(listening_event(&id, &name, &ports, true)),
                Some(_) => {}
            }
        }
    });
}

/// The TCP ports a running container listens on that a published port
/// would reach, each with the Mac port to publish it on: the same one when
/// free, else 0 for the engine to pick. None if the engine can't say (an
/// older engine or VM, or the container stopped).
fn listening(id: &str) -> Option<Vec<(u16, u16)>> {
    let v = client::get_background(&format!("/kiri/containers/{}/listening", path_escape(id))).ok()?;
    let ports = v["tcp"].as_array()?.iter().filter_map(|p| u16::try_from(p.as_u64()?).ok());
    Some(ports.map(|p| (p, if free_on_mac(p, "tcp") { p } else { 0 })).collect())
}

/// `offer` makes the page say so in a notice; otherwise it only notes the
/// ports for the container's page.
fn listening_event(id: &str, name: &str, ports: &[(u16, u16)], offer: bool) -> String {
    let ports: Vec<_> = ports.iter().map(|(c, h)| serde_json::json!({"container_port": c, "host_port": h})).collect();
    serde_json::json!({"type": "listening", "id": id, "name": name, "ports": ports, "offer": offer}).to_string()
}

/// Creates and starts `image` with every declared port published, `own` on
/// the same host port. A container that fails to start is removed.
fn create_and_start(image: &str, own: &[String], env: &[String]) -> io::Result<String> {
    let bindings: serde_json::Map<String, serde_json::Value> = own
        .iter()
        .map(|key| {
            let port = key.split('/').next().unwrap_or_default();
            (key.clone(), serde_json::json!([{"HostIp": "", "HostPort": port}]))
        })
        .collect();
    let body = serde_json::json!({"Image": image, "Tty": true, "OpenStdin": true, "Env": env,
        "HostConfig": {"PublishAllPorts": true, "PortBindings": bindings}});
    let created = client::request("POST", "/containers/create", Some(&body))?;
    if !created.ok() {
        return Err(io::Error::other(created.error()));
    }
    let id = created.json()["Id"].as_str().unwrap_or_default().to_owned();
    if let Err(e) = expect_ok(client::request("POST", &format!("/containers/{id}/start"), None)) {
        let _ = client::request("DELETE", &format!("/containers/{id}?force=1"), None);
        return Err(e);
    }
    Ok(id)
}

/// The ports `image` declares (`4567/tcp`) whose number is free on the Mac.
fn same_ports(image: &str) -> Vec<String> {
    let Ok(info) = client::get(&format!("/images/{}/json", path_escape(image))) else { return Vec::new() };
    let Some(map) = info["Config"]["ExposedPorts"].as_object() else { return Vec::new() };
    map.keys()
        .filter(|key| {
            let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
            port.parse::<u16>().is_ok_and(|port| free_on_mac(port, proto))
        })
        .cloned()
        .collect()
}

/// Whether nothing on the Mac holds `port` on every interface.
fn free_on_mac(port: u16, proto: &str) -> bool {
    match proto {
        "tcp" => std::net::TcpListener::bind(("0.0.0.0", port)).is_ok(),
        "udp" => std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok(),
        _ => false,
    }
}

/// Starts the engine if it is not running. It outlives the window: closing
/// the window leaves containers running. On the Mac it goes through the
/// LaunchAgent when there is one, so a later restart stops the one engine
/// there is.
#[cfg_attr(target_os = "linux", allow(unreachable_code))]
fn ensure_daemon() -> io::Result<()> {
    if client::alive() {
        if stop_on_quit() && engine_stopped() {
            clear_stopped_marker();
            expect_ok(client::request("POST", "/kiri/wake", None))?;
        }
        return Ok(());
    }
    // Linux: the engine is a system service, started by systemd, not by the window.
    #[cfg(target_os = "linux")]
    return Err(linux::engine_down());
    clear_stopped_marker();
    update::start_engine()
}

/// Sends the page every list, from the daemon.
/// When the lists last went to the page, by any route.
static LISTED: std::sync::LazyLock<std::sync::Mutex<std::time::Instant>> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::time::Instant::now()));

fn refresh(connected: &mut bool) {
    *LISTED.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
    let lists = (|| -> io::Result<serde_json::Value> {
        let containers = client::get_background("/containers/json?all=1")?;
        let images = client::get_background("/images/json")?;
        let volumes = client::get_background("/volumes")?;
        let networks = client::get_background("/networks")?;
        let add_icon = |mut v: serde_json::Value, name_of: &dyn Fn(&serde_json::Value) -> String| {
            if let Some(list) = v.as_array_mut() {
                for item in list {
                    let icon = brand(&name_of(item));
                    item["icon"] = serde_json::json!(icon);
                }
            }
            v
        };
        let containers = add_icon(containers, &|c| c["Image"].as_str().unwrap_or_default().to_owned());
        let images = add_icon(images, &|i| i["RepoTags"][0].as_str().unwrap_or_default().to_owned());
        Ok(serde_json::json!({"type": "lists", "containers": containers, "images": images, "volumes": volumes["Volumes"], "networks": networks}))
    })();
    match lists {
        Ok(v) => {
            let rports = client::get_background("/kiri/domains").ok();
            menu_state().running = v["containers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| c["State"] == "running")
                .map(|c| {
                    (
                        c["Id"].as_str().unwrap_or("").to_owned(),
                        c["Names"][0].as_str().unwrap_or("").trim_start_matches('/').to_owned(),
                        local_url(c, rports.as_ref()),
                    )
                })
                .collect();
            emit(v.to_string());
            vm_panel(connected);
        }
        Err(_) => {
            *connected = false;
            *menu_state() = MenuState { vm: "Not running", running: Vec::new() };
            emit(state("stopped", None));
        }
    }
}

/// The engine's Stop, or, from an engine older than it, its sleep.
fn stop_engine() -> io::Result<()> {
    match expect_ok(client::request("POST", "/kiri/stop", None)) {
        Err(e) if e.to_string().contains("404") => expect_ok(client::request("POST", "/kiri/sleep", None)),
        r => r,
    }
}

/// Whether Kiri was stopped (Stop in the window): then it stays off, even
/// when the window opens, until Start.
fn engine_stopped() -> bool {
    client::alive() && client::get_background("/info").is_ok_and(|i| i["KiriStopped"] == true)
}

static STORAGE_RO_SHOWN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The sidebar's VM panel: awake, asleep (wakes on the next request) or
/// stopped (off until Start), and memory.
fn vm_panel(connected: &mut bool) {
    match client::get_background("/info") {
        Ok(info) => {
            *connected = true;
            let awake = info["KiriVmAwake"].as_bool().unwrap_or(false);
            let stopped = !awake && info["KiriStopped"] == true;
            menu_state().vm = if awake { "Running" } else if stopped { "Stopped" } else { "Asleep" };
            let mib = |k: &str| info[k].as_u64().unwrap_or(0) >> 20;
            emit(serde_json::json!({
                "type": "vm",
                "awake": awake,
                "target_mib": mib("KiriMemoryTarget"),
                "used_mib": mib("KiriMemoryUsed"),
                "ceiling_mib": mib("KiriMemoryCeiling"),
                "stall_pct": info["KiriMemoryStall"],
                "oom_kills": info["KiriOomKills"],
                "running": info["ContainersRunning"],
                "cpus": info["NCPU"],
                "cpu_pct": info["KiriCpuPercent"],
                "daemon_kib": info["KiriAgentMemory"].as_u64().unwrap_or(0) >> 10,
            }).to_string());
            emit(state(if awake { "running" } else if stopped { "stopped" } else { "asleep" }, None));
            let ro = info["KiriStorageReadOnly"].as_str().map(str::to_owned);
            let mut shown = STORAGE_RO_SHOWN.lock().unwrap_or_else(|e| e.into_inner());
            if ro.as_deref() != shown.as_deref() {
                if let Some(ref msg) = ro {
                    emit(notice("error", msg));
                }
                *shown = ro;
            }
        }
        Err(_) => {
            if *connected {
                *connected = false;
                *STORAGE_RO_SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            emit(state("stopped", None));
            if client::alive()
                && let Ok(mut v) = client::get_background("/kiri/storage")
                && v["state"] == "unavailable"
            {
                v["type"] = "storage".into();
                emit(v.to_string());
            }
        }
    }
}

/// A container's name, for messages; its short id if it has none.
fn container_name(id: &str) -> String {
    client::get(&format!("/containers/{}/json", path_escape(id)))
        .ok()
        .and_then(|c| c["Name"].as_str().map(|n| n.trim_start_matches('/').to_owned()))
        .unwrap_or_else(|| id.chars().take(12).collect())
}

/// Docker's "unable to remove repository reference … (must force) - container
/// X is using its referenced image", in plain words with the container's name.
fn image_refusal(name: &str, error: &str) -> String {
    match error.split("container ").nth(1).and_then(|r| r.split_whitespace().next()).filter(|_| error.contains("is using")) {
        Some(id) => trf("{name} is still used by the container {container}. Remove the container first.", &[("name", &name), ("container", &container_name(id))]),
        None => error.to_owned(),
    }
}

/// A toast; an error one is logged too.
fn notice(kind: &str, text: &str) -> String {
    if kind == "error" {
        diag::warn!("error shown", text = text);
    }
    toast(kind, text)
}

/// The notice event itself. An error carries the op of the action it came
/// from, so the page's Details can ask for that action's log lines
/// (`diaglogs` with `id` set to it).
fn toast(kind: &str, text: &str) -> String {
    let mut s = format!(r#"{{"type":"notice","kind":"{kind}","text":"#);
    json_str(&mut s, text);
    if let Some(op) = diag::op().filter(|_| kind == "error") {
        s.push_str(r#","op":"#);
        json_str(&mut s, &op);
    }
    s.push('}');
    s
}

/// The docker CLI, pointed at Kiri's engine whatever context is chosen, for
/// Compose in the window.
fn compose_cli() -> io::Result<std::process::Command> {
    let docker = client::docker_cli().ok_or_else(|| io::Error::other("no docker CLI found"))?;
    let mut cmd = std::process::Command::new(docker);
    cmd.env("DOCKER_HOST", format!("unix://{}", client::socket()?.display())).env_remove("DOCKER_CONTEXT");
    Ok(cmd)
}

/// The compose files opened in the window: ~/.kiri/compose.json.
fn compose_store() -> Option<std::path::PathBuf> {
    state_dir().map(|d| d.join("compose.json"))
}

/// Looks up the brand logo for an image name like `bitnami/redis:7`: first by
/// the whole repository path, then by its last component.
fn brand(name: &str) -> Option<[&'static str; 2]> {
    let name = name.split_once('@').map_or(name, |(n, _)| n);
    let repo = match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => &name[..i],
        _ => name,
    };
    let last = repo.rsplit('/').next().unwrap_or(repo);
    let slug = [repo, last]
        .into_iter()
        .find_map(|key| brands::IMAGES.binary_search_by_key(&key, |(k, _)| k).ok().map(|i| brands::IMAGES[i].1))?;
    let i = brands::BRANDS.binary_search_by_key(&slug, |(s, _, _)| s).ok()?;
    let (_, hex, path) = brands::BRANDS[i];
    Some([hex, path])
}

/// The "it's here" event after a pull: the name, how long it took and the
/// brand logo, so the window can show more than a plain notice.
fn pulled(reference: &str, ms: u128) -> String {
    let mut s = r#"{"type":"pulled","name":"#.to_string();
    json_str(&mut s, reference);
    s.push_str(&format!(r#","ms":{ms},"icon":"#));
    match brand(reference) {
        Some([hex, path]) => {
            s.push('[');
            json_str(&mut s, hex);
            s.push(',');
            json_str(&mut s, path);
            s.push(']');
        }
        None => s.push_str("null"),
    }
    s.push('}');
    s
}

/// A pull the page asked for, from the moment it asks (a Cancel can come
/// before the pull's turn): which it is, its image, its connection to the
/// engine once open, and whether Cancel was pressed.
struct Pulling {
    run: u64,
    name: String,
    taken: bool,
    conn: Option<std::os::unix::net::UnixStream>,
    cancelled: bool,
}

static PULLING: std::sync::Mutex<Vec<Pulling>> = std::sync::Mutex::new(Vec::new());

fn pulling() -> std::sync::MutexGuard<'static, Vec<Pulling>> {
    PULLING.lock().unwrap_or_else(|e| e.into_inner())
}

/// The page asked for a pull: noted, so Cancel finds it even while it waits.
fn asked_to_pull(name: &str) {
    static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(r) = kiri_image::Reference::parse(name.trim()) else { return };
    let run = RUN.fetch_add(1, Ordering::Relaxed);
    pulling().push(Pulling { run, name: r.short(), taken: false, conn: None, cancelled: false });
}

/// Cancel on a pull's row: its request to the engine is closed, which stops
/// the engine's pull (unless a `docker pull` is following it too).
fn cancel_pull(name: &str) {
    for p in pulling().iter_mut().filter(|p| p.name == name) {
        p.cancelled = true;
        if let Some(c) = &p.conn {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Whether the pull `run` was cancelled.
fn pull_cancelled(run: Option<u64>) -> bool {
    run.is_some_and(|run| pulling().iter().any(|p| p.run == run && p.cancelled))
}

/// Pulls through the daemon on its own thread; progress shows as a busy row.
fn pull(name: String) {
    let op = diag::op();
    let spawned = std::thread::Builder::new().name("kiri-pull".into()).spawn(move || {
        let _op = op.map(diag::enter_op);
        let reference = match kiri_image::Reference::parse(name.trim()) {
            Ok(r) => r.short(),
            Err(e) => return emit(notice("error", &e.to_string())),
        };
        // This pull's note: the oldest one asked for under this name.
        let run = pulling().iter_mut().find(|p| p.name == reference && !p.taken).map(|p| {
            p.taken = true;
            p.run
        });
        if pull_cancelled(run) {
            pulling().retain(|p| Some(p.run) != run);
            return emit(serde_json::json!({"type": "pull", "state": "done", "name": reference, "cancelled": true}).to_string());
        }
        let mut started = r#"{"type":"pull","state":"started","name":"#.to_string();
        json_str(&mut started, &reference);
        started.push('}');
        emit(started);
        let began = std::time::Instant::now();
        let (from, tag) = match reference.rsplit_once(':').filter(|(_, t)| !t.contains('/')) {
            Some((f, t)) => (f.to_owned(), t.to_owned()),
            None => (reference.clone(), "latest".to_owned()),
        };
        let result = ensure_daemon().and_then(|()| {
            // Each layer's size and bytes so far, for one bar over them all.
            let mut layers: std::collections::HashMap<String, (u64, u64)> = std::collections::HashMap::new();
            let mut error = None;
            let mut finished = false;
            let mut told = std::time::Instant::now();
            let path = format!("/images/create?fromImage={}&tag={}", path_escape(&from), path_escape(&tag));
            // Signed in to its registry: the sign-in goes with it, as docker's does.
            let auth = logins::header_for(&from);
            // Kept for Cancel, which shuts it; cancelled already, it's shut now.
            let opened = |c: &std::os::unix::net::UnixStream| {
                if let Some(p) = pulling().iter_mut().find(|p| Some(p.run) == run) {
                    if p.cancelled {
                        let _ = c.shutdown(std::net::Shutdown::Both);
                    } else {
                        p.conn = c.try_clone().ok();
                    }
                }
            };
            let status = client::post_lines_closable(&path, auth.as_deref(), opened, |v| {
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                match v["status"].as_str().unwrap_or_default() {
                    "Pulling fs layer" => {
                        layers.insert(id, (v["size"].as_u64().unwrap_or(0), 0));
                    }
                    "Downloading" => {
                        let d = &v["progressDetail"];
                        layers.insert(id, (d["total"].as_u64().unwrap_or(0), d["current"].as_u64().unwrap_or(0)));
                    }
                    "Pull complete" => {
                        if let Some(l) = layers.get_mut(&id) {
                            l.1 = l.0;
                        }
                    }
                    _ => {}
                }
                if let Some(e) = v["error"].as_str().or(v["message"].as_str()) {
                    error = Some(e.to_owned());
                }
                if v["status"].as_str().is_some_and(|s| s.starts_with("Status: ")) {
                    finished = true;
                }
                // A few updates a second is enough for a bar; none once cancelled.
                if !layers.is_empty() && told.elapsed() >= Duration::from_millis(150) && !pull_cancelled(run) {
                    told = std::time::Instant::now();
                    let (total, got) = layers.values().fold((0, 0), |(t, g), (size, done)| (t + size, g + done));
                    emit(serde_json::json!({"type": "pull", "state": "progress", "name": reference, "got": got, "total": total}).to_string());
                }
            });
            // Shut by Cancel before the engine said it was done: cancelled,
            // whether the read ended in an error or looked like a clean end.
            if !finished && pull_cancelled(run) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let status = status?;
            match error {
                Some(e) => Err(io::Error::other(e)),
                None if (200..300).contains(&status) => Ok(()),
                None => Err(io::Error::other(format!("pull failed (HTTP {status})"))),
            }
        });
        let cancelled = result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::Interrupted && pull_cancelled(run));
        pulling().retain(|p| Some(p.run) != run);
        // A failed pull says why on its own row in Images, so the error
        // rides on its done event rather than a notice of its own.
        let mut done = serde_json::json!({"type": "pull", "state": "done", "name": reference});
        if cancelled {
            diag::info!("pull cancelled", image = reference);
            done["cancelled"] = true.into();
        } else if let Err(e) = &result {
            let text = pull_error(&e.to_string(), &from, &tag);
            diag::warn!("error shown", text = text);
            done["error"] = text.into();
            if let Some(op) = diag::op() {
                done["op"] = op.into();
            }
        }
        emit(done.to_string());
        if result.is_ok() {
            emit(pulled(&reference, began.elapsed().as_millis()));
        }
    });
    if let Err(e) = spawned {
        emit(notice("error", &e.to_string()));
    }
}

/// A name typed into Pull image that doesn't exist, said plainly instead
/// of as the registry's reply (or the raw reply an older engine passes on).
fn pull_error(e: &str, from: &str, tag: &str) -> String {
    let raw = |code: &str| e.contains("/manifests/") && e.contains(&format!(" returned HTTP {code}"));
    if e.starts_with("pull access denied for ") || ((raw("401") || raw("403")) && !e.contains("incorrect username or password")) {
        format!("Couldn't find an image called {from}. Check the name; if it's private, sign in with docker login.")
    } else if (e.starts_with("manifest for ") && e.ends_with("not found: manifest unknown")) || raw("404") {
        format!("{from} has no tag {tag}.")
    } else {
        e.to_owned()
    }
}

/// The page's "fonts" event, made once: CoreText or fontconfig take a second
/// or two to list 400+ families the first time (about 1.1 s and 1 s for the
/// fixed-pitch ones on a Mac). Fonts installed later show after a restart.
fn fonts_event() -> &'static str {
    static EVENT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    EVENT.get_or_init(|| serde_json::json!({"type": "fonts", "families": window::font_families(false), "mono": window::font_families(true)}).to_string())
}

#[cfg(test)]
mod tests {
    /// Only the page's own load: never a second load, a frame, or another address.
    #[test]
    fn the_window_goes_nowhere_but_its_page() {
        use super::may_navigate;
        assert!(may_navigate(true, true, "about:blank"), "the host's load of the page");
        assert!(!may_navigate(false, true, "about:blank"), "a load the page started itself");
        assert!(!may_navigate(true, false, "about:blank"), "a frame");
        for url in ["https://outside.example/", "http://localhost:8080/", "file:///etc/passwd", "data:text/html,x", "javascript:alert(1)", "about:blank#x", ""] {
            assert!(!may_navigate(true, true, url), "{url}");
            assert!(!may_navigate(false, true, url), "{url}");
        }
    }

    /// The menu's local address, as the page's localUrl(): a label that is
    /// not a plain host name gives no address at all.
    #[test]
    fn a_hostile_domain_label_gives_no_address() {
        use super::local_name;
        let c = |labels: serde_json::Value, name: &str| serde_json::json!({"Names": [format!("/{name}")], "Labels": labels, "Ports": [{"PrivatePort": 80}]});
        assert_eq!(local_name(&c(serde_json::json!({"dev.kiri.domain": "api.myapp"}), "x")).as_deref(), Some("api.myapp"));
        assert_eq!(local_name(&c(serde_json::json!({"dev.kiri.domain": "Api.MyApp.kiri.local, b"}), "x")).as_deref(), Some("api.myapp"));
        assert_eq!(local_name(&c(serde_json::json!({"com.docker.compose.project": "shop", "com.docker.compose.service": "web"}), "x")).as_deref(), Some("web.shop"));
        assert_eq!(local_name(&c(serde_json::json!({}), "My_App")).as_deref(), Some("my_app"));
        assert_eq!(local_name(&c(serde_json::json!({"com.docker.compose.project": "shop"}), "My_App")).as_deref(), Some("my_app"));
        assert_eq!(local_name(&c(serde_json::json!({"com.docker.compose.project": "shop", "com.docker.compose.service": ""}), "My_App")).as_deref(), Some("my_app"));
        assert_eq!(local_name(&c(serde_json::json!({"dev.kiri.domain": "chosen", "com.docker.compose.project": "shop", "com.docker.compose.service": "web"}), "x")).as_deref(), Some("chosen"));
        assert_eq!(local_name(&c(serde_json::json!({"com.docker.compose.project": "shop"}), "bad name")), None);
        for hostile in ["outside.example/#", "x@outside.example", "outside.example?", "\"><img src=x onerror=alert(1)>", "a b"] {
            assert_eq!(local_name(&c(serde_json::json!({"dev.kiri.domain": hostile}), "web")), None, "{hostile:?}");
        }
        assert_eq!(local_name(&c(serde_json::json!({"com.docker.compose.project": "shop", "com.docker.compose.service": "x/#"}), "x")), None);
    }

    /// The menu's full local URL path: mirrors `localUrl()` for project-only /
    /// empty-service fallback, HTTPS vs HTTP fallback when `tls::ours` refuses
    /// a host (`_`, label-edge `-`, or >253-byte FQDN), and router serving state.
    #[test]
    fn menu_local_url_matches_tls_and_router_rules() {
        use super::local_url_with;
        let c = |labels: serde_json::Value, name: &str| serde_json::json!({"Names": [format!("/{name}")], "Labels": labels, "Ports": [{"PrivatePort": 80}]});
        let rp = |http_port: u16, http_run: bool, http_srv: bool, https_port: u16, https_run: bool, https_srv: bool| {
            serde_json::json!({
                "http": {"port": http_port, "default": 80, "running": http_run, "serving": http_srv},
                "https": {"port": https_port, "default": 443, "running": https_run, "serving": https_srv},
            })
        };
        let both = rp(80, true, true, 443, true, true);
        let supa = c(serde_json::json!({"com.docker.compose.project": "my-project"}), "supabase_kong_my-project");
        let empty_svc = c(serde_json::json!({"com.docker.compose.project": "shop", "com.docker.compose.service": ""}), "My_App");
        let dot = c(serde_json::json!({"com.docker.compose.project": "my-project"}), "Lo.Dot");
        let compose = c(serde_json::json!({"com.docker.compose.project": "shop", "com.docker.compose.service": "web"}), "x");
        let lead_dash = c(serde_json::json!({}), "a.-b");
        let trail_dash = c(serde_json::json!({}), "a-.b");
        let no_ports = serde_json::json!({"Names": ["/web"], "Labels": {}, "Ports": []});

        assert_eq!(local_url_with(&no_ports, "kiri.local", true, Some(&both)), None);

        // HTTPS off: HTTP for all plain names.
        assert_eq!(local_url_with(&supa, "kiri.localhost", false, Some(&both)).as_deref(), Some("http://supabase_kong_my-project.kiri.localhost"));
        assert_eq!(local_url_with(&empty_svc, "kiri.localhost", false, Some(&both)).as_deref(), Some("http://my_app.kiri.localhost"));
        assert_eq!(local_url_with(&dot, "kiri.localhost", false, Some(&both)).as_deref(), Some("http://lo.dot.kiri.localhost"));

        // HTTPS on: TLS-refused names fall back to HTTP; dotted TLS-valid names use HTTPS.
        assert_eq!(local_url_with(&supa, "kiri.local", true, Some(&both)).as_deref(), Some("http://supabase_kong_my-project.kiri.local"));
        assert_eq!(local_url_with(&empty_svc, "kiri.local", true, Some(&both)).as_deref(), Some("http://my_app.kiri.local"));
        assert_eq!(local_url_with(&lead_dash, "kiri.local", true, Some(&both)).as_deref(), Some("http://a.-b.kiri.local"));
        assert_eq!(local_url_with(&trail_dash, "kiri.local", true, Some(&both)).as_deref(), Some("http://a-.b.kiri.local"));
        assert_eq!(local_url_with(&dot, "kiri.local", true, Some(&both)).as_deref(), Some("https://lo.dot.kiri.local"));
        assert_eq!(local_url_with(&compose, "kiri.local", true, Some(&both)).as_deref(), Some("https://web.shop.kiri.local"));
        assert_eq!(local_url_with(&supa, "kiri.local", true, None).as_deref(), Some("http://supabase_kong_my-project.kiri.local"));

        // Non-default router ports follow the selected scheme.
        let custom = rp(8080, true, true, 8443, true, true);
        assert_eq!(local_url_with(&supa, "kiri.local", true, Some(&custom)).as_deref(), Some("http://supabase_kong_my-project.kiri.local:8080"));
        assert_eq!(local_url_with(&dot, "kiri.local", true, Some(&custom)).as_deref(), Some("https://lo.dot.kiri.local:8443"));

        // HTTP router off or paused: TLS-refused names get no address, TLS-valid names keep HTTPS.
        for http_down in [rp(80, false, false, 443, true, true), rp(80, true, false, 443, true, true)] {
            assert_eq!(local_url_with(&supa, "kiri.local", true, Some(&http_down)), None);
            assert_eq!(local_url_with(&lead_dash, "kiri.local", true, Some(&http_down)), None);
            assert_eq!(local_url_with(&dot, "kiri.local", true, Some(&http_down)).as_deref(), Some("https://lo.dot.kiri.local"));
        }

        // HTTPS router paused while HTTP serves: HTTPS names get None, HTTP-fallback names still work.
        let https_paused = rp(80, true, true, 443, true, false);
        assert_eq!(local_url_with(&dot, "kiri.local", true, Some(&https_paused)), None);
        assert_eq!(local_url_with(&supa, "kiri.local", true, Some(&https_paused)).as_deref(), Some("http://supabase_kong_my-project.kiri.local"));

        // Name valid as plain_name (<=253) whose full FQDN exceeds 253 bytes (refused by tls::ours).
        let long_host = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(53));
        let long_c = c(serde_json::json!({}), &long_host);
        assert_eq!(
            local_url_with(&long_c, "kiri.localhost", true, Some(&both)).as_deref(),
            Some(format!("http://{long_host}.kiri.localhost").as_str()),
        );
        assert_eq!(local_url_with(&long_c, "kiri.localhost", true, Some(&rp(80, true, false, 443, true, true))), None);
    }

    /// Stop on a stopped container, or Start on a running one (a second
    /// click while a stop is queued, or `docker` getting there first): the
    /// engine answers 304 with no body. That's done, not an empty red toast.
    #[test]
    fn a_container_already_so_is_done_not_an_empty_error() {
        use super::{client::Response, expect_done};
        let answer = |status: u16, body: &str| Ok(Response { status, body: body.as_bytes().to_vec() });
        assert!(expect_done("stop", answer(304, "")).is_ok(), "already stopped, or already running");
        assert!(expect_done("start", answer(304, "")).is_ok());
        assert!(expect_done("start", answer(204, "")).is_ok());
        let refused = expect_done("start", answer(409, r#"{"message":"cannot start a paused container, try unpause instead"}"#));
        assert_eq!(refused.unwrap_err().to_string(), "cannot start a paused container, try unpause instead");
        assert!(expect_done("stop", Err(std::io::Error::other("no engine"))).is_err());
    }

    #[test]
    fn stop_treats_404_as_done_while_other_actions_keep_404_error() {
        use super::{client::Response, expect_done};
        let not_found = || Ok(Response { status: 404, body: br#"{"message":"No such container: gone"}"#.to_vec() });
        assert!(expect_done("stop", not_found()).is_ok(), "stopping an auto-removed --rm container is done");
        assert!(expect_done("stop", Ok(Response { status: 304, body: Vec::new() })).is_ok());
        assert_eq!(
            expect_done("stop", Ok(Response { status: 500, body: Vec::new() })).unwrap_err().to_string(),
            "HTTP 500"
        );
        for action in ["start", "restart", "pause", "unpause"] {
            let err = expect_done(action, not_found()).unwrap_err();
            assert_eq!(err.to_string(), "No such container: gone", "{action} must fail on 404");
        }
    }

    #[test]
    fn a_name_that_isnt_there_says_so() {
        use super::pull_error;
        assert_eq!(pull_error("pull access denied for gall, repository does not exist or may require 'docker login'", "gall", "latest"), "Couldn't find an image called gall. Check the name; if it's private, sign in with docker login.");
        assert_eq!(pull_error("manifest for alpine:nope not found: manifest unknown", "alpine", "nope"), "alpine has no tag nope.");
        let old = r#"https://registry-1.docker.io/v2/library/gall/manifests/latest returned HTTP 401: {"errors":[{"code":"UNAUTHORIZED"}]}"#;
        assert_eq!(pull_error(old, "gall", "latest"), "Couldn't find an image called gall. Check the name; if it's private, sign in with docker login.");
        assert_eq!(pull_error("https://registry-1.docker.io/v2/library/alpine/manifests/nope returned HTTP 404", "alpine", "nope"), "alpine has no tag nope.");
        assert_eq!(pull_error("network error: timed out", "alpine", "latest"), "network error: timed out");
    }

    /// The account menu's SSO lookup exactly as the page sends it: its
    /// request number as text, which every system's window reads.
    #[test]
    fn the_sso_lookup_reaches_its_handler() {
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"ssodiscover","value":"ada@acme.dev","id":"3"}"#).unwrap();
        assert_eq!((msg.cmd.as_str(), msg.value.as_str(), msg.id.as_str()), ("ssodiscover", Some("ada@acme.dev"), "3"));
    }

    #[test]
    fn page_command_ids_may_be_numbers() {
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"unshare","id":7}"#).unwrap();
        assert_eq!(msg.id, "7");
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"unshare","id":"8"}"#).unwrap();
        assert_eq!(msg.id, "8");
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"refresh"}"#).unwrap();
        assert_eq!(msg.id, "");
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"share","name":"3000","value":{"name":"demo","auth":"pass123"}}"#).unwrap();
        assert_eq!((msg.cmd.as_str(), msg.name.as_str(), msg.value["auth"].as_str()), ("share", "3000", Some("pass123")));
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"sharelock","id":"4","value":"next-pass"}"#).unwrap();
        assert_eq!((msg.cmd.as_str(), msg.id.as_str(), msg.value.as_str()), ("sharelock", "4", Some("next-pass")));
        let msg: super::PageCmd = serde_json::from_str(r#"{"cmd":"sharelock","id":"4","value":null}"#).unwrap();
        assert!(msg.value.is_null());
    }

    use super::brand;

    #[test]
    fn finds_brands_by_repository() {
        assert!(brand("nginx:alpine").is_some());
        assert!(brand("bitnami/redis:7").is_some());
        assert!(brand("postgres@sha256:abc").is_some());
        assert!(brand("localhost:5000/nginx:1").is_some());
        assert!(brand("something-unknown:latest").is_none());
    }

    #[test]
    fn saves_known_prefs_only() {
        let dir = std::env::temp_dir().join(format!("kiri-prefs-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("run")).unwrap();
        // SAFETY: the only test that reads or writes KIRI_SOCKET.
        unsafe { std::env::set_var("KIRI_SOCKET", dir.join("run/docker.sock")) };
        super::set_pref("font", "Georgia".into());
        super::set_pref("scale", 1.1.into());
        super::set_pref("script", "x".into());
        super::set_pref("starAsked", true.into());
        let p = super::prefs();
        assert_eq!((p["font"].as_str(), p["scale"].as_f64(), p.get("script")), (Some("Georgia"), Some(1.1), None));
        assert_eq!(p["starAsked"], true);
        // Check for updates automatically stays off across launches.
        super::set_pref("updateAuto", false.into());
        assert_eq!(super::prefs()["updateAuto"], false);
        // So does Update first after two weeks away; when the window was last
        // on screen is the app's to write, never the page's.
        super::set_pref("updateAway", false.into());
        assert_eq!(super::prefs()["updateAway"], false);
        super::set_pref("lastSeen", 5.into());
        assert_eq!(super::prefs().get("lastSeen"), None);
        #[cfg(target_os = "macos")]
        {
            super::save_last_seen(1_800_000_000_000);
            let p = super::prefs();
            assert_eq!((p["lastSeen"].as_u64(), p["updateAway"].as_bool(), p["font"].as_str()), (Some(1_800_000_000_000), Some(false), Some("Georgia")), "the other settings stay");

            // Corrupted or non-object ui.json must never be wiped by save_last_seen_at.
            let bad = dir.join("bad-ui.json");
            std::fs::write(&bad, b"not json").unwrap();
            super::save_last_seen_at(&bad, 1_900_000_000_000);
            assert_eq!(std::fs::read(&bad).unwrap(), b"not json");

            let non_obj = dir.join("arr-ui.json");
            std::fs::write(&non_obj, b"[1,2]").unwrap();
            super::save_last_seen_at(&non_obj, 1_900_000_000_000);
            assert_eq!(std::fs::read(&non_obj).unwrap(), b"[1,2]");

            // Off-screen recheck must never emit away.
            let was_on = super::ON_SCREEN.swap(false, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(super::away_now(), None);
            super::ON_SCREEN.store(was_on, std::sync::atomic::Ordering::SeqCst);
        }
        super::set_pref("forgeSkip", "0.1.1".into());
        super::set_pref("forgeSnoozeUntil", 1700000000000u64.into());
        assert_eq!(super::prefs()["forgeSkip"], "0.1.1");
        assert_eq!(super::prefs()["forgeSnoozeUntil"], 1700000000000u64);
        // The sidebar's "Kiri Forge is out" card stays closed once its × is pressed.
        super::set_pref("forgeOutClosed", true.into());
        assert_eq!(super::prefs()["forgeOutClosed"], true);
        // Start at sign-in and Stop engine on quit persist in ui.json.
        assert_eq!(super::prefs()["stopOnQuit"], false);
        super::set_pref("stopOnQuit", true.into());
        assert_eq!(super::prefs()["stopOnQuit"], true);
        assert!(super::stop_on_quit());
        super::set_pref("stopOnQuit", false.into());
        assert_eq!(super::prefs()["stopOnQuit"], false);
        assert!(!super::stop_on_quit());
        super::set_pref("startAtLogin", false.into());
        assert_eq!(super::prefs()["startAtLogin"], false);
        super::set_pref("startAtLogin", true.into());
        assert_eq!(super::prefs()["startAtLogin"], true);
        // Crash reports remember when they were turned on, and only the
        // setting itself can say so.
        super::set_pref("crashReportsSince", 1.into());
        assert_eq!(super::prefs().get("crashReportsSince"), None);
        super::set_pref("crashReports", true.into());
        let since = super::prefs()["crashReportsSince"].as_u64().unwrap();
        assert!(since > 1);
        std::fs::write(dir.join("ui.json"), super::prefs().to_string().replace(&since.to_string(), "5")).unwrap();
        super::set_pref("crashReports", true.into());
        assert_eq!(super::prefs()["crashReportsSince"], 5, "already on: its time stays");
        super::set_pref("crashReports", false.into());
        assert_eq!(super::prefs().get("crashReportsSince"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn busy_update_guards_emit_updateerror_instead_of_dropping() {
        static EMITTED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        fn record(s: String) {
            EMITTED.lock().unwrap().push(s);
        }
        EMITTED.lock().unwrap().clear();

        let _upd = crate::update::try_enter_single_flight(&super::UPDATE_RUNNING).expect("update flag free");
        super::update_download_with(record);
        super::update_restart_with(record);
        drop(_upd);

        let _eng = crate::update::try_enter_single_flight(&super::ENGINE_RESTART_RUNNING).expect("engine flag free");
        super::update_restart_with(record);
        drop(_eng);

        let events: Vec<serde_json::Value> = EMITTED.lock().unwrap().drain(..).map(|s| serde_json::from_str(&s).unwrap()).collect();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e["type"] == "updateerror"));
    }

    #[test]
    fn a_plugin_may_open_its_own_share_addresses_only() {
        let p = serde_json::json!({
            "id": "example-share",
            "places": { "share": [{ "name": "example", "label": "Example" }] },
            "shares": {
                "web": { "url": "https://web-8080.example.com", "state": "live" },
                "boot": { "url": "https://boot-8080.example.com", "state": "starting" },
                "loop": { "url": "https://127.0.0.1", "state": "live" },
                "hex": { "url": "https://127.0x1", "state": "live" }
            }
        });
        assert!(super::plugin_share_host(&p, "example-share", "web-8080.example.com"));
        assert!(!super::plugin_share_host(&p, "example-share", "boot-8080.example.com"));
        assert!(!super::plugin_share_host(&p, "example-share", "127.0.0.1"));
        assert!(!super::plugin_share_host(&p, "example-share", "127.0x1"));
        assert!(!super::plugin_share_host(&p, "example-share", "evil.example.net"));
        // An address the plugin only previewed is never one it may open.
        assert!(!super::plugin_share_host(&p, "example-share", "api-3000.example.com"));
        // A plugin with no share way cannot open its share hosts.
        let no_share = serde_json::json!({
            "id": "reader",
            "places": { "share": [] },
            "shares": { "web": { "url": "https://reader.example.com", "state": "live" } }
        });
        assert!(!super::plugin_share_host(&no_share, "reader", "reader.example.com"));
        // Another share plugin cannot reuse this plugin's live share.
        let other = serde_json::json!({ "id": "other", "places": { "share": [{ "name": "o", "label": "O" }] } });
        assert!(!super::plugin_share_host(&other, "other", "web-8080.example.com"));
    }

    #[test]
    fn stop_on_quit_handler_runs_steps_in_order_only_when_enabled() {
        let steps = std::cell::RefCell::new(Vec::new());
        super::quit_with(
            false,
            || steps.borrow_mut().push("shares"),
            || {
                steps.borrow_mut().push("stop_containers");
                Ok(())
            },
            || steps.borrow_mut().push("mark_stopped"),
            || steps.borrow_mut().push("stop_daemon"),
        );
        assert!(steps.borrow().is_empty(), "off by default: quit leaves the engine running");

        super::quit_with(
            true,
            || steps.borrow_mut().push("shares"),
            || {
                steps.borrow_mut().push("stop_containers");
                Ok(())
            },
            || steps.borrow_mut().push("mark_stopped"),
            || steps.borrow_mut().push("stop_daemon"),
        );
        assert_eq!(*steps.borrow(), ["shares", "stop_containers", "mark_stopped", "stop_daemon"]);
    }

    #[test]
    fn linux_xdg_autostart_creates_and_removes_desktop_file() {
        let dir = std::env::temp_dir().join(format!("kiri-xdg-autostart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let xdg = dir.join("xdg");
        let home = dir.join("home");
        assert_eq!(super::xdg_config_dir(Some(&xdg), Some(&home)), Some(xdg.clone()));
        assert_eq!(super::xdg_config_dir(None, Some(&home)), Some(home.join(".config")));
        assert_eq!(super::xdg_config_dir(Some(std::path::Path::new("")), Some(&home)), Some(home.join(".config")));

        assert!(!super::linux_autostart_at(&xdg));
        super::set_linux_autostart_at(&xdg, true).unwrap();
        assert!(super::linux_autostart_at(&xdg));
        let desktop = std::fs::read_to_string(xdg.join("autostart/kiri.desktop")).unwrap();
        assert!(desktop.contains("[Desktop Entry]") && desktop.contains("Exec=kiri ui\n"), "{desktop}");

        super::set_linux_autostart_at(&xdg, false).unwrap();
        assert!(!super::linux_autostart_at(&xdg));
        assert!(!xdg.join("autostart/kiri.desktop").exists());
        // Removing again when already absent succeeds.
        super::set_linux_autostart_at(&xdg, false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_registry_run_args_and_query_parsing() {
        let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let exe = r"C:\Users\me\AppData\Local\Kiri\kiri-win.exe";
        let val = format!("\"{exe}\" --background");
        let add = ["add", run_key, "/v", "Kiri", "/t", "REG_SZ", "/d", &val, "/f"];
        assert_eq!(add[5], "REG_SZ");
        assert_eq!(add[7], r#""C:\Users\me\AppData\Local\Kiri\kiri-win.exe" --background"#);
        let parse = |ok: bool, stdout: &str, name: &str| {
            ok && stdout.lines().any(|l| {
                let mut parts = l.split_whitespace();
                parts.next().is_some_and(|n| n.eq_ignore_ascii_case(name))
                    && parts.next().is_some_and(|t| t.eq_ignore_ascii_case("REG_SZ"))
            })
        };
        let out = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    Kiri    REG_SZ    \"C:\\Users\\me\\AppData\\Local\\Kiri\\kiri-win.exe\" --background\r\n\r\n";
        assert!(parse(true, out, "Kiri"));
        assert!(!parse(false, out, "Kiri"));
        assert!(!parse(true, "", "Kiri"));
    }

    #[test]
    fn lists_installed_fonts() {
        let all = super::window::font_families(false);
        let mono = super::window::font_families(true);
        // Fonts every Mac has; on Linux, whatever fontconfig lists.
        if cfg!(target_os = "macos") {
            assert!(all.iter().any(|f| f == "Helvetica Neue"), "{all:?}");
            assert!(mono.iter().any(|f| f == "Menlo"), "{mono:?}");
            assert!(!mono.iter().any(|f| f == "Helvetica Neue"));
        } else {
            assert!(!all.is_empty() && !mono.is_empty() && mono.len() < all.len(), "{all:?} {mono:?}");
        }
        assert!(all.iter().chain(&mono).all(|f| !f.starts_with('.')));
        assert!(all.windows(2).all(|w| w[0].to_lowercase() < w[1].to_lowercase()));
    }

    #[test]
    fn fonts_are_listed_once() {
        let first = super::fonts_event();
        let t = std::time::Instant::now();
        let again = super::fonts_event();
        assert!(std::ptr::eq(first, again) && t.elapsed() < std::time::Duration::from_millis(5));
        let v: serde_json::Value = serde_json::from_str(first).unwrap();
        assert_eq!(v["type"], "fonts");
        assert!(v["families"].as_array().is_some_and(|a| !a.is_empty()) && v["mono"].is_array());
    }

    /// Run with `--ignored --nocapture` to see how long listing takes; Settings
    /// asks once, off the main thread, and the page keeps the answer.
    #[test]
    #[ignore]
    fn font_listing_time() {
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let all = super::window::font_families(false);
            let a = t.elapsed();
            let t = std::time::Instant::now();
            let mono = super::window::font_families(true);
            eprintln!("font_families: {} in {a:?}, mono {} in {:?}", all.len(), mono.len(), t.elapsed());
        }
    }

    #[test]
    fn catalog_is_sorted_for_binary_search() {
        assert!(super::brands::IMAGES.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(super::brands::BRANDS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn fresh_page_ready_on_containers_does_not_query_builds() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static BUILDS_QUERIES: AtomicUsize = AtomicUsize::new(0);
        fn count_builds() {
            BUILDS_QUERIES.fetch_add(1, Ordering::AcqRel);
        }
        fn noop_ready(_: &super::Sender<super::Cmd>, _: bool) {}

        BUILDS_QUERIES.store(0, Ordering::Release);
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut emitted = Vec::new();

        super::page_gone();
        super::handle_with(
            r#"{"cmd":"ready"}"#,
            &tx,
            false,
            Some("containers"),
            |ev| emitted.push(ev),
            count_builds,
            noop_ready,
        );
        assert_eq!(emitted, vec![r#"{"type":"view","view":"containers"}"#]);
        assert_eq!(BUILDS_QUERIES.load(Ordering::Acquire), 0);
        assert!(!super::BUILDS.is_busy());

        // Default view (None -> page starts on Containers) also runs no builds query.
        emitted.clear();
        super::handle_with(
            r#"{"cmd":"ready"}"#,
            &tx,
            false,
            None,
            |ev| emitted.push(ev),
            count_builds,
            noop_ready,
        );
        assert!(emitted.is_empty());
        assert_eq!(BUILDS_QUERIES.load(Ordering::Acquire), 0);
        assert!(!super::BUILDS.is_busy());

        // Explicit "builds" request through the same handler still triggers it.
        super::handle_with(
            r#"{"cmd":"builds"}"#,
            &tx,
            false,
            Some("containers"),
            |ev| emitted.push(ev),
            count_builds,
            noop_ready,
        );
        assert_eq!(BUILDS_QUERIES.load(Ordering::Acquire), 1);
    }
}

/// A command from the page. `autostart` and `view` are the window's: the
/// page's "ready" acts on them.
fn handle(text: &str, tx: &Sender<Cmd>, autostart: bool, view: Option<&str>) {
    handle_with(text, tx, autostart, view, emit, spawn_builds, ready_background);
}

fn ready_background(tx: &Sender<Cmd>, autostart: bool) {
    // Listing the fonts takes a second or two the first time: done
    // now, off the main thread, so Settings has them at once.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(3));
        fonts_event();
    });
    emit(serde_json::json!({"type": "prefs", "prefs": prefs()}).to_string());
    // KIRI_STAR_PROMPT (star.rs) asks for a star now, asked before or not (for testing).
    if let Some(hook) = crate::star::hook() {
        std::thread::spawn(move || {
            if crate::star::claim_check() {
                emit_opt(crate::star::ask_event(None, Some(hook), &star_unsaved));
            }
        });
    }
    ask_language();
    // The first time the app opens: ask, once, whether to use *.kiri.local (the Mac only, so far).
    if cfg!(target_os = "macos") && !crate::flavor::dev() && !crate::daemon::dns::installed() && prefs()["domainsAsked"] != true {
        set_pref("domainsAsked", true.into());
        emit(r#"{"type":"welcome"}"#.to_owned());
    }
    std::thread::spawn(storage_status);
    // A crash since the window last opened, for the page to
    // offer a report; crash files go if the person allowed it.
    std::thread::spawn(|| {
        if let Some(crash) = diag::report::last_crash() {
            emit(crash.to_string());
        }
    });
    diag::report::spawn_crash_sender(Duration::from_secs(5), None);
    // A newer release, checked when the window opens and every 6
    // hours after (recheck.rs), quietly; one already downloaded; an
    // engine still on an older build.
    std::thread::spawn(|| update_check(false));
    recheck::start(|| {
        feed_check(false);
        forge_check_bg(false);
    });
    // Another engine is here and nobody has chosen: ask once which
    // builder docker build uses (after the welcome, if that shows).
    std::thread::spawn(|| {
        if let Some(engine) = crate::buildwith::ask() {
            emit(serde_json::json!({"type": "buildask", "engine": engine}).to_string());
        }
        emit(crate::buildwith::event());
    });
    // Subprocess and socket probes run off the main UI thread so the
    // window stays responsive from its first frame.
    let tx = tx.clone();
    let _ = std::thread::Builder::new().name("kiri-ready".into()).spawn(move || {
        // Kiri Lite: fetch the docker CLI, Compose and buildx the
        // first time, unless this Mac already has a docker CLI.
        if crate::tools::lite() && !crate::tools::installed() && !other_docker_cli() {
            setup_tools();
        }
        emit(domains_event());
        emit_docker_state();
        // Linux: Kiri checks it can run containers for this account
        // first; until it can, the page shows the setup checklist and
        // nothing starts (its Open Kiri sends "onbopen").
        #[cfg(target_os = "linux")]
        {
            let checks = linux::onboarding::checks();
            if linux::onboarding::needed(&checks) {
                emit(checks.to_string());
                return;
            }
        }
        // The Mac: the first launch's steps that failed wait in the same
        // checklist, over a window that works (the engine starts anyway).
        #[cfg(target_os = "macos")]
        {
            let checks = macsetup::checks();
            if macsetup::needed(&checks) {
                emit(checks.to_string());
            }
        }
        let _ = tx.send(Cmd::Refresh);
        // Opening the window reaches the engine (starting its service if it
        // isn't running) but doesn't wake it: asleep, it reads Ready, and the
        // next docker command or action wakes it. One someone stopped waits
        // for Start, unless quitting stopped it (stopOnQuit).
        if (autostart || cfg!(target_os = "macos") || stop_on_quit()) && (!engine_stopped() || stop_on_quit()) {
            let _ = tx.send(Cmd::Connect);
        }
    });
}

fn handle_with(
    text: &str,
    tx: &Sender<Cmd>,
    autostart: bool,
    view: Option<&str>,
    mut emit_ev: impl FnMut(String),
    spawn_builds_fn: fn(),
    ready_bg: fn(&Sender<Cmd>, bool),
) {
    let msg = match serde_json::from_str::<PageCmd>(text) {
        Ok(m) => m,
        // Said, not dropped quietly: a command the page sent wrong did nothing.
        Err(e) => return diag::warn!("page command not understood", error = e),
    };
    let _ = match msg.cmd.as_str() {
        "start" => tx.send(Cmd::Start),
        "stop" => tx.send(Cmd::Stop),
        "refresh" => tx.send(Cmd::Refresh),
        "pull" => {
            asked_to_pull(&msg.name);
            tx.send(Cmd::Pull(msg.name))
        }
        // Cancel on a pull's row.
        "cancelpull" => {
            cancel_pull(&msg.name);
            Ok(())
        }
        // Pull image's suggestions, from Docker Hub through a cache.
        "hubsearch" => {
            hub::ask(hub::Kind::Search, msg.name, emit);
            Ok(())
        }
        "hubtags" => {
            hub::ask(hub::Kind::Tags, msg.name, emit);
            Ok(())
        }
        "rmi" => {
            let with = msg.value.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
            tx.send(Cmd::RemoveImage(msg.name, with))
        }
        "run" => {
            let env = msg.value.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
            tx.send(Cmd::Run(msg.name, env))
        }
        "container" => tx.send(Cmd::Container { action: msg.action, id: msg.id }),
        "rmvol" => tx.send(Cmd::RemoveVolume(msg.name)),
        "rmnet" => tx.send(Cmd::RemoveNetwork(msg.id)),
        "ports" => tx.send(Cmd::Ports { id: msg.id, ports: msg.ports }),
        // A container's page: what it listens on, when it publishes nothing.
        "listening" => {
            std::thread::spawn(move || {
                if let Some(ports) = listening(&msg.id) {
                    emit(listening_event(&msg.id, "", &ports, false));
                }
            });
            Ok(())
        }
        "env" => {
            let env = msg.value.as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
            tx.send(Cmd::Env { id: msg.id, env })
        }
        // Settings: font lists, read off the main thread so the window keeps drawing.
        "fonts" => {
            std::thread::spawn(|| emit(fonts_event().to_owned()));
            Ok(())
        }
        // About's Check now.
        "updatecheck" => {
            std::thread::spawn(|| update_check(true));
            Ok(())
        }
        // The update card and the status bar's update chip.
        "updatedownload" => {
            update_download();
            Ok(())
        }
        "updatecancel" => {
            UPDATE_CANCEL.store(true, Ordering::Relaxed);
            Ok(())
        }
        "updaterestart" => {
            if let Err(e) = std::thread::Builder::new().name("kiri-update-restart".into()).spawn(update_restart) {
                emit(serde_json::json!({"type": "updateerror", "error": format!("could not start the update restart: {e}")}).to_string());
            }
            Ok(())
        }
        // What's new: the feed names the page; notes_url_ok says which open.
        "updatenotes" => {
            if notes_url_ok(&msg.name) {
                open(&msg.name);
            }
            Ok(())
        }
        "restartengine" => {
            std::thread::spawn(restart_engine_now);
            Ok(())
        }
        "setpref" => {
            if msg.name == "theme" {
                window::set_appearance(msg.value.as_str().unwrap_or("system"));
            }
            let start_login = (msg.name == "startAtLogin").then(|| msg.value.as_bool()).flatten();
            set_pref(&msg.name, msg.value);
            if let Some(on) = start_login {
                std::thread::spawn(move || {
                    if let Err(e) = setup::set_start_at_login(on) {
                        diag::warn!("could not change start at sign-in", on = on, error = e);
                        set_pref("startAtLogin", (!on).into());
                        emit(notice("error", &e.to_string()));
                        emit(serde_json::json!({"type": "prefs", "prefs": prefs()}).to_string());
                    }
                });
            }
            Ok(())
        }
        // A language the page doesn't carry yet (it opens with one): its words,
        // which the page adds and shows if it's the one picked.
        "langwords" => {
            if let Some(js) = lang::words_js(&msg.name) {
                window::eval(js);
            }
            Ok(())
        }
        "about" => tx.send(Cmd::About),
        "domains" => tx.send(Cmd::Domains(msg.value.as_bool().unwrap_or(false))),
        // Settings → Domains → HTTPS: macOS asks for the password.
        "https" => {
            let on = msg.value.as_bool().unwrap_or(false);
            std::thread::spawn(move || {
                let result = if on { crate::daemon::tls::trust() } else { crate::daemon::tls::untrust() };
                match result {
                    Ok(()) if on => emit(notice("ok", &tr("Kiri's certificate is trusted: containers open over HTTPS"))),
                    Ok(()) => emit(notice("ok", &tr("Kiri's certificate is no longer trusted"))),
                    Err(e) if e.to_string().contains("canceled") || e.to_string().contains("cancelled") => {}
                    Err(e) => emit(notice("error", &trf("Could not change the certificate's trust: {error}", &[("error", &e)]))),
                }
                emit(domains_event());
            });
            Ok(())
        }
        // The USB view: the computer's devices, and which are in Kiri.
        "usb" => {
            std::thread::spawn(|| emit(usb_words(crate::usb::ui_list()).to_string()));
            Ok(())
        }
        // Attach asks for the password the first time (the USB helper).
        "usbattach" | "usbdetach" => {
            let (attach, key) = (msg.cmd == "usbattach", msg.name);
            std::thread::spawn(move || {
                let r = if attach { crate::usb::ui_attach(&key) } else { crate::usb::ui_detach(&key) };
                match r {
                    Ok(text) => emit(serde_json::json!({"type": "usbdone", "key": key, "text": usb_text(&text)}).to_string()),
                    Err(e) if e.to_string().contains("canceled") || e.to_string().contains("cancelled") => emit(serde_json::json!({"type": "usbdone", "key": key}).to_string()),
                    Err(e) => emit(serde_json::json!({"type": "usbdone", "key": key, "error": e.to_string()}).to_string()),
                }
                emit(usb_words(crate::usb::ui_list()).to_string());
            });
            Ok(())
        }
        // The Builds view: BuildKit's history, read only while the view is open.
        "builds" => {
            spawn_builds_fn();
            Ok(())
        }
        "build" => {
            let (source, builder, id) = (msg.source, msg.name, msg.id);
            std::thread::spawn(move || {
                emit(match crate::builds::detail_for(&source, &builder, &id) {
                    Ok(mut b) => {
                        b["type"] = "build".into();
                        b
                    }
                    Err(e) => serde_json::json!({"type": "build", "builder": builder, "source": source, "id": id, "error": {"message": e.to_string()}, "steps": [], "failed": true}),
                }.to_string())
            });
            Ok(())
        }
        "plugin" => {
            handle_plugin_cmd(msg.action, msg.id, msg.value);
            Ok(())
        }
        // Security: scan an image (name or ID) with Grype, or show its last scan.
        "scan" => {
            let name = msg.name;
            std::thread::spawn(move || {
                let mut last = (String::new(), 255u8);
                let mut on_progress = |phase: &str, pct: u8| {
                    if (phase, pct) != (last.0.as_str(), last.1) {
                        last = (phase.to_owned(), pct);
                        emit(serde_json::json!({"type": "scanprogress", "name": name, "phase": phase, "pct": pct}).to_string());
                    }
                };
                let r = crate::scan_cli::run_scan(&name, &mut on_progress);
                emit(match r {
                    Ok(res) => serde_json::json!({"type": "scanresult", "name": name, "result": res}),
                    Err(e) => serde_json::json!({"type": "scanresult", "name": name, "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        // An image's scan history, or one scan of it (`id` its time).
        "scanhistory" => {
            let name = msg.name;
            std::thread::spawn(move || {
                emit(match crate::scan::history(&name) {
                    Ok(h) => serde_json::json!({"type": "scanhistory", "name": name, "scans": h["scans"]}),
                    Err(e) => serde_json::json!({"type": "scanhistory", "name": name, "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        "scanopen" => {
            let (name, at) = (msg.name, msg.id.parse::<u64>().ok());
            std::thread::spawn(move || {
                emit(match crate::scan::open(&name, at) {
                    Ok(res) => serde_json::json!({"type": "scanresult", "name": name, "result": res}),
                    Err(e) => serde_json::json!({"type": "scanresult", "name": name, "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        "savesbom" => {
            let (name, at, path) = (msg.name, msg.id.parse().unwrap_or(0), msg.path);
            std::thread::spawn(move || match crate::scan::save_sbom(&name, at, &path) {
                Ok(to) => {
                    emit(notice("ok", &trf("Saved the SBOM to Downloads as {file}", &[("file", &to.file_name().unwrap_or_default().to_string_lossy())])));
                    reveal(&to);
                }
                Err(e) => emit(notice("error", &trf("Could not save the SBOM: {error}", &[("error", &e)]))),
            });
            Ok(())
        }
        // Share: public links for a port or container, and the Share account.
        "shares" => {
            sharing::list();
            Ok(())
        }
        "share" => {
            sharing::open_cmd(msg.name, &msg.value);
            Ok(())
        }
        // A Kubernetes service or pod: value {ip, port, label, name?, auth?}.
        "k8sshare" => {
            sharing::open_k8s_cmd(msg.name, &msg.value);
            Ok(())
        }
        "sharelock" => {
            sharing::set_auth(msg.id.parse().unwrap_or(0), msg.value.as_str().map(str::to_owned));
            Ok(())
        }
        "shareusage" => {
            sharing::usage();
            Ok(())
        }
        // The account's live tunnels from every computer, and closing one this window didn't open.
        // What the window costs, for the status bar.
        "usage" => {
            std::thread::spawn(|| emit(usage::event()));
            Ok(())
        }
        "sharetraffic" => {
            sharing::traffic();
            Ok(())
        }
        "sharetunnels" => {
            sharing::tunnels();
            Ok(())
        }
        "sharestop" => {
            sharing::stop_tunnel(msg.name);
            Ok(())
        }
        "sharebrowse" => {
            sharing::browse_tunnel(&msg.name);
            Ok(())
        }
        "unshare" => {
            sharing::close(msg.id.parse().unwrap_or(0));
            Ok(())
        }
        "shareopen" => {
            sharing::browse(msg.id.parse().unwrap_or(0));
            Ok(())
        }
        "sharelogin" => {
            sharing::sign_in();
            Ok(())
        }
        "sharecancel" => {
            sharing::cancel_sign_in();
            Ok(())
        }
        "sharelogout" => {
            sharing::sign_out();
            Ok(())
        }
        // The account menu's SSO: which company a work email belongs to.
        "ssodiscover" => {
            sharing::discover(msg.value.as_str().unwrap_or_default().to_owned(), msg.id);
            Ok(())
        }
        // The built-in terminal: its shells, and its own clipboard and links.
        "term" => {
            match msg.name.as_str() {
                // A selection can be a whole screen of output.
                "copy" => {
                    if let Some(text) = msg.value.as_str().filter(|t| !t.is_empty() && t.len() <= termwire::COPY_MAX) {
                        window::copy(text);
                    }
                }
                "paste" => {
                    let id = msg.id;
                    window::paste(move |text| emit(termwire::paste(&id, &text)));
                }
                // A link in a shell's output: web pages only, never a file or an app's scheme.
                "link" => {
                    if let Some(url) = msg.value.as_str().filter(|u| termwire::web_link(u)) {
                        open(url);
                    }
                }
                action => term::handle(action, &msg.id, &msg.value, emit),
            }
            Ok(())
        }
        // The page can't write the clipboard itself; IDs and short text only.
        "copy" => {
            if !msg.name.is_empty() && msg.name.len() <= 4096 {
                window::copy(&msg.name);
            }
            Ok(())
        }
        "advisory" => {
            crate::scan::open_advisory(&msg.name);
            Ok(())
        }
        // Images → an image's layers.
        "imagelayers" => {
            let name = msg.name;
            std::thread::spawn(move || {
                emit(match crate::builds::image_layers(&name) {
                    Ok(mut l) => {
                        l["type"] = "imagelayers".into();
                        l
                    }
                    Err(e) => serde_json::json!({"type": "imagelayers", "name": name, "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        // Builds → Layers: the image a build made.
        "buildlayers" => {
            let (source, builder, id) = (msg.source, msg.name, msg.id);
            std::thread::spawn(move || {
                emit(match crate::builds::layers_for(&source, &builder, &id) {
                    Ok(mut l) => {
                        l["type"] = "buildlayers".into();
                        l
                    }
                    Err(e) => serde_json::json!({"type": "buildlayers", "builder": builder, "source": source, "id": id, "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        "rmbuild" => {
            let (source, builder, id) = (msg.source, msg.name, msg.id);
            std::thread::spawn(move || {
                if let Err(e) = crate::builds::remove_for(&source, &builder, &id) {
                    emit(notice("error", &trf("Couldn't remove the build: {error}", &[("error", &e)])));
                }
                spawn_builds_fn();
            });
            Ok(())
        }
        // Which engine plain `docker` uses: Kiri, or back to the one before.
        "usecontext" => {
            let name = msg.name;
            std::thread::spawn(move || {
                let result = setup::use_context(&name);
                emit_docker_state();
                emit(serde_json::json!({"type": "usedcontext", "name": name, "error": result.as_ref().err().map(|e| e.to_string())}).to_string());
            });
            Ok(())
        }
        // Settings → Network: Docker socket state and taking /var/run/docker.sock when free.
        "dockersock" => {
            std::thread::spawn(emit_docker_state);
            Ok(())
        }
        "takesocket" => tx.send(Cmd::TakeSocket),
        // Settings → Builds: clear Kiri's builder cache (`docker builder
        // prune --all`), which Images and Volumes don't list.
        "buildprune" => {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let e = match client::request("POST", "/build/prune?all=1", None) {
                    Ok(r) if r.ok() => serde_json::json!({"type": "buildpruned", "freed": r.json()["SpaceReclaimed"]}),
                    Ok(r) => serde_json::json!({"type": "buildpruned", "error": r.error()}),
                    Err(e) => serde_json::json!({"type": "buildpruned", "error": e.to_string()}),
                };
                emit(e.to_string());
                let _ = tx.send(Cmd::Refresh);
            });
            Ok(())
        }
        // Settings → Builds, and the first-run question: which builder
        // plain `docker build` uses. With a value, switches to it.
        "buildwith" => {
            let with = msg.value.as_str().and_then(crate::buildwith::With::parse);
            std::thread::spawn(move || {
                if let Some(with) = with {
                    match crate::buildwith::choose(with) {
                        // Kiri's builder made now if it wasn't yet; it takes the choice.
                        Ok(()) => setup::ensure_builder(),
                        Err(e) => emit(notice("error", &trf("Couldn't change which builder docker build uses: {error}", &[("error", &e)]))),
                    }
                }
                emit(crate::buildwith::event());
            });
            Ok(())
        }
        // Settings → Builds: Forge, Kiri's own build engine, for `kiri build`, on or off.
        "nativebuild" => {
            let set = msg.value.as_bool();
            std::thread::spawn(move || native_build(set));
            Ok(())
        }
        // Settings → Import, from OrbStack or Docker Desktop.
        "importsources" => {
            std::thread::spawn(|| emit(serde_json::json!({"type": "importsources", "sources": import::sources()}).to_string()));
            Ok(())
        }
        "inventory" => {
            let source = msg.name;
            std::thread::spawn(move || {
                let event = match import::inventory(&source) {
                    Ok(mut v) => {
                        v["type"] = "inventory".into();
                        v
                    }
                    Err(e) => serde_json::json!({"type": "inventory", "source": source, "error": e.to_string()}),
                };
                emit(event.to_string());
            });
            Ok(())
        }
        "import" => {
            let (source, picked, tx) = (msg.name, msg.value, tx.clone());
            std::thread::spawn(move || {
                let (mut done, mut failed) = (0, 0);
                for (kind, f) in [("images", import::image as fn(&str, &str) -> io::Result<()>), ("volumes", import::volume), ("containers", import::container)] {
                    for name in picked[kind].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
                        emit(serde_json::json!({"type": "importstep", "kind": kind, "name": name, "state": "running"}).to_string());
                        match f(&source, name) {
                            Ok(()) => {
                                done += 1;
                                emit(serde_json::json!({"type": "importstep", "kind": kind, "name": name, "state": "done"}).to_string());
                            }
                            Err(e) => {
                                failed += 1;
                                emit(serde_json::json!({"type": "importstep", "kind": kind, "name": name, "state": "error", "error": e.to_string()}).to_string());
                            }
                        }
                    }
                }
                emit(serde_json::json!({"type": "importdone", "done": done, "failed": failed}).to_string());
                let _ = tx.send(Cmd::Refresh);
            });
            Ok(())
        }
        // Settings → Network: the proxy.
        "proxy" => {
            std::thread::spawn(|| proxy(None));
            Ok(())
        }
        "setproxy" => {
            let body = msg.value;
            std::thread::spawn(move || proxy(Some(body)));
            Ok(())
        }
        // Settings → Registries: daemon.json's lists.
        "registryconfig" => {
            std::thread::spawn(|| registry_config(None));
            Ok(())
        }
        "setregistryconfig" => {
            let body = msg.value;
            std::thread::spawn(move || registry_config(Some(body)));
            Ok(())
        }
        // Settings → Domains: the routers' ports.
        "routerports" => {
            std::thread::spawn(|| router_ports(None));
            Ok(())
        }
        "setrouterports" => {
            let body = msg.value;
            std::thread::spawn(move || router_ports(Some(body)));
            Ok(())
        }
        // Settings → Storage: data directory location, validation, and moving.
        "storage" => {
            std::thread::spawn(storage_status);
            Ok(())
        }
        "volumesizes" => {
            spawn_volume_sizes();
            Ok(())
        }
        // Settings > Storage: what uses Kiri's space, without waking the VM.
        "diskusage" => {
            std::thread::spawn(disk_usage);
            Ok(())
        }
        "storagepick" => {
            window::pick_folder(&tr("Choose a storage folder"), |path| {
                if let Some(p) = path {
                    std::thread::spawn(move || storage_check(Some(p.to_string_lossy().into_owned()), false, false));
                }
            });
            Ok(())
        }
        "storagecheck" => {
            let path = (!msg.path.trim().is_empty()).then(|| msg.path.clone());
            let fresh = msg.value["fresh"] == true;
            let reset = msg.value["reset"] == true;
            std::thread::spawn(move || storage_check(path, fresh, reset));
            Ok(())
        }
        "storagemove" => {
            let path = (!msg.path.trim().is_empty()).then(|| msg.path.clone());
            let fresh = msg.value["fresh"] == true;
            let tx = tx.clone();
            std::thread::spawn(move || storage_move(path, fresh, tx));
            Ok(())
        }
        "storagereset" => {
            let tx = tx.clone();
            std::thread::spawn(move || storage_reset(tx));
            Ok(())
        }
        "storageretry" => {
            let tx = tx.clone();
            std::thread::spawn(move || storage_retry(tx));
            Ok(())
        }
        "storageremoveold" => {
            std::thread::spawn(storage_remove_old);
            Ok(())
        }
        "storagereclaim" => {
            let tx = tx.clone();
            std::thread::spawn(move || storage_reclaim(tx));
            Ok(())
        }
        "storageprune" => {
            let tx = tx.clone();
            std::thread::spawn(move || storage_prune(tx));
            Ok(())
        }
        // Settings → Builds: cache limit and idle timeout (/kiri/builder).
        "buildersettings" => {
            std::thread::spawn(|| builder_settings(None));
            Ok(())
        }
        "setbuildersettings" => {
            let body = msg.value;
            std::thread::spawn(move || builder_settings(Some(body)));
            Ok(())
        }
        "forgecheck" => {
            std::thread::spawn(forge_check);
            Ok(())
        }
        "forgeupdate" => {
            std::thread::spawn(forge_update);
            Ok(())
        }
        // Settings → Network: macOS outbound VM traffic (vm.json shared_nat).
        "vmnet" => {
            std::thread::spawn(|| vm_net(None));
            Ok(())
        }
        "setvmnet" => {
            let body = msg.value;
            std::thread::spawn(move || vm_net(Some(body)));
            Ok(())
        }
        // Settings → Appearance: macOS shell profile PATH (#556).
        "shellpath" => {
            std::thread::spawn(|| shell_path(None));
            Ok(())
        }
        "setshellpath" => {
            let body = msg.value;
            std::thread::spawn(move || shell_path(Some(body)));
            Ok(())
        }
        // Settings → About: Uninstall Kiri (macOS).
        "uninstall" => {
            std::thread::spawn(run_uninstall);
            Ok(())
        }
        // Settings → Resources.
        "resources" => {
            std::thread::spawn(|| resources(None));
            Ok(())
        }
        "setresources" => {
            let body = msg.value;
            std::thread::spawn(move || resources(Some(body)));
            Ok(())
        }
        "restartvm" => {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _op = diag::enter_op(diag::new_op("restartvm"));
                emit(state("stopping", None));
                let result = expect_ok(client::request("POST", "/kiri/sleep", None)).and_then(|()| {
                    emit(state("booting", None));
                    expect_ok(client::request("POST", "/kiri/wake", None))
                });
                emit(serde_json::json!({"type": "vmrestarted", "ok": result.is_ok()}).to_string());
                match result {
                    Ok(()) => emit(notice("ok", &tr("The Linux VM restarted with the new resources"))),
                    Err(e) => emit(notice("error", &trf("Could not restart the VM: {error}", &[("error", &e)]))),
                }
                resources(None);
                vm_net(None);
                let _ = tx.send(Cmd::Refresh);
            });
            Ok(())
        }
        // The Kubernetes section: Pods, Services, a pod's logs, Start.
        "k8s" => {
            k8s::handle(&msg.action, &msg.value);
            Ok(())
        }
        // A container's page.
        "inspect" => {
            detail::inspect(msg.id);
            Ok(())
        }
        "logs" => {
            detail::logs(msg.id);
            Ok(())
        }
        "toolsretry" => {
            setup_tools();
            Ok(())
        }
        "logsstop" => {
            detail::stop_logs();
            Ok(())
        }
        // Registries signed in to, signing in (checked by the engine
        // first) and out.
        "logins" | "login" | "logout" => {
            logins::handle(&msg.cmd, msg.name, &msg.value, emit, ensure_daemon);
            Ok(())
        }
        // Signing in through the registry's own page (Pull from's Sign in).
        "weblogin" | "webloginopen" | "webloginmfa" | "webloginsso" | "weblogincancel" | "awsprofiles" => {
            weblogin::handle(&msg.cmd, msg.name, &msg.value, emit, ensure_daemon, term::captured);
            Ok(())
        }
        // Compose: projects, a project's file, what Apply would do, Apply, logs.
        "composeprojects" | "composefile" | "composeplan" | "composeapply" | "composelogs" | "composeforget" | "composecancel" | "composerestore" | "composeaction" => {
            compose::handle(&msg.cmd, msg.name, &msg.value, compose_cli, compose_store, emit);
            Ok(())
        }
        // Open a compose file…: the system's own dialog, on the window's
        // thread; the path it gives stays here, the page gets the project.
        "composeopen" => {
            window::pick_compose_file(&tr("Open a compose file"), &[tr("Compose files"), tr("YAML files")], |path| compose::picked(path, compose_cli, compose_store, emit));
            Ok(())
        }
        // Before Run: what the image's start script won't start without.
        "needs" => {
            let image = msg.name;
            std::thread::spawn(move || emit(needs::event(&image)));
            Ok(())
        }
        // A container that stopped: its last lines, for why.
        "lastlogs" => {
            detail::last_logs(msg.id);
            Ok(())
        }
        "stats" => {
            detail::stats(msg.id);
            Ok(())
        }
        "statsstop" => {
            detail::stop_stats();
            Ok(())
        }
        "exec" => {
            detail::exec(msg.id, msg.path);
            Ok(())
        }
        "terminal" => {
            let name = msg.name;
            std::thread::spawn(move || {
                if let Err(e) = detail::terminal(&name) {
                    emit(notice("error", &trf("Could not open Terminal: {error}", &[("error", &e)])));
                }
            });
            Ok(())
        }
        "files" => {
            detail::files(msg.name, msg.path);
            Ok(())
        }
        "preview" => {
            detail::preview(msg.name, msg.path);
            Ok(())
        }
        "download" => {
            let (name, path) = (msg.name, msg.path);
            std::thread::spawn(move || match detail::download(&name, &path) {
                Ok(to) => {
                    emit(notice("ok", &trf("Saved to Downloads as {file}", &[("file", &to.file_name().unwrap_or_default().to_string_lossy())])));
                    reveal(&to);
                }
                Err(e) => emit(notice("error", &trf("Could not save the file: {error}", &[("error", &e)]))),
            });
            Ok(())
        }
        "reveal" => {
            let (name, path) = (msg.name, msg.path);
            std::thread::spawn(move || {
                if let Err(e) = detail::reveal(&name, &path) {
                    emit(notice("error", &e.to_string()));
                }
            });
            Ok(())
        }
        // The ask for a star (star.rs): "use" (the window opened or came
        // to the front) and "start" (a container started) count, and once
        // it is due gh is asked, off this thread; "star" stars with gh;
        // "dismiss" never asks again.
        "star" => {
            star(&msg.action);
            Ok(())
        }
        // Only Kiri's own pages and the containers' own addresses: a page
        // cannot open arbitrary URLs (weburl.rs, shared with Windows).
        "open" => {
            if crate::weburl::allowed(&msg.name) {
                open(&msg.name);
            }
            Ok(())
        }
        // The page covers the title bar, and WebKit ignores CSS drag
        // regions, so the page asks for the drag itself on mouse-down
        // over empty chrome. The message lands after the mouse-down:
        // if the button is already up (a quick click), AppKit's
        // current event is the mouse-up, and a drag started then waits
        // for a release that already happened, holding the window
        // until the next click.
        "drag" => {
            window::drag();
            Ok(())
        }
        // ⌘W when the built-in terminal doesn't have the focus.
        #[cfg(target_os = "macos")]
        "closewindow" => {
            window::close_window();
            Ok(())
        }
        "zoom" => {
            window::zoom();
            Ok(())
        }
        // Diagnostics, for the error Details and Settings → Diagnostics:
        // the log (`name` a part or "", `id` an op, `value`
        // {errors, n}), a report saved to the Desktop, or sent
        // (`value` {containers} adds the container list), the
        // recent crash files, one of them sent (`name`), and the
        // logs folder in Finder.
        "diaglogs" => {
            let (part, op) = (msg.name, msg.id);
            let (errors, n) = (msg.value["errors"] == true, msg.value["n"].as_u64().unwrap_or(200) as usize);
            std::thread::spawn(move || emit(diag::report::page_lines(&part, errors, &op, n).to_string()));
            Ok(())
        }
        "diagreport" => {
            let containers = msg.value["containers"] == true;
            std::thread::spawn(move || {
                let saved = diag::report::report_text(containers).and_then(|text| diag::report::save_report(&text, None));
                emit(match saved {
                    Ok(path) => {
                        diag::report::reveal(&path);
                        serde_json::json!({"type": "diagreport", "path": diag::redact::Redactor::home_only().apply(&path.display().to_string())})
                    }
                    Err(e) => serde_json::json!({"type": "diagreport", "error": e.to_string()}),
                }.to_string())
            });
            Ok(())
        }
        "diagsend" => {
            let containers = msg.value["containers"] == true;
            std::thread::spawn(move || {
                let _op = diag::enter_op(diag::new_op("diagsend"));
                let sent = diag::report::report_text(containers).and_then(|text| diag::report::send("report", diag::Part::Ui, std::time::SystemTime::now(), &text));
                emit(match sent {
                    Ok(id) => {
                        diag::info!("report sent", id = id);
                        serde_json::json!({"type": "diagsend", "id": id})
                    }
                    Err(e) => {
                        diag::warn!("report not sent", error = e);
                        serde_json::json!({"type": "diagsend", "error": e.to_string()})
                    }
                }.to_string())
            });
            Ok(())
        }
        "diagcrashes" => {
            std::thread::spawn(|| emit(diag::report::page_crashes(10).to_string()));
            Ok(())
        }
        "diagsendcrash" => {
            let name = msg.name;
            std::thread::spawn(move || {
                let _op = diag::enter_op(diag::new_op("diagsend"));
                emit(match diag::report::send_crash(&name) {
                    Ok(id) => serde_json::json!({"type": "diagsendcrash", "name": name, "id": id}),
                    Err(e) => {
                        diag::warn!("crash report not sent", file = name, error = e);
                        serde_json::json!({"type": "diagsendcrash", "name": name, "error": e.to_string()})
                    }
                }.to_string())
            });
            Ok(())
        }
        "diagfolder" => {
            if let Some(dir) = diag::logs_dir() {
                let _ = std::fs::create_dir_all(&dir);
                open(&dir);
            }
            Ok(())
        }
        // The page is loaded, so events sent from now on will land.
        "ready" => {
            if let Some(v) = view {
                let mut ev = String::from(r#"{"type":"view","view":"#);
                json_str(&mut ev, v);
                ev.push('}');
                emit_ev(ev);
            }
            ready_bg(tx, autostart);
            Ok(())
        }
        // The Linux setup checklist: check again, fix one or "all", open the
        // window once it's ready, or sign in again for the group to apply.
        #[cfg(target_os = "linux")]
        "onbcheck" => {
            std::thread::spawn(|| emit(linux::onboarding::checks().to_string()));
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "onbfix" => {
            let what = msg.name;
            std::thread::spawn(move || {
                let result = linux::onboarding::fix(&what);
                let mut checks = linux::onboarding::checks();
                if let Err(e) = result {
                    diag::warn!("action failed", action = "onboarding fix", target = what, error = e);
                    checks["error"] = e.to_string().into();
                }
                emit(checks.to_string());
            });
            Ok(())
        }
        // The checklist's Skip (and taking it back) for docker and builds.
        #[cfg(target_os = "linux")]
        "onbskip" => {
            let undo = msg.value.as_bool() == Some(false);
            set_pref("setupSkip", linux::onboarding::skip(&msg.name, undo));
            emit(linux::onboarding::checks().to_string());
            Ok(())
        }
        // The Mac's checklist: Try again for one step, Skip for an optional
        // one; Open Kiri only closes it, the engine is already reached.
        #[cfg(target_os = "macos")]
        "onbcheck" => {
            emit(macsetup::checks().to_string());
            Ok(())
        }
        #[cfg(target_os = "macos")]
        "onbfix" => {
            let what = msg.name;
            std::thread::spawn(move || {
                // Fix all: every step still undone, in order.
                let steps: Vec<String> = if what == "all" { crate::setup::undone().into_iter().map(|(s, _)| s.to_owned()).collect() } else { vec![what.clone()] };
                // Every step is tried, even after one fails (not try_fold).
                #[allow(clippy::manual_try_fold)]
                let result = steps.iter().map(|s| crate::setup::retry(s)).fold(Ok(()), |acc, r| acc.and(r));
                let mut checks = macsetup::checks();
                if let Err(e) = result {
                    diag::warn!("action failed", action = "setup step", target = what, error = e);
                    checks["error"] = e.to_string().into();
                }
                emit(checks.to_string());
            });
            Ok(())
        }
        #[cfg(target_os = "macos")]
        "onbskip" => {
            macsetup::skip(&msg.name, msg.value.as_bool() == Some(false));
            emit(macsetup::checks().to_string());
            Ok(())
        }
        #[cfg(target_os = "macos")]
        "onbopen" => tx.send(Cmd::Refresh),
        #[cfg(target_os = "linux")]
        "onbopen" => {
            let _ = tx.send(Cmd::Refresh);
            tx.send(Cmd::Connect)
        }
        #[cfg(target_os = "linux")]
        "onblogout" | "onbrestart" => {
            let result = if msg.cmd == "onblogout" { linux::onboarding::log_out() } else { linux::onboarding::restart() };
            if let Err(e) = result {
                emit(notice("error", &e.to_string()));
            }
            Ok(())
        }
        _ => Ok(()),
    };
}

#[cfg(test)]
mod event_filter_tests {
    #[test]
    fn skips_exec_lifecycle_events_and_keeps_state_events() {
        for exec_action in ["exec_create", "exec_start", "exec_die", "exec_detach", "exec_create: sh -c ls"] {
            assert!(!super::event_changes_state(&serde_json::json!({"Type": "container", "Action": exec_action})));
        }
        for state_action in ["create", "start", "die", "stop", "pause", "unpause", "destroy", "pull", "delete"] {
            assert!(super::event_changes_state(&serde_json::json!({"Type": "container", "Action": state_action})));
        }
    }
}

#[cfg(test)]
mod update_guard_tests {
    use super::update;

    #[test]
    fn rc_and_dev_versions_are_test_builds_and_order_cleanly() {
        assert!(update::is_test_build("0.3.1-rc.1028"));
        assert!(update::is_test_build("0.1.8-dev.42"));
        assert!(update::is_test_build("0.0.1-rc.0"));
        assert!(!update::is_test_build("0.3.0"));
        assert!(!update::is_test_build("0.3.1"));
        assert!(!update::is_test_build("0.0.0"));
        assert!(update::newer("0.3.1-rc.1028", "0.3.0"));
        assert!(update::newer("0.3.1", "0.3.1-rc.1028"));
    }
}

/// What's new's Read more: the feed names the page, so only a runkiri.com
/// page, one of Kiri's releases on GitHub or Kiri Forge's repository there is
/// opened.
fn notes_url_ok(url: &str) -> bool {
    const FORGE: &str = "https://github.com/libracoder/kiri-forge";
    url == FORGE
        || ["https://runkiri.com/", "https://github.com/libracoder/kiri/releases/", "https://github.com/libracoder/kiri-forge/"]
            .iter()
            .any(|p| url.strip_prefix(p).is_some_and(|rest| !rest.contains("..") && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~/#".contains(&b))))
}

#[cfg(test)]
mod notes_url_tests {
    use super::notes_url_ok;

    #[test]
    fn only_runkiri_and_kiri_releases_open() {
        assert!(notes_url_ok("https://runkiri.com/blog/kiri-0-3-0/"));
        assert!(notes_url_ok("https://github.com/libracoder/kiri/releases/tag/v0.3.0"));
        assert!(notes_url_ok("https://github.com/libracoder/kiri-forge"));
        assert!(notes_url_ok("https://github.com/libracoder/kiri-forge/releases"));
        for bad in [
            "https://github.com/other/repo",
            "https://github.com/libracoder/kiri/issues/1",
            "https://github.com/libracoder/kiri-forge-other",
            "https://github.com/libracoder/kiri/releases/../../../other/repo",
            "https://runkiri.com/../x",
            "https://github.com/libracoder/kiri-forge/x?y",
            "https://github.com.evil.example/libracoder/kiri/releases/",
            "http://github.com/libracoder/kiri/releases/x",
            "https://github.com/libracoder/kiri/releases/x?y",
            "https://runkiri.com/@x",
        ] {
            assert!(!notes_url_ok(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod webview_reload_tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::time::{Duration, SystemTime};

    use super::{MAX_QUEUED, ReloadGuard, begin_terminated_reload, queue_or_pass};

    #[test]
    fn reload_guard_allows_three_reloads_per_window_and_recovers_after_expiry() {
        let mut guard = ReloadGuard::new();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        assert!(guard.allow_at(t0));
        assert!(guard.allow_at(t0 + Duration::from_secs(10)));
        assert!(guard.allow_at(t0 + Duration::from_secs(20)));
        // Fourth termination within the 60 s window stops the crash loop.
        assert!(!guard.allow_at(t0 + Duration::from_secs(59)));

        // Exactly at +60 s the first entry has expired, freeing one slot.
        assert!(guard.allow_at(t0 + ReloadGuard::WINDOW));
        assert!(!guard.allow_at(t0 + Duration::from_secs(61)));

        // Hours later (e.g. overnight wake kills), all prior entries have expired.
        let morning = t0 + Duration::from_secs(14 * 3600);
        assert!(guard.allow_at(morning));
        assert!(guard.allow_at(morning + Duration::from_secs(1)));
        assert!(guard.allow_at(morning + Duration::from_secs(2)));
        assert!(!guard.allow_at(morning + Duration::from_secs(3)));
    }

    #[test]
    fn reload_guard_recovers_if_clock_moves_backwards_and_resets_cleanly() {
        let mut guard = ReloadGuard::new();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        assert!(guard.allow_at(t0));
        assert!(guard.allow_at(t0 + Duration::from_secs(1)));
        assert!(guard.allow_at(t0 + Duration::from_secs(2)));
        assert!(!guard.allow_at(t0 + Duration::from_secs(3)));

        // Clock stepping backwards evicts ahead-of-now entries rather than wedging.
        let earlier = t0 - Duration::from_secs(120);
        assert!(guard.allow_at(earlier));

        guard.reset();
        assert!(guard.allow_at(earlier));
        assert!(guard.allow_at(earlier));
        assert!(guard.allow_at(earlier));
        assert!(!guard.allow_at(earlier));
    }

    #[test]
    fn begin_terminated_reload_manages_queue_and_needs_reload_across_cap() {
        let mut guard = ReloadGuard::new();
        let mut queued: Option<VecDeque<String>> = None;
        let needs_reload = Cell::new(false);

        for _ in 0..3 {
            assert!(begin_terminated_reload(&mut guard, &mut queued, &needs_reload));
            assert!(queued.is_some());
            assert!(!needs_reload.get());
        }

        // Simulate scripts buffered before the fourth crash trips the guard.
        assert!(queue_or_pass(&mut queued, "kiri.on({})".into()).is_none());
        assert!(!begin_terminated_reload(&mut guard, &mut queued, &needs_reload));
        assert!(queued.is_none());
        assert!(needs_reload.get());
        assert_eq!(queue_or_pass(&mut queued, "kiri.on(1)".into()).as_deref(), Some("kiri.on(1)"));
    }

    #[test]
    fn queue_or_pass_bounds_buffered_scripts_while_reloading() {
        let mut queued = Some(VecDeque::new());
        for i in 0..(MAX_QUEUED + 5) {
            assert!(queue_or_pass(&mut queued, format!("s{i}")).is_none());
        }
        let q = queued.unwrap();
        assert_eq!(q.len(), MAX_QUEUED);
        assert_eq!(q.front().map(String::as_str), Some("s5"));
        assert_eq!(q.back().map(String::as_str), Some("s68"));
    }
}
