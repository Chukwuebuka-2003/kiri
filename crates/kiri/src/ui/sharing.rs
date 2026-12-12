//! Share in the window: public links the app holds open while it runs, and
//! the Share account. The tunnels are `crate::share`'s, the same library as
//! `kiri share`; this keeps their handles and turns their events into page
//! events (`{"type":"share", "id", ...}`).
//!
//! The Windows window (crates/kiri-win) includes this file as its own
//! `sharing` module: it needs only `super::{emit, notice}`,
//! `crate::client` (the engine's API) and `crate::share`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use serde_json::{Value, json};

use super::emit;
use crate::share;

/// One link: what it forwards to, its traffic, and its tunnel while open.
struct Link {
    /// What was shared, as the page named it: a container's name, or a port.
    source: String,
    target: String,
    name: Option<String>,
    url: Option<String>,
    state: &'static str,
    protected: bool,
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
    handle: Option<share::Handle>,
    auth: Option<share::ShareAuthHandle>,
    /// Auth update received while `share::start` was still initialising.
    pending_auth: Option<Option<share::ShareAuth>>,
    /// A Kubernetes share's loopback port from the engine, closed with it.
    forward: Option<u16>,
}

static LINKS: Mutex<Option<HashMap<u64, Link>>> = Mutex::new(None);
static NEXT: AtomicU64 = AtomicU64::new(1);
/// A GitHub sign-in is waiting for its code to be entered.
static SIGNING_IN: AtomicBool = AtomicBool::new(false);
/// Everything served since the app opened, links closed since included:
/// requests, bytes in (visitors → here) and bytes out (here → visitors).
static SERVED: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

fn with_links<R>(f: impl FnOnce(&mut HashMap<u64, Link>) -> R) -> R {
    f(LINKS.lock().unwrap().get_or_insert_with(HashMap::new))
}

/// A short name for this sign-in, to show and quote: a hash of the token, so
/// it says which session without giving the token away.
fn session_id(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(token.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("ks_{hex}")
}

fn account() -> Value {
    match share::load() {
        Ok(c) => json!({"type": "shareaccount", "signedIn": c.token.is_some(), "login": c.login, "server": c.server, "session": c.token.as_deref().map(session_id)}),
        Err(e) => json!({"type": "shareaccount", "signedIn": false, "error": e.to_string()}),
    }
}

fn link_json(id: u64, l: &Link) -> Value {
    json!({"id": id, "source": l.source, "target": l.target, "name": l.name, "url": l.url, "state": l.state, "protected": l.protected, "requests": l.requests, "in": l.bytes_in, "out": l.bytes_out})
}

/// Everything the Share view shows: the account and the open links.
pub fn list() {
    emit(account().to_string());
    let links: Vec<Value> = with_links(|m| {
        let mut v: Vec<_> = m.iter().map(|(&id, l)| link_json(id, l)).collect();
        v.sort_by_key(|x| x["id"].as_u64());
        v
    });
    let [r, i, o] = &SERVED;
    let served = json!({"requests": r.load(Ordering::Relaxed), "in": i.load(Ordering::Relaxed), "out": o.load(Ordering::Relaxed)});
    emit(json!({"type": "shares", "shares": links, "served": served}).to_string());
}

/// The account's plan and what it has used this month, from the edge.
pub fn usage() {
    share::spawn(|| {
        let v = match share::whoami() {
            Ok(w) => usage_event(&w),
            Err(e) => json!({"type": "shareusage", "error": e.to_string()}),
        };
        emit(v.to_string());
    });
}

/// The edge's whoami as the page's `shareusage`, each field its type: the
/// counts whole numbers (null when absent or not one, as for no cap or no
/// tunnel limit), the login text and the warning a flag. The page puts
/// these into its HTML, so nothing else the answer holds may get there.
fn usage_event(w: &Value) -> Value {
    // A count: a whole number, or a number written with a fraction or an
    // exponent (`1e12`), never text; past u64 it is as good as no limit.
    let n = |v: &Value| v.as_u64().or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= 0.0 && *f < 1.8e19).map(|f| f as u64));
    json!({
        "type": "shareusage", "login": w["login"].as_str(), "used": n(&w["usage"]["used"]).unwrap_or(0), "cap": n(&w["usage"]["cap"]),
        "tunnels": n(&w["limits"]["tunnels"]), "rate": n(&w["limits"]["rate"]), "warning": w["limits"]["warning"].as_bool().unwrap_or(false),
    })
}

fn event(id: u64, ev: share::Event) -> Value {
    use share::Event::*;
    let mut v = match ev {
        Connecting { server } => json!({"state": "connecting", "server": server}),
        Live { url, rate, remaining, warning, domains } => json!({"state": "live", "url": url, "rate": rate, "remaining": remaining, "warning": warning, "domains": domains}),
        Request(r) => json!({"request": {
            "method": r.method, "path": r.path, "status": r.status, "ms": r.ms, "in": r.bytes_in, "out": r.bytes_out,
            "at": r.at.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
        }}),
        Notice(text) => json!({"notice": text}),
        Reconnecting { reason, delay } => json!({"state": "reconnecting", "reason": reason, "delay_ms": delay.as_millis() as u64}),
        Ended { reason, error } => json!({"state": "ended", "reason": reason, "error": error}),
    };
    v["type"] = "share".into();
    v["id"] = id.into();
    v
}

fn parse_open_value(v: &Value) -> (String, Option<String>) {
    match v {
        Value::String(s) => (s.clone(), None),
        Value::Object(m) => {
            let name = m.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
            let auth = m.get("auth").and_then(Value::as_str).map(str::to_owned);
            (name, auth)
        }
        _ => (String::new(), None),
    }
}

/// Opens a link from a `"share"` page command (`value` is either a subdomain
/// string or `{"name": ..., "auth": ...}`).
pub fn open_cmd(target: String, value: &Value) {
    let (name, auth) = parse_open_value(value);
    open(target, name, auth, open_port(value));
}

/// The host port to share a container on, from `{"port": 18091}`: one it
/// publishes, chosen in the Share picker. None: its first.
fn open_port(v: &Value) -> Option<u16> {
    v.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0)
}

/// Opens a link to `target` (a port, `host:port` or a container name, on
/// `port` when it publishes more than one), optionally asking for `name` as
/// the first label of its hostname and `auth` for HTTP Basic Auth enforcement.
pub fn open(target: String, name: String, auth: Option<String>, port: Option<u16>) {
    let source = target.trim().to_owned();
    start(source.clone(), name, auth, move || resolve(&source, port).map(|t| (t, None)));
}

/// A port, `host:port` or a container name, the container looked up
/// through this window's client of the engine.
fn resolve(arg: &str, port: Option<u16>) -> std::io::Result<share::Target> {
    share::resolve_port_via(arg, port, |name| {
        if !crate::client::alive() {
            return Err(std::io::Error::other(format!("`{name}` isn't a port, and Kiri isn't running to look up a container by that name")));
        }
        let r = crate::client::request("GET", &format!("/containers/{name}/json"), None)?;
        if r.status == 404 {
            return Ok(None);
        }
        if !r.ok() {
            return Err(std::io::Error::other(r.error()));
        }
        Ok(Some(r.json()))
    })
}

/// Opens a URL in the default browser.
fn browser(url: &str) {
    #[cfg(unix)]
    super::open(url);
    #[cfg(windows)]
    crate::app::open_url(url);
}

/// Opens a Kubernetes service or pod link from a `"k8sshare"` page command.
pub fn open_k8s_cmd(source: String, value: &Value) {
    let port = value["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    let auth = value.get("auth").and_then(Value::as_str).map(str::to_owned);
    open_k8s(
        source,
        value["ip"].as_str().unwrap_or_default().to_owned(),
        port,
        value["label"].as_str().unwrap_or_default().to_owned(),
        value["name"].as_str().unwrap_or_default().to_owned(),
        auth,
    );
}

/// Opens a link to a Kubernetes service or pod at `ip:port` in the cluster,
/// through a loopback port the engine forwards there. `source` is how the
/// page names it ("service default/web :80"); `label` the hostname's
/// suggested first label.
pub fn open_k8s(source: String, ip: String, port: u16, label: String, name: String, auth: Option<String>) {
    let shown = source.clone();
    start(source, name, auth, move || {
        let r = crate::client::request("POST", "/kiri/k8s/forward", Some(&json!({"ip": ip, "port": port})))?;
        if r.status == 404 {
            return Err(std::io::Error::other("this Kiri engine can't reach Kubernetes services yet; restart Kiri"));
        }
        if !r.ok() {
            return Err(std::io::Error::other(r.error()));
        }
        let mac = r.json()["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| std::io::Error::other("the engine gave no port"))?;
        Ok((share::Target { addr: format!("127.0.0.1:{mac}"), label, display: shown }, Some(mac)))
    });
}

/// Updates Basic Auth protection on a live share without storing or returning
/// the raw secret.
pub fn set_auth(id: u64, auth: Option<String>) {
    if id == 0 {
        return;
    }
    let parsed = match auth {
        Some(raw) => match share::ShareAuth::parse(&raw) {
            Ok(a) => Some(a),
            Err(e) => {
                emit(super::notice("error", &e.to_string()));
                return;
            }
        },
        None => None,
    };
    let protected = parsed.is_some();
    let action = with_links(|m| {
        let Some(l) = m.get_mut(&id) else {
            return None;
        };
        l.protected = protected;
        match l.auth.clone() {
            Some(handle) => Some(Some((handle, parsed))),
            None => {
                l.pending_auth = Some(parsed);
                Some(None)
            }
        }
    });
    if let Some(maybe_apply) = action {
        if let Some((handle, next)) = maybe_apply {
            handle.set(next);
        }
        emit(json!({"type": "share", "id": id, "protected": protected}).to_string());
    }
}

/// Closes the engine's forward for a Kubernetes share.
fn unforward(port: Option<u16>) {
    if let Some(p) = port {
        share::spawn(move || {
            let _ = crate::client::request("DELETE", &format!("/kiri/k8s/forward/{p}"), None);
        });
    }
}

fn start(source: String, name: String, auth: Option<String>, resolve: impl FnOnce() -> std::io::Result<(share::Target, Option<u16>)> + Send + 'static) {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let parsed_auth = match auth {
        Some(raw) => match share::ShareAuth::parse(&raw) {
            Ok(a) => Some(a),
            Err(e) => {
                emit(json!({"type": "share", "id": id, "source": source, "target": source, "state": "ended", "reason": e.to_string(), "error": true}).to_string());
                return;
            }
        },
        None => None,
    };
    let protected = parsed_auth.is_some();
    let name = Some(name.trim().to_owned()).filter(|n| !n.is_empty());
    share::spawn(move || {
        let (resolved, forward) = match resolve() {
            Ok(t) => t,
            Err(e) => return emit(json!({"type": "share", "id": id, "source": source, "target": source, "state": "ended", "reason": e.to_string(), "error": true}).to_string()),
        };
        let shown = resolved.display.clone();
        with_links(|m| m.insert(id, Link { source: source.clone(), target: shown.clone(), name: name.clone(), url: None, state: "connecting", protected, requests: 0, bytes_in: 0, bytes_out: 0, handle: None, auth: None, pending_auth: None, forward }));
        emit(json!({"type": "share", "id": id, "source": source, "target": shown, "name": name, "state": "connecting", "protected": protected}).to_string());
        let started = share::start(share::Options { target: resolved, name, app: true, auth: parsed_auth }, move |ev| {
            if let share::Event::Request(r) = &ev {
                for (n, add) in SERVED.iter().zip([1, r.bytes_in, r.bytes_out]) {
                    n.fetch_add(add, Ordering::Relaxed);
                }
                with_links(|m| {
                    if let Some(l) = m.get_mut(&id) {
                        l.requests += 1;
                        l.bytes_in += r.bytes_in;
                        l.bytes_out += r.bytes_out;
                    }
                });
            }
            let v = event(id, ev);
            with_links(|m| match v["state"].as_str() {
                Some("ended") => {
                    unforward(m.remove(&id).and_then(|l| l.forward));
                }
                Some(s) => {
                    if let Some(l) = m.get_mut(&id) {
                        l.state = match s {
                            "live" => "live",
                            "reconnecting" => "reconnecting",
                            _ => "connecting",
                        };
                        if let Some(u) = v["url"].as_str() {
                            l.url = Some(u.to_owned());
                        }
                    }
                }
                None => {}
            });
            emit(v.to_string());
        });
        match started {
            // Unless it already ended, keep the tunnel so Stop can close it.
            Ok(h) => {
                let auth_h = h.auth_handle();
                enum PostStart {
                    Attach(Option<(share::ShareAuthHandle, Option<share::ShareAuth>)>),
                    Stop(share::Handle),
                }
                let post = with_links(|m| match m.get_mut(&id) {
                    Some(l) => {
                        let apply = l.pending_auth.take().map(|next| (auth_h.clone(), next));
                        l.auth = Some(auth_h);
                        l.handle = Some(h);
                        PostStart::Attach(apply)
                    }
                    None => PostStart::Stop(h),
                });
                match post {
                    PostStart::Attach(Some((handle, next))) => handle.set(next),
                    PostStart::Attach(None) => {}
                    PostStart::Stop(h) => h.stop(),
                }
            }
            Err(e) => {
                unforward(with_links(|m| m.remove(&id)).and_then(|l| l.forward));
                emit(json!({"type": "share", "id": id, "state": "ended", "reason": e.to_string(), "error": true}).to_string());
            }
        }
    });
}

/// Closes a link; its last event is `ended`.
pub fn close(id: u64) {
    let handle = with_links(|m| m.get_mut(&id).and_then(|l| l.handle.take()));
    if let Some(h) = handle {
        share::spawn(move || h.stop());
    }
}

/// Kiri's Stop: every share this window opened closes, and so does every
/// `kiri share` on this computer (the account's tunnels with this machine's
/// id), so nothing stays public while Kiri is off.
pub fn close_all() {
    let handles: Vec<share::Handle> = with_links(|m| m.values_mut().filter_map(|l| l.handle.take()).collect());
    share::spawn(move || {
        for h in handles {
            h.stop();
        }
        let Ok(live) = share::tunnels() else { return };
        let device = share::load().map(|c| c.device).unwrap_or_default();
        let machine = share::machine_id(&device);
        for t in live.items.iter().filter(|t| (!t.machine.is_empty() && t.machine == machine) || (!t.device.is_empty() && t.device == device)) {
            if let Err(e) = share::close_tunnel(&t.name) {
                emit(super::notice("error", &super::trf("Couldn't stop {name}: {error}", &[("name", &t.name), ("error", &e)])));
            }
        }
        tunnels();
        list();
    });
}

/// Opens a link's public URL in the browser: only a URL the edge gave one of
/// this app's tunnels, never one the page names.
pub fn browse(id: u64) {
    if let Some(url) = with_links(|m| m.get(&id).and_then(|l| l.url.clone())).filter(|u| u.starts_with("https://")) {
        browser(&url);
    }
}

/// Polls of the account's tunnels: one at a time, and once more if asked
/// for while one was on its way, so a change just made shows.
static POLLING: AtomicBool = AtomicBool::new(false);
static AGAIN: AtomicBool = AtomicBool::new(false);
/// The last list's links by tunnel name, the only ones `browse_tunnel` opens.
static LISTED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Every live tunnel on the account, whichever computer runs it, as
/// `{"type":"sharetunnels", "items", "limit"}`. Each item says where it
/// runs (see [`tagged`]); the page colours it by that.
pub fn tunnels() {
    AGAIN.store(true, Ordering::SeqCst);
    if POLLING.swap(true, Ordering::SeqCst) {
        return;
    }
    share::spawn(|| {
        loop {
            AGAIN.store(false, Ordering::SeqCst);
            emit(tunnels_event(share::tunnels()).to_string());
            POLLING.store(false, Ordering::SeqCst);
            if !AGAIN.load(Ordering::SeqCst) || POLLING.swap(true, Ordering::SeqCst) {
                break;
            }
        }
    });
}

/// What each `kiri share` on this computer has served (share.rs's traffic
/// files): `{"type":"sharetraffic", "items": [{url, requests, in, out}]}`.
/// Local and cheap, so the page asks every couple of seconds on Share.
pub fn traffic() {
    let items: Vec<Value> = share::traffic().into_iter().map(|(url, [r, i, o])| json!({"url": url, "requests": r, "in": i, "out": o})).collect();
    emit(json!({"type": "sharetraffic", "items": items}).to_string());
}

fn tunnels_event(r: std::io::Result<share::LiveTunnels>) -> Value {
    match r {
        Ok(list) => {
            *LISTED.lock().unwrap() = list.items.iter().map(|t| (t.name.clone(), t.url.clone())).collect();
            let device = share::load().map(|c| c.device).unwrap_or_default();
            let machine = share::machine_id(&device);
            let own: Vec<String> = with_links(|m| m.values().filter_map(|l| l.url.clone()).collect());
            let items: Vec<Value> = list.items.iter().map(|t| tagged(t, &machine, &device, &own)).collect();
            json!({"type": "sharetunnels", "items": items, "limit": list.limit})
        }
        // An edge from before the list: the page shows its own shares only.
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => json!({"type": "sharetunnels", "unsupported": true}),
        Err(e) => json!({"type": "sharetunnels", "error": e.to_string()}),
    }
}

/// A tunnel as the page shows it. `mine`: one of this window's links.
/// `where`: `here` when it runs on this computer (the same machine id, or
/// the same device for clients older than machine ids), `external` when
/// another computer on the account runs it.
fn tagged(t: &share::LiveTunnel, machine: &str, device: &str, own: &[String]) -> Value {
    let mine = !t.url.is_empty() && own.contains(&t.url);
    let here = mine || (!t.machine.is_empty() && t.machine == machine) || (!t.device.is_empty() && t.device == device);
    json!({
        "name": t.name, "label": t.label, "url": t.url, "host": t.host, "kind": if t.kind == "app" { "app" } else { "cli" }, "program": program(t),
        "target": t.target, "started": t.started, "mine": mine, "where": if here { "here" } else { "external" },
    })
}

/// What opened a tunnel, to name it by: `kiri share`, or the app's name
/// without its version (`Kiri Dev`).
fn program(t: &share::LiveTunnel) -> String {
    if t.kind != "app" {
        return "kiri share".into();
    }
    match t.client.trim().rsplit_once(' ') {
        Some((name, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => name.to_owned(),
        _ if t.client.trim().is_empty() => "Kiri".into(),
        _ => t.client.trim().to_owned(),
    }
}

/// Opens the link of a tunnel the edge listed: never one the page names.
pub fn browse_tunnel(name: &str) {
    let url = LISTED.lock().unwrap().iter().find(|(n, _)| n == name).map(|(_, u)| u.clone());
    if let Some(url) = url.filter(|u| u.starts_with("https://")) {
        browser(&url);
    }
}

/// Closes one of the account's tunnels that this window didn't open: a
/// `kiri share` on this computer, or one on another computer.
pub fn stop_tunnel(name: String) {
    share::spawn(move || {
        if let Err(e) = share::close_tunnel(&name) {
            emit(super::notice("error", &super::trf("Couldn't stop {name}: {error}", &[("name", &name), ("error", &e)])));
        }
        tunnels();
    });
}

/// GitHub's device flow: the page shows the code, the browser opens GitHub's
/// page for it, and this polls until the person approves.
pub fn sign_in() {
    if SIGNING_IN.swap(true, Ordering::SeqCst) {
        return;
    }
    share::spawn(|| {
        let result = (|| -> std::io::Result<String> {
            let code = share::login_start()?;
            emit(json!({"type": "sharelogin", "code": code.user_code, "uri": code.verification_uri}).to_string());
            if code.verification_uri.starts_with("https://github.com/") {
                browser(&code.verification_uri);
            }
            loop {
                if !SIGNING_IN.load(Ordering::SeqCst) {
                    return Err(std::io::Error::other("cancelled"));
                }
                match share::login_poll(&code)? {
                    share::LoginPoll::Done(login) => return Ok(login),
                    share::LoginPoll::Pending(wait) => std::thread::sleep(wait),
                }
            }
        })();
        SIGNING_IN.store(false, Ordering::SeqCst);
        match result {
            Ok(_) => emit(account().to_string()),
            Err(e) if e.to_string() == "cancelled" => emit(account().to_string()),
            Err(e) => emit(json!({"type": "sharelogin", "error": e.to_string()}).to_string()),
        }
    });
}

pub fn cancel_sign_in() {
    SIGNING_IN.store(false, Ordering::SeqCst);
}

/// Signs out and closes every link, since they ran on this account.
pub fn sign_out() {
    let handles: Vec<_> = with_links(|m| m.values_mut().filter_map(|l| l.handle.take()).collect());
    share::spawn(move || {
        for h in handles {
            h.stop();
        }
        if let Err(e) = share::logout() {
            emit(json!({"type": "sharelogin", "error": e.to_string()}).to_string());
        }
        emit(account().to_string());
    });
}

/// What the account menu's SSO found for a work email: the company, or
/// why there is no answer. Only an email that doesn't look like one is
/// `Invalid`; every other failure (a server without single sign-on yet, a
/// bad server address, no network) is `Unavailable`, said in plain words.
#[derive(Debug, PartialEq)]
enum Unanswered {
    Invalid,
    Unavailable,
}

fn classify(email: &str, ask: impl FnOnce(&str) -> std::io::Result<share::Discovery>) -> Result<share::Discovery, Unanswered> {
    if !share::plausible_email(email) {
        return Err(Unanswered::Invalid);
    }
    ask(email).map_err(|_| Unanswered::Unavailable)
}

/// The page's `ssodiscover` event, answering request `req` (the page
/// matches on it, not on the email, which it may spell differently). Never
/// the error itself. Nothing is signed in from here: single sign-on in Kiri
/// comes later, so the page says so.
fn discover_event(req: &str, d: Result<share::Discovery, Unanswered>) -> Value {
    match d {
        Ok(d) => json!({
            "type": "ssodiscover", "req": req, "sso": d.sso,
            "team": d.team.as_ref().map(|t| json!({"slug": t.slug, "name": t.name})),
            "provider": d.provider,
        }),
        Err(Unanswered::Invalid) => json!({"type": "ssodiscover", "req": req, "sso": false, "invalid": true}),
        Err(Unanswered::Unavailable) => json!({"type": "ssodiscover", "req": req, "sso": false, "unavailable": true}),
    }
}

/// One worker at a time over the latest request: the queue and whether a
/// worker runs share one lock, so handing over and stopping can't cross.
struct Latest<T> {
    state: Mutex<(bool, Option<T>)>,
}

impl<T: Send + 'static> Latest<T> {
    const fn new() -> Self {
        Latest { state: Mutex::new((false, None)) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (bool, Option<T>)> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues `item` in place of any still waiting; true when no worker
    /// runs, and the caller must start one ([`Latest::work`]).
    fn offer(&self, item: T) -> bool {
        let mut g = self.lock();
        g.1 = Some(item);
        !std::mem::replace(&mut g.0, true)
    }

    /// The running worker's next item; `None` ends its run, under the same lock.
    fn next(&self) -> Option<T> {
        let mut g = self.lock();
        let item = g.1.take();
        if item.is_none() {
            g.0 = false;
        }
        item
    }

    /// The worker: takes items until none is left. If `work` panics, an item
    /// still waiting is handed, with the run, to a new worker rather than
    /// left for nobody; with none waiting, the run ends.
    fn work(&'static self, work: fn(T)) {
        struct Guard<T: Send + 'static>(&'static Latest<T>, fn(T), bool);
        impl<T: Send + 'static> Drop for Guard<T> {
            fn drop(&mut self) {
                if self.2 {
                    return; // ended by next(): nothing is ours any more
                }
                // Under the lock: with a request waiting, the run passes to a
                // new worker as it is; with none, it ends.
                let mut g = self.0.lock();
                if g.1.is_some() {
                    let (q, work) = (self.0, self.1);
                    share::spawn(move || q.work(work));
                } else {
                    g.0 = false;
                }
            }
        }
        let mut guard = Guard(self, work, false);
        while let Some(item) = self.next() {
            work(item);
        }
        guard.2 = true;
    }
}

/// The latest discover request (email, request number) and its one worker.
static DISCOVER: Latest<(String, String)> = Latest::new();

fn discover_one((email, req): (String, String)) {
    emit(discover_event(&req, classify(&email, share::sso_discover)).to_string());
}

/// Finds the company a work email belongs to, off the window's thread. One
/// lookup at a time: a request made while one runs replaces any still
/// waiting (the page only listens for its latest), so pressing Continue
/// again and again never starts a thread each.
pub fn discover(email: String, req: String) {
    let email: String = email.trim().chars().take(254).collect();
    let req: String = req.chars().filter(char::is_ascii_digit).take(12).collect();
    if DISCOVER.offer((email, req)) {
        share::spawn(|| DISCOVER.work(discover_one));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn discover_events_never_carry_an_error() {
        use super::{Unanswered, classify, discover_event, share};
        let found = share::Discovery { sso: true, team: Some(share::DiscoveredTeam { slug: "acme".into(), name: "Acme".into() }), provider: Some("Okta".into()) };
        let e = discover_event("7", Ok(found));
        assert_eq!((e["type"].as_str(), e["req"].as_str(), e["sso"].as_bool(), e["team"]["slug"].as_str(), e["provider"].as_str()), (Some("ssodiscover"), Some("7"), Some(true), Some("acme"), Some("Okta")));
        let e = discover_event("8", Ok(share::Discovery::default()));
        assert_eq!((e["sso"].as_bool(), e["team"].is_null()), (Some(false), true));
        let e = discover_event("9", Err(Unanswered::Invalid));
        assert_eq!((e["invalid"].as_bool(), e.get("error")), (Some(true), None));
        let e = discover_event("10", Err(Unanswered::Unavailable));
        assert_eq!((e["unavailable"].as_bool(), e.get("error"), e["req"].as_str()), (Some(true), None, Some("10")));
        // Only the email check is "invalid": the server's or the address's InvalidInput is "unavailable".
        let mut asked = false;
        assert_eq!(classify("ada", |_| { asked = true; Ok(share::Discovery::default()) }), Err(Unanswered::Invalid));
        assert!(!asked, "an email that isn't one is never sent");
        assert_eq!(classify("ada@acme.dev", |_| Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad server address"))), Err(Unanswered::Unavailable));
        assert_eq!(classify("ada@acme.dev", |_| Err(std::io::Error::other("the Kiri Share server answered 422"))), Err(Unanswered::Unavailable));
        assert_eq!(classify("ada@acme.dev", |_| Ok(share::Discovery::default())), Ok(share::Discovery::default()));
    }

    /// One worker at most, however requests and the worker's end interleave.
    #[test]
    fn one_lookup_worker_at_a_time() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static Q: super::Latest<u32> = super::Latest::new();
        static NOW: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        static DONE: AtomicUsize = AtomicUsize::new(0);
        fn work(_: u32) {
            let n = NOW.fetch_add(1, Ordering::SeqCst) + 1;
            MOST.fetch_max(n, Ordering::SeqCst);
            std::thread::yield_now();
            NOW.fetch_sub(1, Ordering::SeqCst);
            DONE.fetch_add(1, Ordering::SeqCst);
        }
        let offerers: Vec<_> = (0..8)
            .map(|t| {
                std::thread::spawn(move || {
                    let mut workers = Vec::new();
                    for i in 0..500 {
                        if Q.offer(t * 1000 + i) {
                            workers.push(std::thread::spawn(|| Q.work(work)));
                        }
                    }
                    workers.into_iter().for_each(|w| w.join().unwrap());
                })
            })
            .collect();
        offerers.into_iter().for_each(|o| o.join().unwrap());
        assert_eq!(MOST.load(Ordering::SeqCst), 1, "never two workers at once");
        assert!(DONE.load(Ordering::SeqCst) >= 1);
        assert!(Q.offer(1), "idle again: the next request starts a worker");
        assert_eq!(Q.next(), Some(1));
        assert_eq!(Q.next(), None);
    }

    /// A lookup that panics ends its run, and a request waiting behind it
    /// gets a worker at once, not the page's 20 s wait.
    #[test]
    fn a_panicking_lookup_hands_on_the_waiting_one() {
        use std::time::{Duration, Instant};
        static Q: super::Latest<u32> = super::Latest::new();
        static HANDLED: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        fn work(n: u32) {
            if n == 1 {
                // Wait until the next request queues behind this one, then fail.
                while Q.lock().1.is_none() {
                    std::thread::yield_now();
                }
                panic!("a lookup that panics");
            }
            HANDLED.lock().unwrap().push(n);
        }
        assert!(Q.offer(1));
        let first = std::thread::spawn(|| Q.work(work));
        while Q.lock().1.is_some() {
            std::thread::yield_now(); // until the worker has taken 1
        }
        assert!(!Q.offer(2), "queued behind the running one");
        assert!(first.join().is_err(), "the first lookup panicked");
        let t = Instant::now();
        while !HANDLED.lock().unwrap().contains(&2) {
            assert!(t.elapsed() < Duration::from_secs(5), "the waiting request was left behind");
            std::thread::sleep(Duration::from_millis(5));
        }
        // And the queue is free again for the next one.
        while Q.lock().0 {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(Q.offer(3));
        assert_eq!((Q.next(), Q.next()), (Some(3), None));
    }

    /// Whatever the edge answers, the page gets numbers where it shows
    /// sizes and counts, text for the login and a flag for the warning.
    #[test]
    fn the_usage_the_page_gets_is_typed() {
        let good = serde_json::json!({"login": "ada", "usage": {"used": 1234, "cap": 5_000_000_000u64}, "limits": {"tunnels": 3, "rate": 1_000_000, "warning": true}});
        assert_eq!(super::usage_event(&good), serde_json::json!({"type": "shareusage", "login": "ada", "used": 1234, "cap": 5_000_000_000u64, "tunnels": 3, "rate": 1_000_000, "warning": true}));
        let none = serde_json::json!({"login": "ada", "usage": {"used": 0}, "limits": {}});
        assert_eq!(super::usage_event(&none), serde_json::json!({"type": "shareusage", "login": "ada", "used": 0, "cap": null, "tunnels": null, "rate": null, "warning": false}));
        let hostile = serde_json::json!({"login": {"x": "<b>"}, "usage": {"used": "<img src=x onerror=alert(1)>", "cap": "1<b>"}, "limits": {"tunnels": "<svg onload=alert(1)>", "rate": [1], "warning": "yes"}});
        assert_eq!(super::usage_event(&hostile), serde_json::json!({"type": "shareusage", "login": null, "used": 0, "cap": null, "tunnels": null, "rate": null, "warning": false}));
        let floats = serde_json::json!({"usage": {"used": 12.0, "cap": 1e12}, "limits": {"tunnels": -1, "rate": 1e30}});
        assert_eq!(super::usage_event(&floats), serde_json::json!({"type": "shareusage", "login": null, "used": 12, "cap": 1_000_000_000_000u64, "tunnels": null, "rate": null, "warning": false}));
    }

    use super::*;

    fn t(url: &str, machine: &str, device: &str, kind: &str, client: &str) -> share::LiveTunnel {
        share::LiveTunnel { name: "x".into(), url: url.into(), machine: machine.into(), device: device.into(), kind: kind.into(), client: client.into(), ..Default::default() }
    }

    #[test]
    fn tunnels_are_coloured_by_computer_not_program() {
        let own = vec!["https://web-k3x9ab.runkiri.cloud".to_owned()];
        let at = |x: &share::LiveTunnel| {
            let v = tagged(x, "mac1", "dev1", &own);
            (v["where"].as_str().unwrap().to_owned(), v["mine"].as_bool().unwrap())
        };
        // This window's own link.
        assert_eq!(at(&t("https://web-k3x9ab.runkiri.cloud", "mac1", "dev1", "app", "Kiri Dev 0.9.4")), ("here".into(), true));
        // `kiri share` on this Mac, with its own config dir: another device, the same machine.
        assert_eq!(at(&t("https://flower-x1ab23.runkiri.cloud", "mac1", "dev9", "cli", "kiri 0.9.4")), ("here".into(), false));
        // An older CLI that sends no machine id, sharing this app's config.
        assert_eq!(at(&t("https://old-ab12cd.runkiri.cloud", "", "dev1", "cli", "kiri 0.8.0")), ("here".into(), false));
        // The app on another computer.
        assert_eq!(at(&t("https://api-7fq2ab.runkiri.cloud", "mac2", "dev2", "app", "Kiri Dev 0.9.4")), ("external".into(), false));
        // No machine and another device: another computer, as far as anyone can tell.
        assert_eq!(at(&t("https://old-zz12cd.runkiri.cloud", "", "dev7", "cli", "kiri 0.8.0")), ("external".into(), false));
    }

    #[test]
    fn programs_are_named_without_their_version() {
        assert_eq!(program(&t("", "", "", "app", "Kiri Dev 0.9.4")), "Kiri Dev");
        assert_eq!(program(&t("", "", "", "app", "Kiri 1.0.0")), "Kiri");
        assert_eq!(program(&t("", "", "", "app", "")), "Kiri");
        assert_eq!(program(&t("", "", "", "cli", "kiri 0.9.4")), "kiri share");
        assert_eq!(program(&t("", "", "", "", "bench")), "kiri share");
    }

    #[test]
    fn an_edge_without_the_list_says_so() {
        let v = tunnels_event(Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no")));
        assert_eq!(v["unsupported"], true);
        let v = tunnels_event(Err(std::io::Error::other("offline")));
        assert_eq!(v["error"], "offline");
    }

    #[test]
    fn open_value_and_link_json_redact_secrets() {
        assert_eq!(parse_open_value(&json!("demo")), ("demo".into(), None));
        assert_eq!(
            parse_open_value(&json!({"name": "demo", "auth": "s3cr3t"})),
            ("demo".into(), Some("s3cr3t".into()))
        );
        assert_eq!(
            parse_open_value(&json!({"auth": "pass"})),
            (String::new(), Some("pass".into()))
        );

        let link = Link {
            source: "3000".into(),
            target: "localhost:3000".into(),
            name: Some("demo".into()),
            url: Some("https://demo.runkiri.cloud".into()),
            state: "live",
            protected: true,
            requests: 4,
            bytes_in: 120,
            bytes_out: 450,
            handle: None,
            auth: None,
            pending_auth: None,
            forward: None,
        };
        let encoded = link_json(9, &link);
        assert_eq!(encoded["id"], 9);
        assert_eq!(encoded["protected"], true);
        assert!(encoded.get("auth").is_none());
    }

    #[test]
    fn open_port_accepts_only_valid_ports() {
        assert_eq!(open_port(&json!({"port": 8080})), Some(8080));
        assert_eq!(open_port(&json!({"port": 0})), None);
        assert_eq!(open_port(&json!({"port": 70000})), None);
        assert_eq!(open_port(&json!({"port": "8080"})), None);
        assert_eq!(open_port(&json!({})), None);
    }
}
