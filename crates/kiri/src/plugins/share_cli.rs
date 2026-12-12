//! `kiri share CONTAINER --FLAG`: share a container on a plugin's way to share
//! (`[adds] share`) from the terminal, as the Share picker does in the window.
//!
//! A way answers to the `flag` its plugin's manifest gives it (`--ex`) and to
//! its name (`--example`). Its picker options become flags too: `--region us`,
//! `--region=us`, or a choice alone (`--us`). Plugins share containers
//! only, so a port must be one a running container publishes. Like Kiri
//! Share, the command stays in the foreground: Ctrl+C stops the share.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use crate::client;
use crate::share::Paint;

/// A plugin's way to share, from `GET /kiri/plugins`.
#[derive(Debug, Clone, PartialEq)]
struct Way {
    pid: String,
    /// The plugin's name ("Example Share").
    plugin: String,
    /// The way's name, its action is `share:<name>`.
    name: String,
    flag: String,
    /// Its picker options: the plugin's settings the way lists, secrets left out.
    opts: Vec<Value>,
}

/// What the command line asks of a way.
#[derive(Debug, PartialEq)]
struct Ask {
    way: Way,
    target: String,
    values: Map<String, Value>,
    json: bool,
}

const SUBCOMMANDS: &[&str] = &["login", "logout", "status", "names", "reserve", "release", "help"];
const OWN_FLAGS: &[&str] = &["name", "auth", "no-reserve", "json", "help", "h"];

/// Strips exactly one or two leading dashes, returning the non-empty flag body.
fn strip_flag_dashes(a: &str) -> Option<&str> {
    let f = a.strip_prefix("--").or_else(|| a.strip_prefix('-'))?;
    (!f.is_empty() && !f.starts_with('-')).then_some(f)
}

/// `kiri share`'s own flags, matched exactly (with `=value` for `--name` and `--auth`).
fn own_flag(a: &str) -> Option<&str> {
    match a {
        "--json" => Some("json"),
        "--name" => Some("name"),
        "--auth" => Some("auth"),
        "--no-reserve" => Some("no-reserve"),
        "--help" => Some("help"),
        "-h" => Some("h"),
        _ if a.starts_with("--name=") => Some("name"),
        _ if a.starts_with("--auth=") => Some("auth"),
        _ => None,
    }
}

/// A flag Kiri Share doesn't know: one only a plugin can answer.
fn foreign_flag(a: &str) -> bool {
    strip_flag_dashes(a).is_some() && own_flag(a).is_none()
}

/// Whether `args` could name a plugin share and should query the engine for ways.
fn should_lookup_plugins(args: &[String]) -> bool {
    if asks_help(args) || args.first().is_some_and(|a| SUBCOMMANDS.contains(&a.as_str())) {
        return false;
    }
    // `--name VALUE` and `--auth VALUE` take the next word; skip it.
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if matches!(a.as_str(), "--name" | "--auth") {
            i += 2;
            continue;
        }
        if foreign_flag(a) {
            return true;
        }
        i += 1;
    }
    false
}

fn has_json_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "--name" | "--auth") {
            i += 2;
            continue;
        }
        if args[i] == "--json" {
            return true;
        }
        i += 1;
    }
    false
}

fn finish_json<T>(json_mode: bool, res: io::Result<T>, emitted: bool, mut out: impl FnMut(Value)) -> io::Result<T> {
    if let (Err(e), true, false) = (&res, json_mode, emitted) {
        out(json!({ "event": "ended", "reason": e.to_string(), "error": true }));
    }
    res
}

fn share_action(way: &str) -> String {
    format!("share:{way}")
}

fn stop_action(container: &str) -> String {
    format!("stop:{container}")
}

/// Runs a plugin share when `args` name one, None when they don't (Kiri
/// Share handles them).
pub fn run_if_plugin(args: &[String]) -> Option<io::Result<()>> {
    run_if_plugin_with(args, client::alive, ways, share, |v| println!("{v}"))
}

fn run_if_plugin_with(
    args: &[String],
    alive: impl FnOnce() -> bool,
    load_ways: impl FnOnce() -> io::Result<Vec<Way>>,
    run_share: impl FnOnce(Ask, &mut bool) -> io::Result<()>,
    print: impl FnMut(Value),
) -> Option<io::Result<()>> {
    if !should_lookup_plugins(args) || !alive() {
        return None;
    }
    let ways = load_ways().ok()?;
    let json = has_json_flag(args);
    // Not a way's flag: let Kiri Share say it's an unknown option.
    let ask = match parse(args, &ways) {
        Ok(Some(a)) => a,
        Ok(None) => return None,
        Err(e) => return Some(finish_json(json, Err(e), false, print)),
    };
    let mut ended = false;
    let r = run_share(ask, &mut ended);
    Some(finish_json(json, r, ended, print))
}

/// The ways to share that turned-on plugins add.
fn ways() -> io::Result<Vec<Way>> {
    let r = client::request("GET", "/kiri/plugins", None)?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(ways_from(&r.json()))
}

fn ways_from(list: &Value) -> Vec<Way> {
    let mut out = Vec::new();
    for p in list["plugins"].as_array().into_iter().flatten() {
        if p["on"].as_bool() != Some(true) {
            continue;
        }
        let settings = p["settings"].as_array().cloned().unwrap_or_default();
        for s in p["places"]["share"].as_array().into_iter().flatten() {
            let opts = s["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| settings.iter().find(|f| f["key"] == *k && f["type"] != "secret").cloned())
                .collect();
            out.push(Way {
                pid: p["id"].as_str().unwrap_or_default().to_owned(),
                plugin: p["name"].as_str().or(s["label"].as_str()).unwrap_or_default().to_owned(),
                name: s["name"].as_str().unwrap_or_default().to_owned(),
                flag: s["flag"].as_str().unwrap_or_default().to_owned(),
                opts,
            });
        }
    }
    out
}

/// `--ex` (or `-ex`, `--example`) and the way it names.
fn way_for<'a>(a: &str, ways: &'a [Way]) -> io::Result<Option<&'a Way>> {
    if own_flag(a).is_some() {
        return Ok(None);
    }
    let Some(f) = strip_flag_dashes(a).filter(|f| !f.contains('=')) else {
        return Ok(None);
    };
    let hits: Vec<&Way> = ways
        .iter()
        .filter(|w| (!w.flag.is_empty() && w.flag == f) || (!OWN_FLAGS.contains(&w.name.as_str()) && w.name == f))
        .collect();
    match hits.as_slice() {
        [] => Ok(None),
        [w] => Ok(Some(w)),
        many => Err(io::Error::other(format!(
            "--{f} is a way to share in more than one plugin ({}); turn the others off with `kiri plugin off ID`",
            many.iter().map(|w| w.pid.as_str()).collect::<Vec<_>>().join(", ")
        ))),
    }
}

fn parse_switch(key: &str, raw: &str) -> io::Result<Value> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Ok(Value::Bool(true)),
        "false" | "off" | "no" | "0" => Ok(Value::Bool(false)),
        _ => Err(io::Error::other(format!("--{key} must be true, false, on, off, yes, no, 1 or 0"))),
    }
}

fn parse_number(key: &str, raw: &str) -> io::Result<Value> {
    if let Ok(n) = raw.parse::<i64>() {
        return Ok(Value::Number(n.into()));
    }
    if let Ok(n) = raw.parse::<u64>() {
        return Ok(Value::Number(n.into()));
    }
    raw.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .and_then(serde_json::Number::from_f64)
        .map(Value::Number)
        .ok_or_else(|| io::Error::other(format!("--{key} must be a number")))
}

/// The share `args` ask for, None when no way's flag is among them.
fn parse(args: &[String], ways: &[Way]) -> io::Result<Option<Ask>> {
    let mut way: Option<&Way> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if matches!(a.as_str(), "--name" | "--auth") {
            i += 2;
            continue;
        }
        if let Some(w) = way_for(a, ways)? {
            if way.is_some_and(|x| x != w) {
                return Err(io::Error::other("share on one plugin at a time"));
            }
            way = Some(w);
        }
        i += 1;
    }
    let Some(way) = way else { return Ok(None) };
    let mut target: Option<String> = None;
    let mut values = Map::new();
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if way_for(a, ways)?.is_some() {
            continue;
        }
        if let Some(f) = own_flag(a) {
            if f == "json" {
                json = true;
                continue;
            }
            return Err(io::Error::other(format!("--{f} is for Kiri Share; {} doesn't take it", way.plugin)));
        }
        if !a.starts_with('-') || a.len() == 1 {
            if target.is_some() {
                return Err(io::Error::other(format!(
                    "unexpected `{a}`: a name for the address is for Kiri Share; {} names it from its own settings",
                    way.plugin
                )));
            }
            target = Some(a.to_owned());
            continue;
        }
        let Some(body) = strip_flag_dashes(a) else {
            return Err(io::Error::other(format!("unknown option `{a}` for {}{}", way.plugin, options_hint(way))));
        };
        let (key, inline) = match body.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (body, None),
        };
        if let Some(f) = way.opts.iter().find(|f| f["key"] == key) {
            let v = match (f["type"].as_str(), inline) {
                (Some("switch"), None) => Value::Bool(true),
                (Some("switch"), Some(v)) => parse_switch(key, &v)?,
                (Some("number"), Some(v)) => parse_number(key, &v)?,
                (Some("number"), None) => {
                    let v = args.get(i).filter(|v| !v.starts_with('-') || parse_number(key, v).is_ok()).ok_or_else(|| io::Error::other(format!("--{key} needs a value")))?;
                    i += 1;
                    parse_number(key, v)?
                }
                (_, Some(v)) => Value::String(v),
                (_, None) => {
                    let v = args.get(i).filter(|v| !v.starts_with('-')).ok_or_else(|| io::Error::other(format!("--{key} needs a value{}", choices_hint(f))))?;
                    i += 1;
                    Value::String(v.clone())
                }
            };
            values.insert(key.to_owned(), choice_value(f, v)?);
            continue;
        }
        // A choice alone: `--us` for `--region us`.
        if inline.is_none()
            && let Some((f, c)) = way.opts.iter().find_map(|f| choices(f).into_iter().find(|c| c.eq_ignore_ascii_case(key)).map(|c| (f, c)))
        {
            values.insert(f["key"].as_str().unwrap_or_default().to_owned(), Value::String(c));
            continue;
        }
        return Err(io::Error::other(format!("unknown option `{a}` for {}{}", way.plugin, options_hint(way))));
    }
    let target = target.ok_or_else(|| io::Error::other(format!("usage: kiri share CONTAINER | PORT --{} {}", flag_of(way), options_usage(way))))?;
    Ok(Some(Ask { way: way.clone(), target, values, json }))
}

fn flag_of(w: &Way) -> &str {
    if w.flag.is_empty() { &w.name } else { &w.flag }
}

/// A choice option's values (`["eu", "us"]`), empty for other kinds.
fn choices(f: &Value) -> Vec<String> {
    f["choices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str().or(c["value"].as_str()).map(str::to_owned))
        .collect()
}

/// A typed choice made one of the option's values (any case, or its label).
fn choice_value(f: &Value, v: Value) -> io::Result<Value> {
    let cs = choices(f);
    let Some(s) = v.as_str().filter(|_| !cs.is_empty()) else { return Ok(v) };
    let by_label = f["choices"].as_array().into_iter().flatten().find(|c| c["label"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(s))).and_then(|c| c["value"].as_str());
    cs.iter()
        .find(|c| c.eq_ignore_ascii_case(s))
        .map(String::as_str)
        .or(by_label)
        .map(|c| Value::String(c.to_owned()))
        .ok_or_else(|| io::Error::other(format!("--{} is one of {}", f["key"].as_str().unwrap_or_default(), cs.join(", "))))
}

fn choices_hint(f: &Value) -> String {
    let cs = choices(f);
    if cs.is_empty() { String::new() } else { format!(": {}", cs.join(" or ")) }
}

/// `--region eu|us` for each option.
fn options_usage(w: &Way) -> String {
    w.opts
        .iter()
        .map(|f| {
            let k = f["key"].as_str().unwrap_or_default();
            let cs = choices(f);
            match f["type"].as_str() {
                Some("switch") => format!("[--{k}]"),
                _ if !cs.is_empty() => format!("[--{k} {}]", cs.join("|")),
                _ => format!("[--{k} VALUE]"),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn options_hint(w: &Way) -> String {
    let u = options_usage(w);
    if u.is_empty() { String::new() } else { format!("; it takes {u}") }
}

fn asks_help(args: &[String]) -> bool {
    args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) || args.first().is_some_and(|a| a == "help")
}

/// After `kiri share --help`: the ways turned-on plugins add.
pub fn help(args: &[String]) {
    if !asks_help(args) {
        return;
    }
    let ways = help_lines();
    if !ways.is_empty() {
        println!("\nWays to share from your plugins:\n{}", ways.join("\n"));
    }
}

fn help_lines() -> Vec<String> {
    if !client::alive() {
        return Vec::new();
    }
    let Ok(ways) = ways() else { return Vec::new() };
    ways.iter()
        .map(|w| {
            let flags = if w.flag.is_empty() || w.flag == w.name { format!("--{}", w.name) } else { format!("--{}, --{}", w.flag, w.name) };
            format!("  {flags:<22} {}  {}", w.plugin, options_usage(w)).trim_end().to_owned()
        })
        .collect()
}

/// A running container, as `GET /containers/json` lists it, and the host
/// port to share.
fn container(arg: &str, plugin: &str) -> io::Result<(Value, u16)> {
    let r = client::request("GET", "/containers/json", None)?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    let list = r.json();
    let all = list.as_array().cloned().unwrap_or_default();
    let tcp = |c: &Value| -> Vec<(u16, u16)> {
        let mut v: Vec<(u16, u16)> = c["Ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["Type"].as_str().unwrap_or("tcp") == "tcp")
            .filter_map(|p| Some((p["PrivatePort"].as_u64()? as u16, p["PublicPort"].as_u64().filter(|&n| n > 0)? as u16)))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    if let Ok(port) = arg.parse::<u16>() {
        return all
            .iter()
            .find(|c| tcp(c).iter().any(|&(_, p)| p == port))
            .map(|c| (c.clone(), port))
            .ok_or_else(|| io::Error::other(format!("no running container publishes port {port}; {plugin} shares containers (`kiri share {port}` shares it with Kiri Share)")));
    }
    if arg.contains(':') {
        return Err(io::Error::other(format!("{plugin} shares containers: give a container's name or a port it publishes")));
    }
    let named = |c: &&Value| {
        c["Names"].as_array().into_iter().flatten().any(|n| n.as_str().map(|n| n.trim_start_matches('/')) == Some(arg))
            || (arg.len() >= 4 && c["Id"].as_str().is_some_and(|id| id.starts_with(arg)))
    };
    let Some(c) = all.iter().find(named) else {
        let r = client::request("GET", &format!("/containers/{arg}/json"), None)?;
        return Err(io::Error::other(if r.ok() {
            format!("container `{arg}` isn't running; start it with `kiri start {arg}`")
        } else {
            format!("no running container named `{arg}`")
        }));
    };
    let port = tcp(c).first().map(|&(_, p)| p).ok_or_else(|| {
        io::Error::other(format!("container `{arg}` publishes no ports; run it with -p (for example `kiri run -p 8080:80 …`)"))
    })?;
    Ok((c.clone(), port))
}

/// The target as the window sends it to a plugin (`toTargetPayload`).
fn target_payload(c: &Value) -> Value {
    let name = c["Names"][0].as_str().unwrap_or_default().trim_start_matches('/');
    json!({
        "kind": "container",
        "id": c["Id"],
        "name": name,
        "image": c["Image"],
        "state": c["State"],
        "labels": c["Labels"],
        "ports": c["Ports"].as_array().into_iter().flatten().map(|p| json!({ "public": p["PublicPort"].as_u64().unwrap_or(0), "private": p["PrivatePort"].as_u64().unwrap_or(0), "type": p["Type"].as_str().unwrap_or("tcp") })).collect::<Vec<_>>(),
        "project": c["Labels"]["com.docker.compose.project"].as_str().unwrap_or_default(),
    })
}

fn job(pid: &str, body: &Value) -> io::Result<Value> {
    let r = client::request("POST", &format!("/kiri/plugins/{pid}/job"), Some(body))?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    let v = r.json();
    if let Some(e) = v["error"].as_str() {
        return Err(io::Error::other(e.to_owned()));
    }
    Ok(v["result"].clone())
}

/// The plugin's share of `name`, `{url, state, …}`, or Null.
fn share_of(pid: &str, name: &str) -> io::Result<Value> {
    let r = client::request("GET", "/kiri/plugins", None)?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(r.json()["plugins"].as_array().into_iter().flatten().find(|p| p["id"] == pid).map_or(Value::Null, |p| p["shares"][name].clone()))
}

static INTERRUPTS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn interrupted(_: libc::c_int) {
    // A second Ctrl+C leaves at once.
    if INTERRUPTS.fetch_add(1, Ordering::SeqCst) > 0 {
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(130) }
    }
}

fn stop_asked() -> bool {
    INTERRUPTS.load(Ordering::SeqCst) > 0
}

/// Sleeps `d`, waking early on Ctrl+C.
fn nap(d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !stop_asked() {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn share(ask: Ask, ended_emitted: &mut bool) -> io::Result<()> {
    let w = &ask.way;
    let (c, port) = container(&ask.target, &w.plugin)?;
    let target = target_payload(&c);
    let cname = target["name"].as_str().unwrap_or_default().to_owned();
    let mut values = ask.values.clone();
    values.insert("port".into(), json!(port));
    let values = Value::Object(values);
    let p = Paint::new();
    let mut say = |event: &str, extra: Value| {
        if ask.json {
            if event == "ended" {
                *ended_emitted = true;
            }
            let mut e = json!({ "event": event, "plugin": w.pid, "way": w.name, "container": cname, "port": port });
            if let (Value::Object(m), Value::Object(x)) = (&mut e, extra) {
                m.extend(x);
            }
            println!("{e}");
        }
    };

    // A plugin can say a choice can't be used yet (one that needs a setting filled in first).
    if let Ok(pv) = job(&w.pid, &json!({ "kind": "share.preview", "target": target, "values": values }))
        && pv["ok"] == false
    {
        return Err(io::Error::other(pv["note"].as_str().filter(|n| !n.is_empty()).unwrap_or("the plugin can't share it like that yet").to_owned()));
    }
    if !share_of(&w.pid, &cname)?.is_null() {
        return Err(io::Error::other(format!("{cname} is already shared on {}; stop that share first", w.plugin)));
    }

    // SAFETY: installs a handler that only touches an atomic and calls _exit.
    unsafe {
        libc::signal(libc::SIGINT, interrupted as *const () as libc::sighandler_t);
    }
    if !ask.json {
        println!();
        println!("  {}  {}", p.accent(&p.bold(&format!("◆ {}", w.plugin))), p.dim(&format!("sharing {cname} (localhost:{port})…")));
    }
    say("connecting", json!({}));
    let res = job(&w.pid, &json!({ "kind": "action", "action": share_action(&w.name), "target": target, "values": values }))?;
    if let Some(t) = res["toast"]["text"].as_str().filter(|_| res["toast"]["tone"] == "bad") {
        return Err(io::Error::other(t.to_owned()));
    }

    // Wait for it to go live, then stay until Ctrl+C or it ends elsewhere.
    let started = Instant::now();
    let (mut seen, mut url) = (false, String::new());
    let ended = loop {
        if stop_asked() {
            break None;
        }
        let s = share_of(&w.pid, &cname)?;
        if s.is_null() {
            if seen {
                break Some(if url.is_empty() { "it stopped before it went live" } else { "stopped from Kiri's window or another terminal" });
            }
            if started.elapsed() > Duration::from_secs(60) {
                break Some("it didn't start; see the plugin's activity with `kiri plugin activity`");
            }
        } else {
            seen = true;
            let now = s["url"].as_str().unwrap_or_default();
            if s["state"] != "starting" && !now.is_empty() && now != url {
                url = now.to_owned();
                say("live", json!({ "url": url }));
                if !ask.json {
                    println!("  {}  {:<9}{cname} (localhost:{port})", p.accent("●"), "linked");
                    println!("  {}  {:<9}{}", p.accent("●"), "live", p.accent(&p.bold(&url)));
                    for (k, v) in values.as_object().into_iter().flatten().filter(|(k, _)| *k != "port") {
                        let label = w.opts.iter().find(|f| f["key"] == **k).and_then(|f| f["label"].as_str()).unwrap_or(k);
                        println!("  {}  {:<9}{}", p.accent("●"), label.to_lowercase(), v.as_str().map_or_else(|| v.to_string(), str::to_owned));
                    }
                    println!();
                    println!("  {}", p.dim("Press Ctrl+C to stop sharing."));
                }
            } else if url.is_empty() && started.elapsed() > Duration::from_secs(180) {
                break Some("it didn't go live in 3 minutes");
            }
        }
        nap(Duration::from_secs(1));
    };
    match ended {
        // Stopped elsewhere, or never started: nothing left to stop.
        Some(why) if !seen || share_of(&w.pid, &cname)?.is_null() => {
            say("ended", json!({ "reason": why, "error": url.is_empty() }));
            if url.is_empty() {
                return Err(io::Error::other(format!("{} didn't share {cname}: {why}", w.plugin)));
            }
            if !ask.json {
                println!("  {}  {}", p.dim("·"), p.dim(&format!("Stopped: {why}.")));
            }
            Ok(())
        }
        why => {
            if !ask.json {
                println!();
                println!("  {}  {}", p.dim("◌"), p.dim("Disconnecting…"));
            }
            job(&w.pid, &json!({ "kind": "action", "action": stop_action(&cname), "target": target, "values": null }))?;
            let t = Instant::now();
            while !share_of(&w.pid, &cname)?.is_null() && t.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(500));
            }
            let reason = why.unwrap_or("stopped");
            say("ended", json!({ "reason": reason, "error": why.is_some() }));
            if let Some(why) = why {
                return Err(io::Error::other(format!("{} didn't share {cname}: {why}", w.plugin)));
            }
            if !ask.json {
                println!("  {}  {}", p.dim("·"), p.dim(&format!("Stopped sharing {cname} on {}.", w.plugin)));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(a: &[&str]) -> Vec<String> {
        a.iter().map(|x| (*x).to_owned()).collect()
    }

    fn list() -> Value {
        json!({ "plugins": [{
            "id": "example-share", "name": "Example Share", "on": true,
            "places": { "share": [{ "name": "example", "label": "Example", "flag": "ex", "options": ["region", "token"] }] },
            "settings": [
                { "key": "region", "label": "Region", "type": "choice", "choices": [{ "value": "eu", "label": "Europe" }, { "value": "us", "label": "United States" }] },
                { "key": "token", "label": "Token", "type": "secret" }
            ]
        }, {
            "id": "off-one", "name": "Off", "on": false,
            "places": { "share": [{ "name": "offway", "label": "Off", "flag": "off" }] }, "settings": []
        }]})
    }

    #[test]
    fn a_way_answers_to_its_flag_and_its_name() {
        let ways = ways_from(&list());
        assert_eq!(ways.len(), 1, "a plugin that's off adds no way");
        assert_eq!(ways[0].opts.len(), 1, "a secret is never a flag");
        for args in [s(&["web", "--ex"]), s(&["-ex", "web"]), s(&["--example", "web"])] {
            let a = parse(&args, &ways).unwrap().unwrap();
            assert_eq!((a.way.name.as_str(), a.target.as_str()), ("example", "web"));
            assert!(a.values.is_empty());
        }
        assert!(parse(&s(&["web", "--auth", "x"]), &ways).unwrap().is_none(), "no way flag: Kiri Share's");
    }

    #[test]
    fn options_are_flags_and_choices_stand_alone() {
        let ways = ways_from(&list());
        for args in [s(&["web", "--ex", "--region", "us"]), s(&["web", "--ex", "--region=US"]), s(&["web", "--ex", "--region=united states"]), s(&["--ex", "--us", "web"])] {
            let a = parse(&args, &ways).unwrap().unwrap();
            assert_eq!(a.values["region"], "us", "{args:?}");
        }
        assert!(parse(&s(&["web", "--ex", "--region", "mars"]), &ways).is_err());
        assert!(parse(&s(&["web", "--ex", "--token", "t"]), &ways).is_err(), "secrets come from settings");
        assert!(parse(&s(&["web", "--ex", "--auth", "pw"]), &ways).is_err(), "--auth is Kiri Share's");
        assert!(parse(&s(&["web", "myname", "--ex"]), &ways).is_err(), "a NAME is Kiri Share's");
        assert!(parse(&s(&["--ex"]), &ways).is_err());
        assert!(parse(&s(&["web", "--ex", "--json"]), &ways).unwrap().unwrap().json);
    }

    #[test]
    fn only_unknown_flags_look_for_plugins() {
        assert!(!foreign_flag("--json") && !foreign_flag("--auth=x") && !foreign_flag("-h") && !foreign_flag("web"));
        assert!(foreign_flag("--ex") && foreign_flag("-ex") && foreign_flag("--region=us"));
        assert!(!foreign_flag("---ex") && !foreign_flag("--") && !foreign_flag("-"));
    }

    #[test]
    fn action_strings_use_way_to_share_and_container_to_stop() {
        assert_eq!(share_action("example"), "share:example");
        assert_eq!(stop_action("web"), "stop:web");
    }

    #[test]
    fn switch_and_number_options_parse_with_types() {
        let ways = ways_from(&json!({ "plugins": [{
            "id": "example-share", "name": "Example Share", "on": true,
            "places": { "share": [{ "name": "example", "label": "Example", "flag": "ex", "options": ["tls", "retries", "rate"] }] },
            "settings": [
                { "key": "tls", "label": "TLS", "type": "switch" },
                { "key": "retries", "label": "Retries", "type": "number" },
                { "key": "rate", "label": "Rate", "type": "number" }
            ]
        }]}));
        assert_eq!(options_usage(&ways[0]), "[--tls] [--retries VALUE] [--rate VALUE]");
        assert_eq!(parse(&s(&["web", "--ex", "--tls"]), &ways).unwrap().unwrap().values["tls"], json!(true));
        for truthy in ["true", "TRUE", "on", "On", "yes", "YES", "1"] {
            let a = parse(&s(&["web", "--ex", &format!("--tls={truthy}")]), &ways).unwrap().unwrap();
            assert_eq!(a.values["tls"], json!(true), "{truthy}");
        }
        for falsy in ["false", "FALSE", "off", "Off", "no", "NO", "0"] {
            let a = parse(&s(&["web", "--ex", &format!("--tls={falsy}")]), &ways).unwrap().unwrap();
            assert_eq!(a.values["tls"], json!(false), "{falsy}");
        }
        assert!(parse(&s(&["web", "--ex", "--tls=maybe"]), &ways).is_err());
        assert!(parse(&s(&["web", "--ex", "--tls="]), &ways).is_err());
        let a = parse(&s(&["web", "--ex", "--retries", "3", "--rate=1.5"]), &ways).unwrap().unwrap();
        assert_eq!(a.values["retries"], json!(3));
        assert_eq!(a.values["rate"], json!(1.5));
        assert_eq!(parse(&s(&["web", "--ex", "--retries", "-2"]), &ways).unwrap().unwrap().values["retries"], json!(-2));
        for bad in ["abc", "", "NaN", "inf"] {
            assert!(parse(&s(&["web", "--ex", &format!("--retries={bad}")]), &ways).is_err(), "{bad}");
        }
        assert!(parse(&s(&["web", "--ex", "--retries", "abc"]), &ways).is_err());
    }

    #[test]
    fn should_lookup_plugins_leaves_kiri_share_alone() {
        for no in [
            s(&["login", "--dev", "X"]),
            s(&["logout", "--ex"]),
            s(&["status", "--json"]),
            s(&["names", "--ex"]),
            s(&["reserve", "--ex"]),
            s(&["release", "--ex"]),
            s(&["help", "--ex"]),
            s(&["3000", "--auth", "a:b"]),
            s(&["web", "--name", "x"]),
            s(&["web", "--name", "--ex"]),
            s(&["web", "--auth", "--ex"]),
            s(&["web", "--help", "--ex"]),
            s(&["web", "---ex"]),
        ] {
            assert!(!should_lookup_plugins(&no), "expected false for {no:?}");
        }
        assert!(should_lookup_plugins(&s(&["web", "--ex"])));
    }

    #[test]
    fn own_flags_and_way_flags_match_strictly() {
        for (raw, want) in [
            ("--json", Some("json")),
            ("--name", Some("name")),
            ("--name=demo", Some("name")),
            ("--auth", Some("auth")),
            ("--auth=u:p", Some("auth")),
            ("--no-reserve", Some("no-reserve")),
            ("--help", Some("help")),
            ("-h", Some("h")),
            ("-json", None),
            ("--json=false", None),
            ("-name", None),
            ("-help", None),
            ("--h", None),
            ("--port", None),
        ] {
            assert_eq!(own_flag(raw), want, "{raw}");
        }
        let ways = ways_from(&json!({ "plugins": [{
            "id": "example-share", "name": "Example Share", "on": true,
            "places": { "share": [{ "name": "json", "label": "Example", "flag": "js" }] },
            "settings": []
        }]}));
        assert!(way_for("--json", &ways).unwrap().is_none());
        assert!(way_for("-json", &ways).unwrap().is_none());
        assert!(way_for("---js", &ways).unwrap().is_none());
        assert_eq!(way_for("--js", &ways).unwrap().map(|w| w.flag.as_str()), Some("js"));
        assert_eq!(way_for("-js", &ways).unwrap().map(|w| w.flag.as_str()), Some("js"));
        assert!(parse(&s(&["web", "--name", "--js"]), &ways).unwrap().is_none());
        assert!(parse(&s(&["web", "--auth", "--js"]), &ways).unwrap().is_none());
    }

    #[test]
    fn json_mode_emits_ended_once() {
        assert!(has_json_flag(&s(&["web", "--ex", "--json"])));
        assert!(!has_json_flag(&s(&["web", "--auth", "--json", "--ex"])));
        let mut events = Vec::new();
        assert!(finish_json(true, Err::<(), _>(io::Error::other("bad")), false, |v| events.push(v)).is_err());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "ended");
        assert_eq!(events[0]["error"], true);
        let mut dup = Vec::new();
        assert!(finish_json(true, Err::<(), _>(io::Error::other("bad")), true, |v| dup.push(v)).is_err());
        assert!(dup.is_empty(), "already-emitted ended event must not repeat");
    }

    #[test]
    fn run_if_plugin_returns_none_when_ways_lookup_fails() {
        let mut events = Vec::new();
        let res = run_if_plugin_with(
            &s(&["web", "--unknown", "--json"]),
            || true,
            || Err(io::Error::other("plugins unavailable")),
            |_, _| unreachable!("share must not run"),
            |v| events.push(v),
        );
        assert!(res.is_none());
        assert!(events.is_empty());
    }
}
