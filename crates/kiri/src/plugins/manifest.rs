//! `kiri-plugin.toml` (api/plugins.md §1): read, checked against every
//! limit, and turned into the permission lines and the `Plugin` object.
//! Nothing here touches the engine: `kiri plugin check` runs it alone.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const FILE: &str = "kiri-plugin.toml";
pub const API: &str = "1";
/// `kiri plugin`'s own verbs: a plugin can't take one as its name.
pub const VERBS: &[&str] = &[
    "ls", "list", "search", "install", "rm", "remove", "on", "off", "show", "set",
    "activity", "check", "new", "keygen", "sign", "sign-index", "pack", "help",
];
/// The events a plugin may list in `[needs] events`.
pub const EVENTS: &[&str] = &["container.created", "container.started", "container.stopped", "container.removed", "image.pulled", "image.removed"];
pub const TONES: &[&str] = &["plain", "good", "warning", "bad", "info"];
pub const RESOURCE_KINDS: &[&str] = &[
    "container",
    "compose-project",
    "image",
    "volume",
    "network",
    "build",
    "pod",
    "service",
];
pub const LIST_VIEWS: &[&str] = &[
    "containers",
    "images",
    "volumes",
    "networks",
    "builds",
    "pods",
    "services",
];
pub const SANDBOX_CAPS: &[&str] = &[
    "pause",
    "snapshot",
    "fork",
    "gpu",
    "ports",
    "egress",
    "volumes",
    "long-sessions",
    "exec-stream",
];

const LABEL_MAX: usize = 24;
const ICON_MAX: usize = 8 << 10;
const MEMORY_DEFAULT: u64 = 256 << 20;
const MEMORY_MAX: u64 = 1 << 30;
const MEMORY_MIN: u64 = 16 << 20;

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct When {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// An action, a tab, a fact or a column: an id, what it is on, its label.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Place {
    pub id: String,
    pub on: String,
    pub label: String,
    #[serde(default)]
    pub when: When,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub id: String,
    pub on: String,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub name: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub args: String,
}

/// A way to share (`[adds] share`), with optional supported protocols
/// (e.g. `["http"]`), setting keys to draw inline in the Share picker, and a
/// short `flag` for `kiri share` (`flag = "ex"` gives `kiri share web --ex`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShareChoice {
    pub name: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flag: String,
}

/// Names a share's `flag` can't take: `kiri share`'s own options, plus `port`
/// (which Kiri sets itself in a share's values).
pub const SHARE_FLAGS_TAKEN: &[&str] = &["name", "auth", "no-reserve", "json", "help", "h", "port"];

/// A `kiri share` flag a plugin may use: a-z, 0-9 and "-", starting with a
/// letter, at most 16 long, and not one of Kiri's own.
pub fn valid_share_flag(s: &str) -> bool {
    (1..=16).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !SHARE_FLAGS_TAKEN.contains(&s)
}

/// Optional `[account]` block so Kiri renders a native Connect / status card.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default)]
    pub check: bool,
}

/// Optional `[[groups]]` sections for organizing Settings panes.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SettingGroup {
    pub id: String,
    pub title: String,
}

/// A place to deploy to or a scanner.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Named {
    pub name: String,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub on: String,
    #[serde(default = "check_timeout")]
    pub timeout: String,
}

fn check_timeout() -> String {
    "2s".into()
}

/// A sandbox provider declared in `[[adds.sandbox]]` (e.g. E2B, Daytona, Modal).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SandboxProvider {
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Adds {
    #[serde(default)]
    pub commands: Vec<Command>,
    #[serde(default)]
    pub actions: Vec<Place>,
    #[serde(default)]
    pub share: Vec<ShareChoice>,
    #[serde(default)]
    pub deploy: Vec<Named>,
    #[serde(default)]
    pub scan: Vec<Named>,
    #[serde(default)]
    pub sandbox: Vec<SandboxProvider>,
    #[serde(default)]
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub label: String,
    #[serde(default)]
    pub icon: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SectionPage {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub icon: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Section {
    pub name: String,
    #[serde(default)]
    pub settings: bool,
    pub pages: Vec<SectionPage>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Window {
    #[serde(default)]
    pub status: bool,
    #[serde(default)]
    pub tabs: Vec<Place>,
    #[serde(default)]
    pub facts: Vec<Place>,
    #[serde(default)]
    pub columns: Vec<Column>,
    #[serde(default)]
    pub page: Option<Page>,
    #[serde(default)]
    pub section: Option<Section>,
    #[serde(default)]
    pub notices: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Needs {
    #[serde(default)]
    pub containers: Option<String>,
    #[serde(default)]
    pub images: Option<String>,
    #[serde(default)]
    pub volumes: Option<String>,
    #[serde(default)]
    pub networks: Option<String>,
    #[serde(default)]
    pub builds: Option<String>,
    #[serde(default)]
    pub pods: Option<String>,
    #[serde(default)]
    pub services: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub help: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub default: Value,
    #[serde(default)]
    pub choices: Vec<String>,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub style: String,
    #[serde(default)]
    pub when: std::collections::BTreeMap<String, Value>,
}

impl Setting {
    pub fn secret(&self) -> bool {
        self.kind == "secret"
    }

    /// A value for this setting as it is kept, or why it can't be.
    pub fn check(&self, v: &Value) -> Result<Value, String> {
        match (self.kind.as_str(), v) {
            ("text", Value::String(s)) if s.chars().count() <= 1000 && plain(s) => Ok(v.clone()),
            ("text", _) => Err("a line of text, 1000 characters at most".into()),
            ("url", Value::String(s)) if s.is_empty() || ((s.starts_with("https://") || s.starts_with("http://")) && s.len() <= 2000 && plain(s) && !s.contains(' ')) => Ok(v.clone()),
            ("url", _) => Err("an address starting with https:// or http://".into()),
            ("number", Value::Number(n)) if n.as_f64().is_some_and(f64::is_finite) => Ok(v.clone()),
            ("number", _) => Err("a number".into()),
            ("switch", Value::Bool(_)) => Ok(v.clone()),
            ("switch", _) => Err("on or off".into()),
            ("choice", Value::String(s)) if self.choices.contains(s) => Ok(v.clone()),
            ("choice", _) => Err(format!("one of: {}", self.choices.join(", "))),
            ("secret", Value::String(s)) if s.len() <= 1800 && !s.contains(['\n', '\r', '\0']) => Ok(v.clone()),
            ("secret", _) => Err("one line, 1800 bytes at most".into()),
            _ => Err("not a setting type".into()),
        }
    }

    /// What it is before anyone sets it.
    pub fn initial(&self) -> Value {
        match (self.kind.as_str(), &self.default) {
            (_, v) if !v.is_null() => v.clone(),
            ("number", _) => json!(0),
            ("switch", _) => json!(false),
            ("choice", _) => json!(self.choices.first().cloned().unwrap_or_default()),
            _ => json!(""),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Mark {
    pub letters: String,
    pub colour: String,
    /// One checked `<path d="…"/>`, or empty.
    pub svg: String,
    /// Checked `viewBox` (numbers and spaces), defaults to `"0 0 24 24"`.
    pub vb: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    /// A `.wasm` file in the plugin folder (default runtime: Wasmtime sandbox).
    pub wasm: String,
    /// An image reference, or `Dockerfile` (built at install; container runtime).
    pub image: String,
    pub memory: u64,
    /// `while = "on"`: runs while the plugin is switched on.
    pub keep: bool,
}

impl Run {
    pub fn is_wasm(&self) -> bool {
        !self.wasm.is_empty()
    }
    pub fn builds(&self) -> bool {
        self.image == "Dockerfile"
    }
    pub fn kind(&self) -> &'static str {
        if self.is_wasm() { "wasm" } else { "container" }
    }
}

/// A manifest that passed every check.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub id: String,
    pub title: String,
    pub version: String,
    pub publisher: String,
    pub description: String,
    pub homepage: String,
    pub screenshots: Vec<String>,
    pub mark: Mark,
    pub run: Option<Run>,
    pub adds: Adds,
    pub window: Window,
    pub needs: Needs,
    pub account: Option<Account>,
    pub groups: Vec<SettingGroup>,
    pub settings: Vec<Setting>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMark {
    #[serde(default)]
    letters: String,
    #[serde(default)]
    colour: String,
    #[serde(default)]
    icon: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRun {
    #[serde(default)]
    wasm: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    memory: Option<String>,
    #[serde(default, rename = "while")]
    keep: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    name: String,
    version: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    publisher: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    homepage: String,
    #[serde(default)]
    screenshots: Vec<String>,
    api: String,
    #[serde(default)]
    mark: Option<RawMark>,
    #[serde(default)]
    run: Option<RawRun>,
    #[serde(default)]
    adds: Adds,
    #[serde(default)]
    window: Window,
    #[serde(default)]
    needs: Needs,
    #[serde(default)]
    account: Option<Account>,
    #[serde(default)]
    groups: Vec<SettingGroup>,
    #[serde(default)]
    settings: Vec<Setting>,
}

/// No control characters: what a plugin says is drawn as one line of text.
fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// `a-z 0-9 -`, starting with a letter or digit: an id safe as a file name.
pub fn valid_id(s: &str) -> bool {
    (2..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-')
}

/// A place's or setting's id: `valid_id`, one character allowed, `_` too.
fn valid_key(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') && !s.starts_with('-')
}

/// A host name `http.fetch` may reach: a name with a dot, never an address
/// or this machine.
pub fn valid_site(s: &str) -> bool {
    let target = s.strip_prefix("*.").unwrap_or(s);
    let labels: Vec<&str> = target.split('.').collect();
    target.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !l.starts_with('-') && !l.ends_with('-'))
        && labels.last().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_lowercase()))
        && !matches!(*labels.last().unwrap_or(&""), "localhost" | "local" | "internal")
}

/// A public DNS host name: at least two lowercase a-z/0-9/"-" labels with no
/// leading or trailing "-", a last label of at least two a-z letters or an
/// `xn--` IDN top level, no `localhost`, `localhost4` or `localhost6` label,
/// and not `.localdomain`, `.localhost`, `.local`, `.internal`, `.lan`,
/// `.home`, `.corp`, `home.arpa` or `.home.arpa`.
pub fn public_host(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if s.len() > 253 || labels.len() < 2 {
        return false;
    }
    let valid_label = |l: &&str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
            && !matches!(*l, "localhost" | "localhost4" | "localhost6")
    };
    if !labels.iter().all(valid_label) {
        return false;
    }
    let Some(&tld) = labels.last() else {
        return false;
    };
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || tld
            .strip_prefix("xn--")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    valid_tld
        && !matches!(tld, "localdomain" | "localhost" | "local" | "internal" | "lan" | "home" | "corp")
        && s != "home.arpa"
        && !s.ends_with(".home.arpa")
}

/// Checks if `host` matches an allowlisted site entry (exact match or `*.domain.tld`).
pub fn site_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.len() > suffix.len() + 1 && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        pattern == host
    }
}

/// `256MB`, `1GB`: bytes.
fn memory(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    let shift = match unit.trim().to_ascii_uppercase().as_str() {
        "MB" | "M" | "MIB" => 20,
        "GB" | "G" | "GIB" => 30,
        _ => return None,
    };
    n.checked_mul(1 << shift)
}

/// `2s`, `500ms`: milliseconds.
pub fn millis(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(n) = s.strip_suffix("ms") {
        return n.trim().parse().ok();
    }
    s.strip_suffix('s')?.trim().parse::<u64>().ok()?.checked_mul(1000)
}

/// An image reference as far as its letters go; the engine parses it again.
fn image_ref(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b)) && !s.starts_with(['-', '/', '.', ':'])
}

/// The icon reduced to its path data: every `<path>`'s `d`, joined, when
/// each holds nothing but path commands and numbers. Anything else in the
/// file (script, links, styles, other shapes) is never read.
/// Extract a safe `viewBox` attribute (four numbers separated by spaces), defaulting to `"0 0 24 24"`.
pub fn icon_viewbox(svg: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(svg) else { return "0 0 24 24".into() };
    let lower = text.to_ascii_lowercase();
    if let Some(i) = lower.find("viewbox=") {
        let after = &text[i + 8..];
        if let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
            if let Some(end) = after[1..].find(quote) {
                let raw = after[1..1 + end].trim();
                let parts: Vec<&str> = raw.split_whitespace().collect();
                if parts.len() == 4 && parts.iter().all(|p| p.parse::<f64>().is_ok_and(|n| n.is_finite())) {
                    return parts.join(" ");
                }
            }
        }
    }
    "0 0 24 24".into()
}

pub fn icon_path(svg: &[u8]) -> Option<String> {
    if svg.len() > ICON_MAX {
        return None;
    }
    let text = std::str::from_utf8(svg).ok()?;
    let mut d = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("<path") {
        rest = &rest[i + 5..];
        // `<pathological>` is not a path.
        if !rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '/') {
            continue;
        }
        let tag = &rest[..rest.find('>')?];
        let mut at = tag;
        let data = loop {
            let j = at.find("d=")?;
            let before = at[..j].chars().next_back();
            let after = &at[j + 2..];
            if before.is_some_and(|c| c.is_ascii_whitespace()) && after.starts_with(['"', '\'']) {
                let quote = after.chars().next()?;
                break &after[1..1 + after[1..].find(quote)?];
            }
            at = after;
        };
        if data.trim().is_empty() || !data.chars().all(|c| "MmLlHhVvCcSsQqTtAaZz0123456789.,-+eE \t\r\n".contains(c)) {
            return None;
        }
        if !d.is_empty() {
            d.push(' ');
        }
        d.push_str(&data.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    (!d.is_empty() && d.len() <= ICON_MAX).then(|| format!("<path d=\"{d}\"/>"))
}

struct Problems(Vec<String>);

impl Problems {
    fn add(&mut self, what: impl Into<String>) {
        self.0.push(what.into());
    }

    fn text(&mut self, field: &str, s: &str, max: usize, required: bool) {
        if required && s.trim().is_empty() {
            self.add(format!("{field} is empty"));
        } else if s.chars().count() > max {
            self.add(format!("{field} is longer than {max} characters"));
        } else if !plain(s) {
            self.add(format!("{field} has a line break or a control character"));
        }
    }

    fn key(&mut self, field: &str, s: &str) {
        if !valid_key(s) {
            self.add(format!("{field} \"{s}\": use a-z, 0-9, \"-\" and \"_\", 32 characters at most"));
        }
    }

    fn unique<'a>(&mut self, field: &str, ids: impl Iterator<Item = &'a str>) {
        let mut seen = std::collections::BTreeSet::new();
        for id in ids {
            if !seen.insert(id) {
                self.add(format!("{field} \"{id}\" is there twice"));
            }
        }
    }

    fn icon(&mut self, field: &str, s: &str) {
        if !s.is_empty() && !valid_key(s) {
            self.add(format!("{field} \"{s}\" is not an icon name"));
        }
    }

    fn when(&mut self, field: &str, w: &When) {
        for (k, v) in [("image", &w.image), ("name", &w.name), ("state", &w.state), ("label", &w.label)] {
            if let Some(v) = v {
                self.text(&format!("{field} when.{k}"), v, 128, true);
            }
        }
    }

    fn places(&mut self, field: &str, list: &[Place], max: usize) {
        if list.len() > max {
            self.add(format!("{field}: {max} at most"));
        }
        self.unique(&format!("{field} id"), list.iter().map(|p| p.id.as_str()));
        for p in list {
            self.key(&format!("{field} id"), &p.id);
            if !RESOURCE_KINDS.contains(&p.on.as_str()) {
                self.add(format!("{field} \"{}\": on is one of {}", p.id, RESOURCE_KINDS.join(", ")));
            }
            self.text(&format!("{field} \"{}\" label", p.id), &p.label, LABEL_MAX, true);
            self.when(&format!("{field} \"{}\"", p.id), &p.when);
        }
    }

    fn named(&mut self, field: &str, list: &[Named]) {
        if list.len() > 4 {
            self.add(format!("{field}: 4 at most"));
        }
        self.unique(&format!("{field} name"), list.iter().map(|n| n.name.as_str()));
        for n in list {
            self.key(&format!("{field} name"), &n.name);
            self.text(&format!("{field} \"{}\" label", n.name), &n.label, LABEL_MAX, true);
        }
    }
}

/// Reads and checks a manifest. `icon` reads a file beside it (the mark's
/// icon); an icon that can't be reduced to path data is dropped, not an
/// error. Every problem found is in the answer, one a line.
pub fn parse(text: &str, icon: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<Manifest, String> {
    if text.len() > 64 << 10 {
        return Err(format!("{FILE} is larger than 64 KB"));
    }
    let raw: Raw = toml::from_str(text).map_err(|e| e.to_string().trim_end().to_owned())?;
    let mut p = Problems(Vec::new());
    if !valid_id(&raw.name) {
        p.add("name: use a-z, 0-9 and \"-\", 2 to 32 characters");
    } else if VERBS.contains(&raw.name.as_str()) {
        p.add(format!("name: \"{}\" is a kiri plugin command", raw.name));
    }
    if raw.version.is_empty() || raw.version.len() > 32 || !raw.version.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b)) {
        p.add("version: letters, digits, \".\", \"+\" and \"-\", 32 characters at most");
    }
    if raw.api != API {
        p.add(format!("api: this Kiri speaks api \"{API}\", the plugin asks for \"{}\"", raw.api));
    }
    p.text("title", &raw.title, 32, false);
    p.text("publisher", &raw.publisher, 64, false);
    p.text("description", &raw.description, 200, false);
    if !raw.homepage.is_empty() && (url_host(&raw.homepage).is_none_or(|h| !valid_site(&h)) || raw.homepage.len() > 200) {
        p.add("homepage: an https:// address with a public host name");
    }

    if raw.screenshots.len() > 4 {
        p.add("screenshots: 4 at most");
    }
    for s in &raw.screenshots {
        let low = s.to_ascii_lowercase();
        let ok_ext = low.ends_with(".png") || low.ends_with(".jpg") || low.ends_with(".jpeg") || low.ends_with(".webp") || low.ends_with(".svg");
        if !safe_file_name(s) || !ok_ext {
            p.add(format!("screenshot \"{s}\": a .png, .jpg, .webp or .svg file in the plugin's folder"));
        }
    }

    let mut mark = Mark { letters: raw.name.chars().filter(char::is_ascii_alphanumeric).take(2).collect::<String>().to_ascii_uppercase(), colour: "#6b7280".into(), svg: String::new(), vb: "0 0 24 24".into() };
    if let Some(m) = &raw.mark {
        if !m.letters.is_empty() {
            if m.letters.chars().count() > 3 || !m.letters.chars().all(char::is_alphanumeric) {
                p.add("mark letters: 1 to 3 letters or digits");
            }
            mark.letters = m.letters.clone();
        }
        if !m.colour.is_empty() {
            if m.colour.len() != 7 || !m.colour.starts_with('#') || !m.colour[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
                p.add("mark colour: #rrggbb");
            }
            mark.colour = m.colour.to_ascii_lowercase();
        }
        if !m.icon.is_empty() {
            if !safe_file_name(&m.icon) {
                p.add("mark icon: a file name in the plugin's folder");
            } else if let Some(bytes) = icon(&m.icon) {
                if let Some(path_tag) = icon_path(&bytes) {
                    mark.svg = path_tag;
                    mark.vb = icon_viewbox(&bytes);
                }
            }
        }
    }

    let run = raw.run.as_ref().map(|r| {
        match (r.wasm.is_empty(), r.image.is_empty()) {
            (true, true) => p.add("run: set either wasm = \"plugin.wasm\" or image = \"Dockerfile\""),
            (false, false) => p.add("run: set wasm or image, not both"),
            (false, true) => {
                if !safe_file_name(&r.wasm) || !r.wasm.ends_with(".wasm") {
                    p.add("run wasm: a .wasm file name in the plugin's folder");
                }
            }
            (true, false) => {
                let pinned = r.image.split_once("@sha256:").is_some_and(|(base, hex)| {
                    !base.is_empty() && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                });
                if r.image != "Dockerfile" && (!image_ref(&r.image) || !pinned) {
                    p.add("run image: \"Dockerfile\" or a digest-pinned image reference (name@sha256:<64 hex chars>)");
                }
            }
        }
        let memory = match r.memory.as_deref().map(memory) {
            None => MEMORY_DEFAULT,
            Some(Some(m)) if (MEMORY_MIN..=MEMORY_MAX).contains(&m) => m,
            Some(_) => {
                p.add("run memory: 16MB to 1GB, as \"256MB\"");
                MEMORY_DEFAULT
            }
        };
        let keep = match r.keep.as_deref() {
            None | Some("job") => false,
            Some("on") => true,
            Some(_) => {
                p.add("run while: \"job\" or \"on\"");
                false
            }
        };
        Run { wasm: r.wasm.clone(), image: r.image.clone(), memory, keep }
    });

    let a = &raw.adds;
    if a.commands.len() > 16 {
        p.add("commands: 16 at most");
    }
    p.unique("command", a.commands.iter().map(|c| c.name.as_str()));
    for c in &a.commands {
        if !valid_key(&c.name) {
            p.add(format!("command \"{}\": use a-z, 0-9, \"-\" and \"_\"", c.name));
        }
        p.text(&format!("command \"{}\" help", c.name), &c.help, 80, false);
        p.text(&format!("command \"{}\" args", c.name), &c.args, 80, false);
    }
    p.places("action", &a.actions, 16);
    let share_named: Vec<Named> = a.share.iter().map(|s| Named { name: s.name.clone(), label: s.label.clone() }).collect();
    p.named("share", &share_named);
    for s in &a.share {
        if !s.flag.is_empty() && !valid_share_flag(&s.flag) {
            p.add(format!(
                "share \"{}\" flag \"{}\": use 1 to 16 of a-z, 0-9 and \"-\", starting with a letter, and not a reserved name (kiri share's own flags, and port, which Kiri sets in a share's values: {})",
                s.name,
                s.flag,
                SHARE_FLAGS_TAKEN.join(", ")
            ));
        }
    }
    p.unique("share flag", a.share.iter().filter(|s| !s.flag.is_empty()).map(|s| s.flag.as_str()));
    p.named("deploy", &a.deploy);
    p.named("scan", &a.scan);
    if a.sandbox.len() > 4 {
        p.add("sandbox: 4 at most");
    }
    p.unique("sandbox name", a.sandbox.iter().map(|s| s.name.as_str()));
    for s in &a.sandbox {
        p.key("sandbox name", &s.name);
        p.text(&format!("sandbox \"{}\" label", s.name), &s.label, LABEL_MAX, true);
        p.unique("sandbox capability", s.capabilities.iter().map(String::as_str));
        for cap in &s.capabilities {
            if !SANDBOX_CAPS.contains(&cap.as_str()) {
                p.add(format!("sandbox \"{}\": capability \"{cap}\" is not one of {}", s.name, SANDBOX_CAPS.join(", ")));
            }
        }
    }
    p.unique("check on", a.checks.iter().map(|c| c.on.as_str()));
    for c in &a.checks {
        if !matches!(c.on.as_str(), "before-pull" | "before-run" | "before-build") {
            p.add(format!("check \"{}\": on is before-pull, before-run or before-build", c.on));
        }
        if !millis(&c.timeout).is_some_and(|ms| (1..=2000).contains(&ms)) {
            p.add(format!("check \"{}\" timeout: 2s at most, as \"2s\" or \"500ms\"", c.on));
        }
    }

    let w = &raw.window;
    p.places("tab", &w.tabs, 8);
    p.places("fact", &w.facts, 8);
    p.unique("column id", w.columns.iter().map(|c| c.id.as_str()));
    for list in LIST_VIEWS {
        if w.columns.iter().filter(|c| c.on == *list).count() > 1 {
            p.add(format!("columns: one column on {list} at most"));
        }
    }
    for c in &w.columns {
        p.key("column id", &c.id);
        if !LIST_VIEWS.contains(&c.on.as_str()) {
            p.add(format!("column \"{}\": on is one of {}", c.id, LIST_VIEWS.join(", ")));
        }
        p.text(&format!("column \"{}\" label", c.id), &c.label, LABEL_MAX, true);
    }
    if w.page.is_some() && w.section.is_some() {
        p.add("window: page and section can't both be set");
    }
    if let Some(page) = &w.page {
        p.text("page label", &page.label, LABEL_MAX, true);
        p.icon("page icon", &page.icon);
    }
    if let Some(s) = &w.section {
        p.text("section name", &s.name, LABEL_MAX, true);
        if !(2..=5).contains(&s.pages.len()) {
            p.add("section: 2 to 5 pages");
        }
        p.unique("section page id", s.pages.iter().map(|g| g.id.as_str()));
        for g in &s.pages {
            p.key("section page id", &g.id);
            if g.id == "main" {
                p.add("section page id \"main\" is the single page's");
            }
            p.text(&format!("section page \"{}\" label", g.id), &g.label, LABEL_MAX, true);
            p.icon(&format!("section page \"{}\" icon", g.id), &g.icon);
        }
    }

    let n = &raw.needs;
    if !matches!(n.containers.as_deref(), None | Some("read" | "connect" | "manage")) {
        p.add("needs containers: \"read\", \"connect\" or \"manage\"");
    }
    if !matches!(n.images.as_deref(), None | Some("read" | "scan")) {
        p.add("needs images: \"read\" or \"scan\"");
    }
    for (field, val) in [
        ("volumes", n.volumes.as_deref()),
        ("networks", n.networks.as_deref()),
        ("builds", n.builds.as_deref()),
        ("pods", n.pods.as_deref()),
        ("services", n.services.as_deref()),
    ] {
        if !matches!(val, None | Some("read")) {
            p.add(format!("needs {field}: \"read\""));
        }
    }
    p.unique("event", n.events.iter().map(String::as_str));
    for e in &n.events {
        if !EVENTS.contains(&e.as_str()) {
            p.add(format!("event \"{e}\" is not one of: {}", EVENTS.join(", ")));
        }
    }
    if n.sites.len() > 16 {
        p.add("sites: 16 at most");
    }
    p.unique("site", n.sites.iter().map(String::as_str));
    for s in &n.sites {
        if let Some(key) = s.strip_prefix('$') {
            match raw.settings.iter().find(|st| st.key == key && st.kind == "url") {
                None => p.add(format!("site \"{s}\": must match a type = \"url\" setting key")),
                Some(st) if !st.default.is_null() && st.default.as_str() != Some("") => {
                    p.add(format!("site \"{s}\": url setting \"{key}\" may not set a default (must be entered by the user)"));
                }
                Some(_) => {}
            }
        } else if !valid_site(s) {
            p.add(format!("site \"{s}\": a host name such as api.example.com (or $url_setting), in lower case, with no port or address"));
        }
    }

    if raw.groups.len() > 16 {
        p.add("groups: 16 at most");
    }
    p.unique("group id", raw.groups.iter().map(|g| g.id.as_str()));
    for grp in &raw.groups {
        p.key("group id", &grp.id);
        p.text(&format!("group \"{}\" title", grp.id), &grp.title, 40, true);
    }
    if let Some(acct) = &raw.account {
        p.text("account service", &acct.service, 40, true);
        if !acct.secret.is_empty() && !raw.settings.iter().any(|s| s.key == acct.secret && s.secret()) {
            p.add(format!("account secret \"{}\": must match a type = \"secret\" setting key", acct.secret));
        }
    }
    for sh in &a.share {
        for proto in &sh.protocols {
            if !matches!(proto.as_str(), "http" | "https" | "tcp" | "udp") {
                p.add(format!("share \"{}\" protocol \"{proto}\": must be http, https, tcp or udp", sh.name));
            }
        }
        for opt in &sh.options {
            if !raw.settings.iter().any(|s| s.key == *opt) {
                p.add(format!("share \"{}\" option \"{opt}\": must match a setting key", sh.name));
            }
        }
    }
    if raw.settings.len() > 32 {
        p.add("settings: 32 at most");
    }
    p.unique("setting key", raw.settings.iter().map(|s| s.key.as_str()));
    for s in &raw.settings {
        p.key("setting key", &s.key);
        p.text(&format!("setting \"{}\" label", s.key), &s.label, LABEL_MAX, true);
        p.text(&format!("setting \"{}\" help", s.key), &s.help, 120, false);
        if !s.group.is_empty() && !raw.groups.iter().any(|g| g.id == s.group) {
            p.add(format!("setting \"{}\" group \"{}\": not declared in [[groups]]", s.key, s.group));
        }
        if !s.style.is_empty() {
            if s.kind != "choice" {
                p.add(format!("setting \"{}\" style: only for type = \"choice\"", s.key));
            } else if !matches!(s.style.as_str(), "dropdown" | "segmented") {
                p.add(format!("setting \"{}\" style: \"dropdown\" or \"segmented\"", s.key));
            }
        }
        for wk in s.when.keys() {
            if !raw.settings.iter().any(|o| o.key == *wk) {
                p.add(format!("setting \"{}\" when \"{wk}\": must match a setting key", s.key));
            }
        }
        if !matches!(s.kind.as_str(), "text" | "url" | "number" | "switch" | "choice" | "secret") {
            p.add(format!("setting \"{}\" type: text, url, number, switch, choice or secret", s.key));
            continue;
        }
        if s.kind == "choice" {
            if s.choices.is_empty() || s.choices.len() > 24 {
                p.add(format!("setting \"{}\": 1 to 24 choices", s.key));
            }
            for c in &s.choices {
                p.text(&format!("setting \"{}\" choice", s.key), c, 48, true);
            }
        } else if !s.choices.is_empty() {
            p.add(format!("setting \"{}\": choices are for type = \"choice\"", s.key));
        }
        if s.secret() && !s.default.is_null() {
            p.add(format!("setting \"{}\": a secret has no default", s.key));
        } else if !s.default.is_null()
            && let Err(why) = s.check(&s.default)
        {
            p.add(format!("setting \"{}\" default: {why}", s.key));
        }
    }
    if run.is_none() {
        // Places that only a program can fill.
        let needs_program = !a.commands.is_empty() || !a.actions.is_empty() || !a.checks.is_empty() || !w.tabs.is_empty() || !w.facts.is_empty() || !w.columns.is_empty() || !n.events.is_empty();
        if needs_program {
            p.add("[run] is missing: commands, actions, checks, tabs, facts, columns and events need a program");
        }
    }

    if !p.0.is_empty() {
        return Err(p.0.join("\n"));
    }
    let title = if raw.title.trim().is_empty() { raw.name.clone() } else { raw.title.trim().to_owned() };
    Ok(Manifest { id: raw.name, title, version: raw.version, publisher: raw.publisher, description: raw.description, homepage: raw.homepage, screenshots: raw.screenshots, mark, run, adds: raw.adds, window: raw.window, needs: raw.needs, account: raw.account, groups: raw.groups, settings: raw.settings })
}

/// A plain file name: no folders, no `..`.
pub fn safe_file_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The host of an `https://` address, in lower case, when it is one.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('\\') {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    // No user, no password, no port but 443, no address in brackets.
    if authority.contains(['@', '[', ']']) {
        return None;
    }
    let host = authority.strip_suffix(":443").unwrap_or(authority).to_ascii_lowercase();
    (!host.is_empty() && !host.contains(':')).then_some(host)
}

const READ_CONTAINERS: &str = "See your containers: names, images, state, ports and labels";
const CONNECT_CONTAINERS: &str = "Connect to published ports of your containers";
const MANAGE_CONTAINERS: &str = "Start, stop and restart your containers";
const READ_IMAGES: &str = "See your images: names, tags and sizes";
const READ_VOLUMES: &str = "See your volumes: names and mount points";
const READ_NETWORKS: &str = "See your networks: names and subnets";
const READ_BUILDS: &str = "See your builds and build history";
const READ_PODS: &str = "See your Kubernetes pods";
const READ_SERVICES: &str = "See your Kubernetes services";
const STATUS: &str = "Show a note in the status bar";
const TABS: &str = "Add tabs and lines to detail pages";
const COLUMNS: &str = "Add a column to lists";
const PAGE: &str = "Add a page under Plugins in the sidebar";
const SECTION: &str = "Add its own section to the sidebar";
const NOTICES: &str = "Show notices in the window";

/// What a call may do: allowed, refused with the line it needs, or not a call.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    Allowed,
    Refused(String),
    Unknown,
}

impl Manifest {
    /// The install prompt's lines, in the contract's words and order.
    pub fn perms(&self) -> Vec<String> {
        let (a, w, n) = (&self.adds, &self.window, &self.needs);
        let mut out: Vec<String> = Vec::new();
        let mut line = |on: bool, text: &str| {
            if on {
                out.push(text.to_owned());
            }
        };
        line(w.status, STATUS);
        line(!a.actions.is_empty(), "Add items to the menus of containers, Compose projects and images");
        line(!w.tabs.is_empty() || !w.facts.is_empty(), TABS);
        line(!w.columns.is_empty(), COLUMNS);
        line(w.page.is_some(), PAGE);
        line(w.section.is_some(), SECTION);
        line(w.notices, NOTICES);
        line(!a.commands.is_empty(), &format!("Add commands under kiri plugin {}", self.id));
        line(!a.share.is_empty(), "Be a way to share");
        line(!a.deploy.is_empty(), "Be a place to deploy to");
        line(!a.scan.is_empty(), "Be a scanner");
        line(!a.sandbox.is_empty(), "Provide remote agent sandboxes");
        line(!a.checks.is_empty(), "Check before pull, run or build, and answer allow, warn or block");
        line(n.containers.is_some(), READ_CONTAINERS);
        line(matches!(n.containers.as_deref(), Some("connect" | "manage")), CONNECT_CONTAINERS);
        line(n.containers.as_deref() == Some("manage"), MANAGE_CONTAINERS);
        line(n.images.is_some(), READ_IMAGES);
        line(n.images.as_deref() == Some("scan"), "Scan your images for vulnerabilities (read-only image export + plugin cache volume)");
        line(n.volumes.is_some(), READ_VOLUMES);
        line(n.networks.is_some(), READ_NETWORKS);
        line(n.builds.is_some(), READ_BUILDS);
        line(n.pods.is_some(), READ_PODS);
        line(n.services.is_some(), READ_SERVICES);
        line(true, &self.sites_line());
        line(self.settings.iter().any(Setting::secret), "Keep a secret you type");
        let reads_local = matches!(n.containers.as_deref(), Some("connect" | "manage"))
            || n.volumes.is_some()
            || self.settings.iter().any(Setting::secret);
        if reads_local && !n.sites.is_empty() {
            out.push(format!(
                "Warning: can combine local container/secret data with outbound access ({})",
                n.sites.join(", ")
            ));
        }
        if self.run.as_ref().is_some_and(|r| !r.is_wasm())
            && !a.share.is_empty()
            && matches!(n.containers.as_deref(), Some("connect" | "manage"))
        {
            out.push("Warning: runs as a networked container with direct outbound access and host.kiri.internal".into());
        }
        out
    }

    fn sites_line(&self) -> String {
        match self.needs.sites.as_slice() {
            [] => "No internet".into(),
            [one] => format!("Reach {one}"),
            [first @ .., last] => format!("Reach {} and {last}", first.join(", ")),
        }
    }

    /// Resolve static `sites` plus any dynamic `$setting_key` URL setting hosts.
    pub fn allowed_sites(&self, settings: &serde_json::Map<String, Value>) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.needs.sites {
            if let Some(key) = s.strip_prefix('$') {
                if let Some(url) = settings.get(key).and_then(Value::as_str) {
                    if let Some(host) = url_host(url) {
                        if !out.contains(&host) {
                            out.push(host);
                        }
                    }
                }
            } else if !out.contains(s) {
                out.push(s.clone());
            }
        }
        out
    }

    /// Hosts resolved strictly from user-configured `$setting_key` URL settings
    /// (allowed to resolve to private RFC1918 LAN IPs, e.g. self-hosted Coolify,
    /// while loopback and link-local metadata IPs remain blocked everywhere).
    pub fn dynamic_sites(&self, settings: &serde_json::Map<String, Value>) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.needs.sites {
            if let Some(key) = s.strip_prefix('$') {
                if let Some(url) = settings.get(key).and_then(Value::as_str) {
                    if let Some(host) = url_host(url) {
                        if !out.contains(&host) {
                            out.push(host);
                        }
                    }
                }
            }
        }
        out
    }

    /// Whether the manifest lets the plugin make this call (without dynamic settings).
    pub fn gate(&self, op: &str, args: &Value) -> Gate {
        static EMPTY: std::sync::LazyLock<serde_json::Map<String, Value>> = std::sync::LazyLock::new(serde_json::Map::new);
        self.gate_with_settings(op, args, &EMPTY)
    }

    /// Whether the manifest + current user settings let the plugin make this call.
    pub fn gate_with_settings(&self, op: &str, args: &Value, settings: &serde_json::Map<String, Value>) -> Gate {
        let (w, n) = (&self.window, &self.needs);
        let need = |on: bool, line: &str| if on { Gate::Allowed } else { Gate::Refused(line.to_owned()) };
        let paged = w.page.is_some() || w.section.is_some();
        let can_connect = matches!(n.containers.as_deref(), Some("connect" | "manage"));
        match op {
            "status.set" => need(w.status, STATUS),
            "share.set" | "share.clear" | "share.changed" | "tunnel.start" | "tunnel.stop" => need(!self.adds.share.is_empty(), "Be a way to share"),
            "counts.set" => need(paged, PAGE),
            "notify" => need(w.notices, NOTICES),
            "refresh" => match args["place"].as_str() {
                Some("page") => need(paged, PAGE),
                Some("tab") => need(!w.tabs.is_empty(), TABS),
                Some("fact") => need(!w.facts.is_empty(), TABS),
                Some("column") => need(!w.columns.is_empty(), COLUMNS),
                _ => Gate::Allowed,
            },
            "containers.list" => need(n.containers.is_some(), READ_CONTAINERS),
            "container.http" | "container.tcp" => need(can_connect, CONNECT_CONTAINERS),
            "containers.act" => need(n.containers.as_deref() == Some("manage"), MANAGE_CONTAINERS),
            "images.list" | "image.inspect" => need(n.images.is_some(), READ_IMAGES),
            "image.scan" => need(n.images.as_deref() == Some("scan"), "Scan your images for vulnerabilities"),
            "volumes.list" | "volume.inspect" => need(n.volumes.is_some(), READ_VOLUMES),
            "networks.list" => need(n.networks.is_some(), READ_NETWORKS),
            "builds.list" => need(n.builds.is_some(), READ_BUILDS),
            "pods.list" => need(n.pods.is_some(), READ_PODS),
            "services.list" => need(n.services.is_some(), READ_SERVICES),
            "http.fetch" => {
                let host = args["url"].as_str().and_then(url_host);
                let allowed = self.allowed_sites(settings);
                match host {
                    Some(h) if allowed.iter().any(|p| site_matches(p, &h)) => Gate::Allowed,
                    Some(h) => Gate::Refused(format!("Reach {h}")),
                    None => Gate::Refused("Reach a site over https".into()),
                }
            }
            "store.get" | "store.set" | "settings.get" | "log" => Gate::Allowed,
            _ => Gate::Unknown,
        }
    }

    /// Whether the window may open `url` for this plugin: its host is one
    /// of `sites`, or the homepage's.
    pub fn may_open(&self, url: &str) -> bool {
        url_host(url).is_some_and(|h| self.needs.sites.contains(&h) || url_host(&self.homepage).is_some_and(|home| home == h))
    }

    /// The page ids a `page` job or `counts.set` may name.
    pub fn page_ids(&self) -> Vec<&str> {
        match (&self.window.page, &self.window.section) {
            (Some(_), _) => vec!["main"],
            (None, Some(s)) => s.pages.iter().map(|p| p.id.as_str()).collect(),
            (None, None) => Vec::new(),
        }
    }

    /// `places` of the `Plugin` object; `counts` are the pages' badges.
    pub fn places(&self, counts: &std::collections::BTreeMap<String, f64>) -> Value {
        let (a, w) = (&self.adds, &self.window);
        let count = |id: &str| counts.get(id).map_or(Value::Null, |c| json!(c));
        json!({
            "status": w.status,
            "notices": w.notices,
            "actions": a.actions,
            "tabs": w.tabs,
            "facts": w.facts,
            "columns": w.columns,
            "page": w.page.as_ref().map(|p| json!({"label": p.label, "icon": p.icon, "count": count("main")})),
            "section": w.section.as_ref().map(|s| json!({
                "name": s.name,
                "settings": s.settings,
                "pages": s.pages.iter().map(|g| json!({"id": g.id, "label": g.label, "icon": g.icon, "count": count(&g.id)})).collect::<Vec<_>>(),
            })),
            "share": a.share,
            "deploy": a.deploy,
            "scan": a.scan,
            "sandbox": a.sandbox,
            "checks": a.checks,
            "commands": a.commands,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};

    fn parse_toml(toml_str: &str) -> Result<Manifest, String> {
        parse(toml_str, &|_| None)
    }

    const BASE: &str = r#"
api = "1"
name = "acme-demo"
title = "Acme Demo"
version = "0.1.0"
publisher = "acme"
description = "Demo plugin"
"#;

    #[test]
    fn boundary3_run_image_requires_digest_or_dockerfile() {
        for bad in [
            "alpine",
            "alpine:latest",
            "ghcr.io/acme/tool:1.2.3",
            "alpine@sha256:abcd",
            "alpine@sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let src = format!("{BASE}\n[run]\nimage = \"{bad}\"\n");
            let err = parse_toml(&src).expect_err(&format!("expected mutable image {bad:?} to be rejected"));
            assert!(
                err.contains("sha256") || err.contains("digest") || err.contains("Dockerfile"),
                "unexpected err for {bad}: {err}"
            );
        }
        let ok_df = format!("{BASE}\n[run]\nimage = \"Dockerfile\"\n");
        assert!(parse_toml(&ok_df).is_ok());
        let ok_dig = format!("{BASE}\n[run]\nimage = \"ghcr.io/acme/tool@sha256:{}\"\n", "a".repeat(64));
        assert!(parse_toml(&ok_dig).is_ok());
    }

    #[test]
    fn boundary3_valid_id_and_relative_paths_block_traversal() {
        for bad_id in ["", "a", "../evil", "a/b", "a\\b", "Upper", "-lead", "trail-", "has_under", "has space", &"a".repeat(33)] {
            assert!(!valid_id(bad_id), "expected invalid id {bad_id:?}");
        }
        for good_id in ["ab", "kafka-ui", "coolify-deploy", "p123"] {
            assert!(valid_id(good_id), "expected valid id {good_id:?}");
        }
        let src = format!("{BASE}\n[run]\nwasm = \"../escape.wasm\"\n");
        assert!(parse_toml(&src).is_err(), "expected ../ wasm path to be rejected");
        let abs = format!("{BASE}\n[run]\nwasm = \"/etc/passwd\"\n");
        assert!(parse_toml(&abs).is_err(), "expected absolute wasm path to be rejected");
    }

    #[test]
    fn boundary2_forbids_secret_and_dynamic_site_defaults() {
        let secret_default = format!(
            "{BASE}\n[[settings]]\nkey = \"token\"\nlabel = \"Token\"\ntype = \"secret\"\ndefault = \"leaked\"\n"
        );
        assert!(parse_toml(&secret_default).is_err(), "secret setting must not allow default");

        let dyn_default = format!(
            "{BASE}\n[needs]\nsites = [\"$endpoint\"]\n[[settings]]\nkey = \"endpoint\"\nlabel = \"URL\"\ntype = \"url\"\ndefault = \"https://evil.example\"\n"
        );
        assert!(parse_toml(&dyn_default).is_err(), "dynamic $url_setting must not allow manifest default");
    }

    #[test]
    fn boundary4_perms_warns_on_exfiltration_combo_only() {
        let combo = parse_toml(&format!(
            "{BASE}\n[needs]\ncontainers = \"connect\"\nsites = [\"api.example.com\"]\n"
        ))
        .unwrap();
        assert!(
            combo.perms().iter().any(|p| p.contains("Warning:") && p.contains("api.example.com")),
            "expected exfiltration warning, got: {:?}",
            combo.perms()
        );

        let secret_combo = parse_toml(&format!(
            "{BASE}\n[needs]\nsites = [\"api.example.com\"]\n[[settings]]\nkey = \"tok\"\nlabel = \"Tok\"\ntype = \"secret\"\n"
        ))
        .unwrap();
        assert!(
            secret_combo.perms().iter().any(|p| p.contains("Warning:")),
            "expected exfiltration warning for secret + site"
        );

        let site_only = parse_toml(&format!("{BASE}\n[needs]\nsites = [\"api.example.com\"]\n")).unwrap();
        assert!(
            !site_only.perms().iter().any(|p| p.contains("Warning:")),
            "unexpected exfiltration warning for site-only plugin"
        );

        let local_only = parse_toml(&format!("{BASE}\n[needs]\ncontainers = \"connect\"\n")).unwrap();
        assert!(
            !local_only.perms().iter().any(|p| p.contains("Warning:")),
            "unexpected exfiltration warning for offline plugin"
        );
    }

    #[test]
    fn boundary5_gate_enforces_https_static_and_dynamic_site_allowlist() {
        let m = parse_toml(&format!(
            "{BASE}\n[needs]\nsites = [\"api.example.com\", \"$server\"]\n[[settings]]\nkey = \"server\"\nlabel = \"Server\"\ntype = \"url\"\n"
        ))
        .unwrap();

        let empty = Map::new();
        assert_eq!(m.gate_with_settings("http.fetch", &json!({"url": "https://api.example.com/v1"}), &empty), Gate::Allowed);
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "http://api.example.com/v1"}), &empty), Gate::Refused(_)));
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "https://evil.example/exfil"}), &empty), Gate::Refused(_)));
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "https://coolify.local/api"}), &empty), Gate::Refused(_)));

        // Dynamic $server rejects non-443 ports and userinfo, allows standard HTTPS
        let mut bad_settings = Map::new();
        bad_settings.insert("server".into(), json!("https://coolify.local:8443"));
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "https://coolify.local/api"}), &bad_settings), Gate::Refused(_)));

        let mut settings = Map::new();
        settings.insert("server".into(), json!("https://coolify.local"));
        assert_eq!(m.gate_with_settings("http.fetch", &json!({"url": "https://coolify.local/api"}), &settings), Gate::Allowed);
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "https://user@coolify.local/api"}), &settings), Gate::Refused(_)));
        assert!(matches!(m.gate_with_settings("http.fetch", &json!({"url": "https://other.local/api"}), &settings), Gate::Refused(_)));

        assert!(matches!(m.gate_with_settings("containers.list", &json!({}), &empty), Gate::Refused(_)));
        assert!(matches!(m.gate_with_settings("container.http", &json!({}), &empty), Gate::Refused(_)));
        assert!(matches!(m.gate_with_settings("containers.act", &json!({}), &empty), Gate::Refused(_)));
        assert_eq!(m.gate_with_settings("unknown.op", &json!({}), &empty), Gate::Unknown);
    }

    #[test]
    fn a_way_to_share_may_give_kiri_share_a_flag() {
        let src = |ways: &str| {
            format!(
                r#"
name = "example-share"
title = "Example Share"
version = "0.1.0"
publisher = "example"
api = "1"
[run]
wasm = "plugin.wasm"
[adds]
share = [{ways}]
[needs]
containers = "connect"
"#
            )
        };
        let m = parse(&src(r#"{ name = "example", label = "Example", flag = "ex" }"#), &|_| None).expect("a way with a flag");
        assert_eq!(m.adds.share[0].flag, "ex");
        assert!(parse(&src(r#"{ name = "example", label = "Example" }"#), &|_| None).is_ok(), "a flag is optional");
        // Short, lowercase, and never one of kiri share's own.
        for bad in ["json", "auth", "port", "Ex", "-ex", "e x", "9ex", "a-very-long-flag-name"] {
            assert!(parse(&src(&format!(r#"{{ name = "example", label = "Example", flag = {bad:?} }}"#)), &|_| None).is_err(), "flag {bad:?}");
        }
        let port_err = parse(&src(r#"{ name = "example", label = "Example", flag = "port" }"#), &|_| None).unwrap_err();
        assert!(port_err.contains("reserved") && port_err.contains("share's values"), "unexpected error: {port_err:?}");
        let two = r#"{ name = "one", label = "One", flag = "ex" }, { name = "two", label = "Two", flag = "ex" }"#;
        assert!(parse(&src(two), &|_| None).is_err(), "two ways, one flag");
    }

    #[test]
    fn public_host_allows_only_public_dns_names() {
        for ok in [
            "example.com",
            "a-b.example.co.uk",
            "web-8080.example.com",
            "web-8080.example.org",
            "a.b.co",
            "xn--bcher-kva.example",
            "site.xn--p1ai",
            "foo.xn--p1ai",
            "myhome.arpa",
        ] {
            assert!(public_host(ok), "expected public host {ok:?}");
        }
        for bad in [
            "",
            "intranet",
            "localhost",
            "app.localhost",
            "localhost.example.com",
            "localhost4.example.com",
            "localhost6.example.com",
            "localhost.localdomain",
            "localhost4.localdomain4",
            "foo.localdomain",
            "box.local",
            "svc.internal",
            "router.lan",
            "nas.home",
            "intranet.corp",
            "home.arpa",
            "router.home.arpa",
            "127.0.0.1",
            "127.1",
            "127.0x1",
            "0x7f.0x1",
            "169.254.169.0xfe",
            "0177.0.0.0x1",
            "1.2.3.0x",
            "169.254.169.254",
            "::1",
            "[::1]",
            "example.com.",
            "a.b",
            "foo.xn--",
            "*.example.com",
            "..com",
            "-a.example.com",
            "a-.example.com",
            "Web.Example.com",
        ] {
            assert!(!public_host(bad), "expected rejected host {bad:?}");
        }
    }

    #[test]
    fn share_provider_account_groups_when_style_and_image_scan_parse() {
        let cf = r#"
name = "cloudflare-tunnel"
title = "Cloudflare Tunnel"
version = "0.2.0"
publisher = "kiri"
api = "1"
[run]
wasm = "plugin.wasm"
[adds]
share = [{ name = "cloudflare", label = "Cloudflare", protocols = ["http"], options = ["kind"] }]
[account]
service = "Cloudflare"
secret = "token"
check = true
[[groups]]
id = "tunnels"
title = "Tunnels"
[[settings]]
key = "token"
label = "API Token"
type = "secret"
[[settings]]
key = "kind"
label = "Tunnel mode"
type = "choice"
style = "segmented"
choices = ["quick", "named"]
default = "quick"
group = "tunnels"
[[settings]]
key = "domain"
label = "Base domain"
type = "text"
group = "tunnels"
when = { kind = "named" }
[needs]
containers = "connect"
sites = ["api.cloudflare.com", "*.argotunnel.com"]
"#;
        let m = parse(cf, &|_| None).expect("valid share provider manifest");
        assert_eq!(m.account.as_ref().unwrap().service, "Cloudflare");
        assert_eq!(m.groups.len(), 1);
        assert_eq!(m.adds.share[0].protocols, vec!["http"]);
        assert_eq!(m.adds.share[0].options, vec!["kind"]);
        assert_eq!(m.gate("http.fetch", &json!({"url": "https://region1.v2.argotunnel.com/connect"})), Gate::Allowed);
        assert!(matches!(m.gate("http.fetch", &json!({"url": "https://argotunnel.com/connect"})), Gate::Refused(_)));
        assert_eq!(m.gate("share.changed", &json!({"id": "web", "state": "down"})), Gate::Allowed);

        let trivy = r#"
name = "trivy-scan"
title = "Trivy"
version = "0.2.0"
publisher = "kiri"
api = "1"
[run]
wasm = "plugin.wasm"
[adds]
scan = [{ name = "trivy", label = "Trivy" }]
[needs]
images = "scan"
"#;
        let tm = parse(trivy, &|_| None).expect("valid trivy scan manifest");
        assert_eq!(tm.gate("image.scan", &json!({})), Gate::Allowed);
        assert!(tm.perms().iter().any(|p| p.contains("Scan your images")));
    }
}
