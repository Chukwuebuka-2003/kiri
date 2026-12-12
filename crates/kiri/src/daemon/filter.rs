//! containerd's filter grammar (`pkg/filters` in containerd v2.4.2), used by
//! `Events.Subscribe`, `Introspection.Plugins` and, in later phases, every
//! `List`. A port of its scanner, parser and quoting, so a filter means the
//! same here as against containerd:
//!
//! ```text
//! filters   := filter*            any one of them matches (OR)
//! filter    := selector ("," selector)*   all of them match (AND)
//! selector  := fieldpath (operator value)?
//! fieldpath := field ("." field)*
//! field     := quoted | [A-Za-z0-9_]+
//! operator  := "==" | "!=" | "~="
//! value     := quoted | [^\s,]+
//! quoted    := "…" (Go string syntax); /…/ and |…| also after ~=
//! ```
//!
//! A selector without an operator tests that the field is present. `~=` is a
//! regular expression, unanchored as in Go; Kiri's matcher (regex-lite) runs
//! in linear time, and patterns are limited to 1 KiB. Unlike containerd, a
//! pattern that does not compile is refused when the filter is parsed rather
//! than silently matching nothing.

use std::fmt;

/// The longest `~=` pattern accepted.
const MAX_PATTERN: usize = 1024;
/// The longest filter string accepted, and the most filters in one request:
/// a request's filters are parsed before anything else is done with it.
const MAX_FILTER: usize = 16 * 1024;
const MAX_FILTERS: usize = 256;
/// Selectors in one request, and `~=` selectors among them: each regex
/// costs memory to compile and time to match, so their number is small.
const MAX_SELECTORS: usize = 512;
const MAX_REGEXES: usize = 16;
/// The most memory one compiled pattern may take.
const REGEX_SIZE: usize = 256 * 1024;

/// Something a filter can look into: a field's value by path, and whether
/// it is present (containerd's `Adaptor`).
pub trait Fields {
    fn field(&self, path: &[String]) -> Option<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone)]
enum Op {
    Present,
    Equal(String),
    NotEqual(String),
    Matches(regex_lite::Regex),
}

#[derive(Debug, Clone)]
struct Selector {
    path: Vec<String>,
    op: Op,
}

impl Selector {
    fn matches(&self, on: &dyn Fields) -> bool {
        let value = on.field(&self.path);
        match &self.op {
            Op::Present => value.is_some(),
            Op::Equal(v) => value.as_deref() == Some(v.as_str()),
            // containerd compares the empty string for an absent field.
            Op::NotEqual(v) => value.as_deref().unwrap_or("") != v,
            Op::Matches(re) => re.is_match(value.as_deref().unwrap_or("")),
        }
    }
}

/// Parsed filters: any of them (each, all of its selectors) must match. No
/// filters (or one empty string) match everything.
#[derive(Debug, Clone)]
pub struct Filter {
    any: Vec<Vec<Selector>>,
    always: bool,
}

/// Matches everything, as no filters do.
impl Default for Filter {
    fn default() -> Self {
        Filter { any: Vec::new(), always: true }
    }
}

impl Filter {
    /// containerd's `ParseAll`.
    pub fn parse_all<S: AsRef<str>>(filters: &[S]) -> Result<Filter, ParseError> {
        if filters.len() > MAX_FILTERS {
            return Err(ParseError(format!("too many filters ({}, at most {MAX_FILTERS})", filters.len())));
        }
        if filters.is_empty() {
            return Ok(Filter::default());
        }
        let mut any = Vec::new();
        let mut always = false;
        let (mut selectors, mut regexes) = (0, 0);
        for f in filters {
            let f = f.as_ref();
            if f.len() > MAX_FILTER {
                return Err(ParseError(format!("filter of {} bytes (at most {MAX_FILTER})", f.len())));
            }
            if f.is_empty() {
                always = true;
                continue;
            }
            // Counted before parsing, which compiles each pattern: at most
            // MAX_REGEXES compiles a request (a `~=` inside a quoted value
            // counts too).
            regexes += f.matches("~=").count();
            if regexes > MAX_REGEXES {
                return Err(ParseError(format!("too many ~= selectors (at most {MAX_REGEXES})")));
            }
            let all = Parser::new(f).selectors()?;
            selectors += all.len();
            if selectors > MAX_SELECTORS {
                return Err(ParseError(format!("too many selectors (at most {MAX_SELECTORS})")));
            }
            any.push(all);
        }
        Ok(Filter { any, always })
    }

    pub fn matches(&self, on: &dyn Fields) -> bool {
        self.always || self.any.iter().any(|all| all.iter().all(|s| s.matches(on)))
    }
}

// The scanner's tokens: a character, or one of these.
const EOF: i32 = -1;
const QUOTED: i32 = -2;
const VALUE: i32 = -3;
const FIELD: i32 = -4;
const SEPARATOR: i32 = -5;
const OPERATOR: i32 = -6;
const ILLEGAL: i32 = -7;

struct Scanner<'a> {
    input: &'a str,
    /// Start of the character last read, and the position after it.
    pos: usize,
    ppos: usize,
    /// The next token is a value (an operator was just read).
    value: bool,
    err: Option<&'static str>,
}

impl<'a> Scanner<'a> {
    fn new(input: &'a str) -> Self {
        Scanner { input, pos: 0, ppos: 0, value: false, err: None }
    }

    fn next(&mut self) -> i32 {
        if self.ppos >= self.input.len() {
            self.pos = self.input.len();
            return EOF;
        }
        self.pos = self.ppos;
        let ch = self.input[self.ppos..].chars().next().unwrap_or('\0');
        self.ppos += ch.len_utf8();
        if ch == '\0' {
            self.error("unexpected null");
            return ILLEGAL;
        }
        ch as i32
    }

    fn peek(&mut self) -> i32 {
        let (pos, ppos) = (self.pos, self.ppos);
        let ch = self.next();
        self.pos = pos;
        self.ppos = ppos;
        ch
    }

    fn error(&mut self, msg: &'static str) {
        if self.err.is_none() {
            self.err = Some(msg);
        }
    }

    /// The next token: its start, kind and text.
    fn scan(&mut self) -> (usize, i32, &'a str) {
        let mut ch = self.next();
        let mut pos = self.pos;
        loop {
            let c = char_of(ch);
            return match c {
                _ if ch == EOF || ch == ILLEGAL => (self.pos, ch, ""),
                Some(q) if is_quote(q) => {
                    if !self.scan_quoted(q) {
                        return (pos, ILLEGAL, &self.input[pos..self.ppos]);
                    }
                    (pos, QUOTED, &self.input[pos..self.ppos])
                }
                Some(',' | '.') => {
                    self.value = false;
                    (pos, SEPARATOR, &self.input[pos..self.ppos])
                }
                Some('=' | '!' | '~') => {
                    while matches!(char_of(self.peek()), Some('=' | '!' | '~')) {
                        self.next();
                    }
                    self.value = true;
                    (pos, OPERATOR, &self.input[pos..self.ppos])
                }
                Some(c) if c.is_whitespace() => {
                    ch = self.next();
                    pos = self.pos;
                    continue;
                }
                Some(_) if self.value => {
                    while char_of(self.peek()).is_some_and(is_value) {
                        self.next();
                    }
                    self.value = false;
                    (pos, VALUE, &self.input[pos..self.ppos])
                }
                Some(c) if is_field(c) => {
                    while char_of(self.peek()).is_some_and(is_field) {
                        self.next();
                    }
                    (pos, FIELD, &self.input[pos..self.ppos])
                }
                _ => (self.pos, ch, ""),
            };
        }
    }

    fn scan_quoted(&mut self, quote: char) -> bool {
        let mut illegal = false;
        let mut ch = self.next();
        while char_of(ch) != Some(quote) {
            if ch == '\n' as i32 || ch < 0 {
                self.error("quoted literal not terminated");
                return false;
            }
            if ch == '\\' as i32 {
                let (c, legal) = self.scan_escape(quote);
                ch = c;
                illegal |= !legal;
            } else {
                ch = self.next();
            }
        }
        !illegal
    }

    fn scan_escape(&mut self, quote: char) -> (i32, bool) {
        let ch = self.next();
        match char_of(ch) {
            Some('a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\\') => (self.next(), true),
            Some(c) if c == quote => (self.next(), true),
            Some('0'..='7') => self.scan_digits(ch, 8, 3),
            Some('x') => {
                let c = self.next();
                self.scan_digits(c, 16, 2)
            }
            Some('u') => {
                let c = self.next();
                self.scan_digits(c, 16, 4)
            }
            Some('U') => {
                let c = self.next();
                self.scan_digits(c, 16, 8)
            }
            _ => {
                self.error("illegal escape sequence");
                (ch, false)
            }
        }
    }

    fn scan_digits(&mut self, mut ch: i32, base: u32, mut n: u32) -> (i32, bool) {
        while n > 0 && char_of(ch).and_then(|c| c.to_digit(16)).is_some_and(|d| d < base) {
            ch = self.next();
            n -= 1;
        }
        if n > 0 {
            self.error("illegal numeric escape sequence");
            return (ch, false);
        }
        (ch, true)
    }
}

fn char_of(ch: i32) -> Option<char> {
    u32::try_from(ch).ok().and_then(char::from_u32)
}

fn is_quote(c: char) -> bool {
    matches!(c, '/' | '|' | '"')
}

fn is_field(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// Go's `isValueRune`: not a comma or space, and a letter, digit, number,
/// graphic or punctuation character; in effect, anything printable.
fn is_value(c: char) -> bool {
    c != ',' && !c.is_whitespace() && !c.is_control()
}

struct Parser<'a> {
    input: &'a str,
    s: Scanner<'a>,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Parser { input, s: Scanner::new(input) }
    }

    fn err(&self, pos: usize, msg: impl fmt::Display) -> ParseError {
        if pos < self.input.len() {
            let at = self.input[pos..].chars().next().map_or(1, char::len_utf8);
            ParseError(format!("filters: parse error: [{} >|{}|< {}]: {msg}", &self.input[..pos], &self.input[pos..pos + at], &self.input[pos + at..]))
        } else {
            ParseError(format!("filters: parse error: [{}]: {msg}", self.input))
        }
    }

    fn selectors(&mut self) -> Result<Vec<Selector>, ParseError> {
        let mut all = vec![self.selector()?];
        loop {
            match self.s.peek() {
                c if c == ',' as i32 => {
                    let (pos, tok, _) = self.s.scan();
                    if tok != SEPARATOR {
                        return Err(self.err(pos, "expected a separator"));
                    }
                    all.push(self.selector()?);
                }
                EOF => return Ok(all),
                c => {
                    let what = char_of(c).map(String::from).unwrap_or_default();
                    return Err(self.err(self.s.ppos, format!("unexpected input: {what}")));
                }
            }
        }
    }

    fn selector(&mut self) -> Result<Selector, ParseError> {
        let path = self.fieldpath()?;
        let next = self.s.peek();
        if next == ',' as i32 || next == EOF {
            return Ok(Selector { path, op: Op::Present });
        }
        let (pos, tok, text) = self.s.scan();
        let op = match tok {
            OPERATOR => match text {
                "==" | "!=" | "~=" => text,
                _ => return Err(self.err(pos, format!("unsupported operator {text:?}"))),
            },
            ILLEGAL => return Err(self.err(pos, self.s.err.unwrap_or("illegal input"))),
            _ => return Err(self.err(pos, r#"expected an operator ("=="|"!="|"~=")"#)),
        };
        let value = self.value(op == "~=")?;
        let op = match op {
            "==" => Op::Equal(value),
            "!=" => Op::NotEqual(value),
            _ => {
                if value.len() > MAX_PATTERN {
                    return Err(self.err(pos, format!("pattern of {} bytes (at most {MAX_PATTERN})", value.len())));
                }
                Op::Matches(regex_lite::RegexBuilder::new(&value).size_limit(REGEX_SIZE).build().map_err(|e| self.err(pos, format!("bad pattern: {e}")))?)
            }
        };
        Ok(Selector { path, op })
    }

    fn fieldpath(&mut self) -> Result<Vec<String>, ParseError> {
        let mut path = vec![self.field()?];
        while self.s.peek() == '.' as i32 {
            let (pos, tok, _) = self.s.scan();
            if tok != SEPARATOR {
                return Err(self.err(pos, "expected a field separator (`.`)"));
            }
            path.push(self.field()?);
        }
        Ok(path)
    }

    fn field(&mut self) -> Result<String, ParseError> {
        let (pos, tok, text) = self.s.scan();
        match tok {
            FIELD => Ok(text.to_owned()),
            QUOTED => self.unquote(pos, text, false),
            ILLEGAL => Err(self.err(pos, self.s.err.unwrap_or("illegal input"))),
            _ => Err(self.err(pos, "expected field or quoted")),
        }
    }

    fn value(&mut self, alt_quotes: bool) -> Result<String, ParseError> {
        let (pos, tok, text) = self.s.scan();
        match tok {
            VALUE | FIELD => Ok(text.to_owned()),
            QUOTED => self.unquote(pos, text, alt_quotes),
            ILLEGAL => Err(self.err(pos, self.s.err.unwrap_or("illegal input"))),
            _ => Err(self.err(pos, "expected value or quoted")),
        }
    }

    fn unquote(&self, pos: usize, s: &str, alt_quotes: bool) -> Result<String, ParseError> {
        if !alt_quotes && !s.starts_with(['\'', '"']) {
            return Err(self.err(pos, "invalid quote encountered"));
        }
        unquote(s).ok_or_else(|| self.err(pos, "unquoting failed: quote syntax error"))
    }
}

/// containerd's `unquote`: Go string syntax, with `/` and `|` quoting as `"`.
fn unquote(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b[b.len() - 1] || !matches!(b[0], b'"' | b'\'' | b'|' | b'/') {
        return None;
    }
    let quote = b[0];
    let body = &s[1..s.len() - 1];
    if body.contains('\n') {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut rest = body.as_bytes();
    while let Some(&c) = rest.first() {
        if c == quote {
            return None;
        }
        if c != b'\\' {
            out.push(c);
            rest = &rest[1..];
            continue;
        }
        let e = *rest.get(1)?;
        rest = &rest[2..];
        match e {
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(11),
            b'\\' => out.push(b'\\'),
            b'x' | b'u' | b'U' => {
                let n = match e {
                    b'x' => 2,
                    b'u' => 4,
                    _ => 8,
                };
                let hex = std::str::from_utf8(rest.get(..n)?).ok()?;
                let v = u32::from_str_radix(hex, 16).ok()?;
                rest = &rest[n..];
                if e == b'x' {
                    out.push(v as u8);
                } else {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(char::from_u32(v)?.encode_utf8(&mut buf).as_bytes());
                }
            }
            b'0'..=b'7' => {
                let oct = std::str::from_utf8(rest.get(..2)?).ok()?;
                let v = u32::from_str_radix(&format!("{}{oct}", e as char), 8).ok()?;
                rest = &rest[2..];
                out.push(u8::try_from(v).ok()?);
            }
            b'\'' | b'"' | b'|' | b'/' if e == quote => out.push(e),
            _ => return None,
        }
        if quote == b'\'' && !rest.is_empty() {
            return None;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_cost_is_bounded() {
        // One 16 KiB filter of ~960 heavy patterns compiled to ~450 MiB.
        let one = "a~=(?:.{99}){99}";
        let f: String = std::iter::repeat_n(one, MAX_FILTER / (one.len() + 1)).collect::<Vec<_>>().join(",");
        let t = std::time::Instant::now();
        assert!(Filter::parse_all(&[f]).is_err(), "a filter of hundreds of heavy regexes was accepted");
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        // Many patterns just under the size limit are refused before compiling.
        let mid = "a~=(?:.{20}){20}";
        let f: String = std::iter::repeat_n(mid, MAX_FILTER / (mid.len() + 1)).collect::<Vec<_>>().join(",");
        assert!(Filter::parse_all(&[f]).is_err());
        // A single pattern whose program is huge is refused too.
        assert!(Filter::parse_all(&["a~=(?:.{999}){999}"]).is_err());
        // Ordinary ones still work.
        assert!(Filter::parse_all(&["labels.\"a\"~=^x.*$,name==b", "name~=foo|bar"]).is_ok());
    }
    use std::collections::HashMap;

    struct Obj(HashMap<&'static str, &'static str>);

    impl Fields for Obj {
        fn field(&self, path: &[String]) -> Option<String> {
            let key = path.join(".");
            self.0.iter().find(|(k, _)| **k == key).map(|(_, v)| (*v).to_owned()).filter(|v| !v.is_empty())
        }
    }

    fn obj(pairs: &[(&'static str, &'static str)]) -> Obj {
        Obj(pairs.iter().copied().collect())
    }

    fn matches(filters: &[&str], o: &Obj) -> bool {
        Filter::parse_all(filters).unwrap().matches(o)
    }

    #[test]
    fn upstream_examples() {
        // From containerd's filter_test.go.
        let a = obj(&[("name", "foo"), ("other", "bar"), ("labels.foo", "true"), ("labels.more complex label", "true")]);
        let b = obj(&[("name", "bar"), ("other", "bar")]);
        let c = obj(&[("name", "foo"), ("other", "baz"), ("labels.bar", "true")]);
        assert!(matches(&["name==foo"], &a));
        assert!(!matches(&["name==foo"], &b));
        assert!(matches(&["name!=foo"], &b));
        assert!(!matches(&["name!=foo"], &a));
        assert!(matches(&["labels.foo"], &a));
        assert!(!matches(&["labels.foo"], &c));
        assert!(matches(&[r#"labels."more complex label""#], &a));
        assert!(matches(&["name==foo,other==baz"], &c));
        assert!(!matches(&["name==foo,other==baz"], &a));
        assert!(matches(&["name~=^f"], &c));
        assert!(matches(&["name~=/[fb]o+/"], &a));
        assert!(matches(&["name~=|^b|"], &b));
        assert!(matches(&["name==bar", "name==foo"], &a), "filters are ORed");
        assert!(matches(&[], &a));
        assert!(matches(&[""], &a));
        assert!(matches(&[" name == foo"], &a), "spaces before tokens");
        assert!(Filter::parse_all(&["name==foo "]).is_err(), "but not after the last, as containerd");
        assert!(matches(&[r#"name=="foo""#], &a));
    }

    #[test]
    fn upstream_error_messages() {
        // containerd's filter_test.go, word for word.
        for (input, want) in [
            ("labels.|foo|==omg_asdf.asdf-qwer", "filters: parse error: [labels. >|||< foo|==omg_asdf.asdf-qwer]: invalid quote encountered"),
            (r#"labels.?"more complex label with \\ and \"".post==present"#, r#"filters: parse error: [labels. >|?|< "more complex label with \\ and \"".post==present]: expected field or quoted"#),
            ("name==foo,", "filters: parse error: [name==foo,]: expected field or quoted"),
            ("labels.", "filters: parse error: [labels.]: expected field or quoted"),
            ("image~=,id?=?fbaq", "filters: parse error: [image~= >|,|< id?=?fbaq]: expected value or quoted"),
            ("labels.ns/key==value", "filters: parse error: [labels.ns >|/|< key==value]: quoted literal not terminated"),
            ("labels.key==/value", "filters: parse error: [labels.key== >|/|< value]: quoted literal not terminated"),
        ] {
            assert_eq!(Filter::parse_all(&[input]).unwrap_err().to_string(), want, "{input}");
        }
        let o = obj(&[("other", "abc"), ("name", "bazo"), ("labels.foo", "omg_asdf.asdf-qwer"), ("labels.more complex label with \\ and \"", "present")]);
        assert!(matches(&[r#"other~=/[abc]{0,1}"\//,name!=foo"#], &obj(&[("other", "a\"/"), ("name", "x")])));
        assert!(matches(&["other~=/[abc]{1,2}/,name!=foo"], &o));
        assert!(matches(&["labels.foo==omg_asdf.asdf-qwer"], &o));
        assert!(matches(&[r#"labels."more complex label with \\ and \""==present"#], &o));
    }

    #[test]
    fn topics_need_double_quotes() {
        // As with containerd: a bare value cannot start with '/'.
        let e = obj(&[("topic", "/tasks/exit"), ("namespace", "moby")]);
        assert!(matches(&[r#"topic=="/tasks/exit""#], &e));
        assert!(matches(&[r#"topic~="/tasks/.*""#, "namespace==nope"], &e));
        assert!(matches(&[r#"topic~=/^\/tasks\//"#], &e));
        assert!(Filter::parse_all(&["topic==/tasks/exit"]).is_err());
        assert!(matches(&[r#"namespace==moby,topic~="^/tasks/""#], &e));
    }

    #[test]
    fn refusals() {
        for bad in [
            "name==", "==foo", "name=foo", "name===foo", "name!foo", ",name==foo", "name==foo,", "name==foo bar", r#"name=="foo"#, "name\0==foo", r#"name=="a\qb""#, "name==|x|",
            "name~=(", "a..b", ".a", "a.",
        ] {
            assert!(Filter::parse_all(&[bad]).is_err(), "{bad:?} should not parse");
        }
    }

    #[test]
    fn limits() {
        let long = format!("name~={}", "a".repeat(MAX_PATTERN + 1));
        assert!(Filter::parse_all(&[long]).is_err());
        let many = vec!["name==a"; MAX_FILTERS + 1];
        assert!(Filter::parse_all(&many).is_err());
        let huge = format!("name=={}", "a".repeat(MAX_FILTER));
        assert!(Filter::parse_all(&[huge]).is_err());
    }

    #[test]
    fn quoting() {
        assert_eq!(unquote(r#""a\"b""#).as_deref(), Some("a\"b"));
        assert_eq!(unquote(r#""\x41é\101""#).as_deref(), Some("Aé\u{41}"));
        assert_eq!(unquote(r"/a\/b/").as_deref(), Some("a/b"));
        assert_eq!(unquote(r"|a\|b|").as_deref(), Some("a|b"));
        assert_eq!(unquote(r#""a"b""#), None);
        assert_eq!(unquote(r#""\q""#), None);
        assert_eq!(unquote("\"a"), None);
        let o = obj(&[("labels.a,b", "x,y")]);
        assert!(matches(&[r#""labels"."a,b"=="x,y""#], &o));
    }

    #[test]
    fn not_equal_matches_absent_fields() {
        // containerd: `!=` compares the empty value of a missing field.
        let o = obj(&[("name", "foo")]);
        assert!(matches(&["other!=x"], &o));
        assert!(!matches(&["other==x"], &o));
    }

    #[test]
    fn regex_is_linear() {
        // A pattern that backtracks exponentially elsewhere finishes at once.
        let input: &'static str = Box::leak(format!("{}!", "a".repeat(5000)).into_boxed_str());
        let o = obj(&[("name", input)]);
        let t = std::time::Instant::now();
        assert!(!matches(&["name~=^(a+)+$"], &o));
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }
}
