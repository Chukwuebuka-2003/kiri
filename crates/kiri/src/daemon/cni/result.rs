//! CNI result types, raw-byte preservation, and go-cni IP selection (Piece 4b-2, m2, m6).
//!
//! A plugin's raw JSON result bytes are preserved verbatim in its own `cniVersion`
//! (for `prevResult` chaining and on-disk caching). IP extraction operates on a
//! private parsed copy following go-cni's interface-index and IPv4-first rules.

use std::net::IpAddr;
use serde_json::Value;

pub const SUPPORTED_VERSIONS: [&str; 5] = ["0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0"];
pub const ERR_TRY_AGAIN_LATER: u32 = 11;

/// Raw CNI result keeping the plugin's exact output bytes and declared `cniVersion`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawResult {
    pub cni_version: String,
    pub raw: Vec<u8>,
}

impl RawResult {
    /// Validate that `raw` is UTF-8 JSON object with a supported `cniVersion`
    /// without rewriting or normalizing its bytes.
    pub fn from_bytes(raw: Vec<u8>) -> Result<Self, String> {
        let s = std::str::from_utf8(&raw).map_err(|e| format!("CNI result is not UTF-8: {e}"))?;
        let val: Value = serde_json::from_str(s).map_err(|e| format!("invalid CNI result JSON: {e}"))?;
        let obj = val.as_object().ok_or_else(|| "CNI result must be a JSON object".to_string())?;
        let ver = obj
            .get("cniVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| "CNI result missing string cniVersion".to_string())?;
        if !SUPPORTED_VERSIONS.contains(&ver) {
            return Err(format!("unsupported CNI result version {ver:?}"));
        }
        Ok(Self { cni_version: ver.to_string(), raw })
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.raw).expect("validated UTF-8")
    }

    /// Parse a private JSON copy for inspection or `prevResult` embedding.
    pub fn to_json_value(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.raw).map_err(|e| format!("parse cached CNI result: {e}"))
    }

    /// Extract pod IPs for `ifname` (usually `"eth0"`) using go-cni's selection rules.
    pub fn select_ips(&self, ifname: &str) -> Result<PodIps, String> {
        parse_and_select_ips(&self.raw, ifname)
    }
}

/// Primary and additional pod IPs selected from a CNI result (m6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodIps {
    pub primary: Option<String>,
    pub additional: Vec<String>,
}

impl PodIps {
    pub fn all(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(usize::from(self.primary.is_some()) + self.additional.len());
        if let Some(ref p) = self.primary { out.push(p.as_str()); }
        for a in &self.additional { out.push(a.as_str()); }
        out
    }
}

/// Structured CNI error payload (`{"cniVersion","code","msg","details"}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CniError {
    pub code: u32,
    pub msg: String,
    pub details: String,
}

impl CniError {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let val: Value = serde_json::from_slice(bytes).ok()?;
        let obj = val.as_object()?;
        let code = obj.get("code")?.as_u64()? as u32;
        let msg = obj.get("msg").and_then(Value::as_str).unwrap_or("").to_string();
        let details = obj.get("details").and_then(Value::as_str).unwrap_or("").to_string();
        Some(Self { code, msg, details })
    }

    pub fn is_try_again_later(&self) -> bool {
        self.code == ERR_TRY_AGAIN_LATER
    }
}

struct Iface {
    name: String,
    sandbox: String,
}

/// Parse a private copy of `raw` (CNI 0.3.0..=1.1.0) and pick pod IPs for `ifname`.
///
/// Follows go-cni's rule:
/// - An IP whose `interface` index is absent belongs to `eth0`.
/// - An `interface` index out of bounds of `interfaces` is an error.
/// - The first IPv4 on `ifname` is primary; remaining IPs go in `additional`
///   (if there is no IPv4, the first IPv6 is primary).
pub fn parse_and_select_ips(raw: &[u8], ifname: &str) -> Result<PodIps, String> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid CNI result JSON: {e}"))?;
    let obj = val.as_object().ok_or_else(|| "CNI result must be a JSON object".to_string())?;
    if let Some(ver) = obj.get("cniVersion").and_then(Value::as_str) {
        if !SUPPORTED_VERSIONS.contains(&ver) {
            return Err(format!("unsupported CNI result version {ver:?}"));
        }
    }

    let mut ifaces = Vec::new();
    if let Some(arr) = obj.get("interfaces").and_then(Value::as_array) {
        for item in arr {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let sandbox = item.get("sandbox").and_then(Value::as_str).unwrap_or("").to_string();
            ifaces.push(Iface { name, sandbox });
        }
    }
    let has_sandboxed_ifname = ifaces.iter().any(|i| i.name == ifname && !i.sandbox.is_empty());

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Some(arr) = obj.get("ips").and_then(Value::as_array) {
        for item in arr {
            let addr_str = item
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| "CNI IP entry missing address".to_string())?;
            let ip = parse_cidr_ip(addr_str)?;

            let belongs = match item.get("interface") {
                None | Some(Value::Null) => ifname == "eth0",
                Some(v) => {
                    let idx = v
                        .as_u64()
                        .ok_or_else(|| format!("invalid CNI interface index {v}"))? as usize;
                    let iface = ifaces.get(idx).ok_or_else(|| {
                        format!("CNI IP interface index {idx} out of range (len {})", ifaces.len())
                    })?;
                    iface.name == ifname && (!has_sandboxed_ifname || !iface.sandbox.is_empty())
                }
            };
            if !belongs {
                continue;
            }
            let ip_s = ip.to_string();
            match ip {
                IpAddr::V4(_) if !v4.contains(&ip_s) => v4.push(ip_s),
                IpAddr::V6(_) if !v6.contains(&ip_s) => v6.push(ip_s),
                _ => {}
            }
        }
    }

    let mut ordered = v4;
    ordered.extend(v6);
    if ordered.is_empty() {
        return Ok(PodIps::default());
    }
    let primary = Some(ordered.remove(0));
    Ok(PodIps { primary, additional: ordered })
}

fn parse_cidr_ip(addr: &str) -> Result<IpAddr, String> {
    let (ip_part, prefix_part) = match addr.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (addr, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("invalid CNI IP address {addr:?}"))?;
    if let Some(p) = prefix_part {
        let bits: u8 = p.parse().map_err(|_| format!("invalid CNI CIDR prefix in {addr:?}"))?;
        let max = match ip { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 };
        if bits > max {
            return Err(format!("CNI CIDR prefix /{bits} out of range for {addr:?}"));
        }
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_031_result_and_selects_ips() {
        let raw = br#"{"cniVersion":"0.3.1","interfaces":[{"name":"eth0","sandbox":"/run/netns/kiri-1"}],"ips":[{"version":"4","address":"10.244.0.5/24","interface":0}]}"#;
        let res = RawResult::from_bytes(raw.to_vec()).expect("valid 0.3.1");
        assert_eq!(res.cni_version, "0.3.1");
        assert_eq!(res.raw, raw, "raw bytes must stay untouched");
        let ips = res.select_ips("eth0").expect("select_ips");
        assert_eq!(ips.primary.as_deref(), Some("10.244.0.5"));
        assert!(ips.additional.is_empty());
    }

    #[test]
    fn dual_stack_100_picks_ipv4_primary_and_ipv6_additional() {
        let raw = br#"{
            "cniVersion": "1.0.0",
            "interfaces": [
                {"name": "veth1234", "mac": "aa:bb:cc:dd:ee:ff"},
                {"name": "eth0", "mac": "11:22:33:44:55:66", "sandbox": "/run/netns/kiri-2"}
            ],
            "ips": [
                {"address": "fd00::5/64", "interface": 1},
                {"address": "10.244.1.9/24", "interface": 1}
            ]
        }"#;
        let ips = parse_and_select_ips(raw, "eth0").unwrap();
        assert_eq!(ips.primary.as_deref(), Some("10.244.1.9"));
        assert_eq!(ips.additional, vec!["fd00::5".to_string()]);
        assert_eq!(ips.all(), vec!["10.244.1.9", "fd00::5"]);
    }

    #[test]
    fn absent_interface_belongs_to_eth0_and_oob_index_errors() {
        let absent = br#"{"cniVersion":"0.3.1","ips":[{"version":"4","address":"10.1.0.2/24"}]}"#;
        let ips = parse_and_select_ips(absent, "eth0").unwrap();
        assert_eq!(ips.primary.as_deref(), Some("10.1.0.2"));
        assert_eq!(parse_and_select_ips(absent, "eth1").unwrap().primary, None);

        let oob = br#"{"cniVersion":"1.0.0","interfaces":[{"name":"eth0"}],"ips":[{"address":"10.1.0.3/24","interface":2}]}"#;
        let err = parse_and_select_ips(oob, "eth0").unwrap_err();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn parses_cni_error_and_detects_try_again_later() {
        let raw = br#"{"cniVersion":"1.0.0","code":11,"msg":"try again later","details":"ipam busy"}"#;
        let err = CniError::parse(raw).expect("parse CniError");
        assert_eq!(err.code, 11);
        assert!(err.is_try_again_later());
        assert_eq!(err.msg, "try again later");
        assert_eq!(err.details, "ipam busy");
    }
}
