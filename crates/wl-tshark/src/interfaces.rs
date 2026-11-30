//! `tshark -D` parsing and interface state.

use std::collections::HashMap;
use std::path::Path;

use wl_model::{ARPHRD_ETHER, CaptureError, Interface, SysInfo};

use crate::error::from_stderr;
use crate::netinfo;
use crate::process::{Tools, run};

/// Splits `3. eth0 (Some description)` into name and description.
fn parse_entry(line: &str) -> Option<(String, Option<String>)> {
    let (idx, rest) = line.split_once(". ")?;
    idx.trim().parse::<u32>().ok()?;
    let rest = rest.trim();
    match rest.split_once(" (") {
        Some((name, desc)) if rest.ends_with(')') => Some((
            name.to_string(),
            Some(desc.trim_end_matches(')').to_string()),
        )),
        _ => Some((rest.to_string(), None)),
    }
}

/// `oper_state` is the content of `/sys/class/net/<name>/operstate` when it exists.
pub fn parse_list(text: &str, oper_state: impl Fn(&str) -> Option<String>) -> Vec<Interface> {
    text.lines()
        .filter_map(parse_entry)
        .map(|(name, description)| {
            let loopback = name == "lo"
                || description
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case("loopback"));
            let is_up = match oper_state(&name) {
                // loopback reports "unknown" although it is usable
                Some(s) => s == "up" || s == "unknown",
                None => name == "any",
            };
            Interface {
                name,
                description,
                is_loopback: loopback,
                is_up,
                sys: SysInfo::default(),
            }
        })
        .collect()
}

fn sysfs_state(name: &str) -> Option<String> {
    if name.contains('/') {
        return None;
    }
    let p = Path::new("/sys/class/net").join(name).join("operstate");
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// What `dumpcap -D -M` knows about one Npcap adapter (Windows has no sysfs).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WinMeta {
    pub friendly: String,
    pub vendor: String,
    pub addrs: Vec<String>,
}

/// Parses `dumpcap -D -M` (a JSON array of `{ "<device>": { ... } }`) keyed by device name.
pub fn parse_win_meta(json: &str) -> HashMap<String, WinMeta> {
    let mut out = HashMap::new();
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return out;
    };
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        for (name, v) in map {
            let text = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let addrs = v
                .get("addrs")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                name.clone(),
                WinMeta {
                    friendly: text("friendly_name"),
                    vendor: text("vendor_description"),
                    addrs,
                },
            );
        }
    }
    out
}

/// A usable IPv4 address: not unspecified and not link-local.
fn has_ipv4(addrs: &[String]) -> bool {
    addrs.iter().any(|a| {
        a.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| !ip.is_unspecified() && !ip.is_link_local())
    })
}

/// Link state from the adapter's addresses (`oper_state` has no Windows equivalent here).
pub fn win_is_up(m: &WinMeta) -> bool {
    has_ipv4(&m.addrs)
}

pub fn win_is_loopback(m: &WinMeta) -> bool {
    let t = format!("{} {}", m.friendly, m.vendor).to_lowercase();
    t.contains("loopback")
}

/// Same facts the sysfs probe gives on Linux, guessed from the friendly name and vendor.
/// `devtype` carries the kind the classifier needs: `bluetooth`, `wifi-direct` (the hidden
/// "Local Area Connection* N" adapters), `ndiswan` (VPN / PPP stubs) or a hypervisor name.
pub fn win_sys_info(m: &WinMeta) -> SysInfo {
    let f = m.friendly.to_lowercase();
    let v = m.vendor.to_lowercase();
    let devtype = match () {
        () if f.contains("bluetooth") => "bluetooth",
        () if v.contains("ndiswan") => "ndiswan",
        () if f.contains('*') => "wifi-direct",
        () if v.contains("oracle") || f.contains("virtualbox") || f.contains("host-only") => {
            "virtualbox"
        }
        () if v.contains("vmware") || f.contains("vmware") => "vmware",
        () if v.contains("hyper-v") || f.contains("vethernet") || f.contains("hyper-v") => "hyperv",
        () => "",
    };
    let wireless = devtype.is_empty()
        && ["wi-fi", "wifi", "wlan", "wireless", "sans fil"]
            .iter()
            .any(|k| f.contains(k) || v.contains(k));
    SysInfo {
        present: true,
        physical: devtype.is_empty(),
        wireless,
        arphrd: ARPHRD_ETHER,
        devtype: devtype.to_string(),
        address: m
            .addrs
            .iter()
            .find(|a| has_ipv4(std::slice::from_ref(a)))
            .cloned(),
        ..SysInfo::default()
    }
}

/// Fills `list` from `dumpcap -D -M` for Npcap devices; leaves other interfaces alone.
fn apply_windows(tools: &Tools, list: &mut [Interface]) {
    if !list.iter().any(|i| i.name.starts_with("\\Device\\NPF_")) {
        return;
    }
    let Ok(out) = run(&tools.dumpcap, ["-D", "-M"]) else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let meta = parse_win_meta(&String::from_utf8_lossy(&out.stdout));
    let status = crate::win_counters::oper_status();
    for i in list {
        if let Some(m) = meta.get(&i.name) {
            i.is_loopback = win_is_loopback(m);
            // An address alone is not enough: a cable-less adapter keeps its static IP.
            let link = crate::win_counters::guid_of(&i.name).and_then(|g| status.get(&g).copied());
            i.is_up = match link {
                Some(up) => up && (win_is_up(m) || i.is_loopback),
                None => win_is_up(m) || i.is_loopback,
            };
            i.sys = win_sys_info(m);
        }
    }
}

pub fn list(tools: &Tools) -> Result<Vec<Interface>, CaptureError> {
    let out = run(&tools.tshark, ["-D"])?;
    if !out.status.success() {
        return Err(from_stderr(&String::from_utf8_lossy(&out.stderr)));
    }
    let default = netinfo::default_route();
    let mut list = parse_list(&String::from_utf8_lossy(&out.stdout), sysfs_state);
    for i in &mut list {
        i.sys = netinfo::sys_info(&i.name, default.as_deref());
    }
    apply_windows(tools, &mut list);
    #[cfg(target_os = "macos")]
    crate::mac_net::apply(&mut list);
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        "1. wlan0\n2. br-d8d (Bridge)\n3. any\n4. lo (Loopback)\n5. sshdump (SSH remote capture)\n";

    #[test]
    fn parses_names_and_descriptions() {
        let v = parse_list(SAMPLE, |n| match n {
            "wlan0" => Some("up".into()),
            "br-d8d" => Some("down".into()),
            "lo" => Some("unknown".into()),
            _ => None,
        });
        assert_eq!(v.len(), 5);
        assert_eq!(
            (v[0].name.as_str(), v[0].description.clone(), v[0].is_up),
            ("wlan0", None, true)
        );
        assert_eq!(v[1].description.as_deref(), Some("Bridge"));
        assert!(!v[1].is_up);
        assert!(v[2].is_up && !v[2].is_loopback);
        assert!(v[3].is_loopback && v[3].is_up);
        assert!(!v[4].is_up);
    }

    #[test]
    fn windows_adapters_get_real_kinds() {
        let json = r#"[
          {"\\Device\\NPF_{A}":{"friendly_name":"Wi-Fi","vendor_description":"Microsoft","addrs":["fe80::1","10.0.0.5"]}},
          {"\\Device\\NPF_{B}":{"friendly_name":"Ethernet 2","vendor_description":"Oracle","addrs":["192.168.56.1"]}},
          {"\\Device\\NPF_{C}":{"friendly_name":"Connexion au réseau local* 9","vendor_description":"NdisWan Adapter","addrs":[]}},
          {"\\Device\\NPF_{D}":{"friendly_name":"Npcap Loopback Adapter","vendor_description":"MS NDIS 6.0 LoopBack Driver","addrs":["0.0.0.0"]}},
          {"\\Device\\NPF_{E}":{"friendly_name":"Connexion réseau Bluetooth","vendor_description":"Microsoft","addrs":["fe80::2"]}},
          {"\\Device\\NPF_{F}":{"friendly_name":"Ethernet","vendor_description":"","addrs":["192.168.1.1"]}}
        ]"#;
        let m = parse_win_meta(json);
        assert_eq!(m.len(), 6);
        let wifi = &m["\\Device\\NPF_{A}"];
        assert!(win_is_up(wifi) && win_sys_info(wifi).wireless && win_sys_info(wifi).physical);
        assert_eq!(win_sys_info(&m["\\Device\\NPF_{B}"]).devtype, "virtualbox");
        assert_eq!(win_sys_info(&m["\\Device\\NPF_{C}"]).devtype, "ndiswan");
        assert!(win_is_loopback(&m["\\Device\\NPF_{D}"]));
        assert_eq!(win_sys_info(&m["\\Device\\NPF_{E}"]).devtype, "bluetooth");
        let eth = &m["\\Device\\NPF_{F}"];
        assert!(win_is_up(eth) && !win_sys_info(eth).wireless && win_sys_info(eth).physical);
        assert!(!win_is_up(&m["\\Device\\NPF_{E}"]));
    }

    #[test]
    fn ignores_noise_lines() {
        assert!(parse_list("garbage\n\n", |_| None).is_empty());
    }
}
