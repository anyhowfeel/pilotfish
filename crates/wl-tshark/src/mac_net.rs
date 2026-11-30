//! macOS network facts from `ifconfig`, `networksetup` and `netstat` (there is no sysfs).
//! The parsers are plain text functions so they are tested on every platform.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::HashMap;
use std::path::Path;

use wl_model::{ARPHRD_ETHER, Interface, SysInfo};

use crate::process::run;

/// Interface name -> rx + tx bytes from `netstat -ib` (the `<Link#n>` row of each interface).
pub fn parse_netstat_ib(text: &str) -> HashMap<String, u64> {
    let mut lines = text.lines();
    let Some(header) = lines
        .next()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
    else {
        return HashMap::new();
    };
    let (Some(i), Some(o)) = (
        header.iter().position(|h| *h == "Ibytes"),
        header.iter().position(|h| *h == "Obytes"),
    ) else {
        return HashMap::new();
    };
    // Rows without a hardware address have one column fewer, so count from the right.
    let (i_back, o_back) = (header.len() - i, header.len() - o);
    let mut out = HashMap::new();
    for line in lines {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < i_back.max(o_back) || !t.get(2).is_some_and(|n| n.starts_with("<Link#")) {
            continue;
        }
        let num = |back: usize| t[t.len() - back].parse::<u64>().ok();
        if let (Some(rx), Some(tx)) = (num(i_back), num(o_back)) {
            out.entry(t[0].trim_end_matches('*').to_string())
                .or_insert(rx.saturating_add(tx));
        }
    }
    out
}

/// Device (`en0`) -> hardware port (`Wi-Fi`) from `networksetup -listallhardwareports`.
pub fn parse_hardware_ports(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut port: Option<&str> = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("Hardware Port:") {
            port = Some(p.trim());
        } else if let (Some(d), Some(p)) = (line.strip_prefix("Device:"), port) {
            out.insert(d.trim().to_string(), p.to_string());
        }
    }
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IfFacts {
    pub up: bool,
    pub loopback: bool,
    pub address: Option<String>,
}

#[derive(Default)]
struct Block {
    name: String,
    running: bool,
    loopback: bool,
    status: Option<bool>,
    address: Option<String>,
}

impl Block {
    fn finish(self) -> (String, IfFacts) {
        // `status: active` is only printed for links that can be down; others use RUNNING.
        let up = self.status.unwrap_or(self.running);
        (
            self.name,
            IfFacts {
                up,
                loopback: self.loopback,
                address: self.address,
            },
        )
    }
}

/// Facts per interface from `ifconfig -a`.
pub fn parse_ifconfig(text: &str) -> HashMap<String, IfFacts> {
    let mut out = HashMap::new();
    let mut cur: Option<Block> = None;
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) && line.contains(": flags=") {
            if let Some(b) = cur.take() {
                let (n, f) = b.finish();
                out.insert(n, f);
            }
            let flags = line.split('<').nth(1).unwrap_or_default();
            cur = Some(Block {
                name: line.split(':').next().unwrap_or_default().to_string(),
                running: flags.contains("RUNNING"),
                loopback: flags.contains("LOOPBACK"),
                ..Block::default()
            });
        } else if let Some(b) = cur.as_mut() {
            let l = line.trim();
            if let Some(s) = l.strip_prefix("status:") {
                b.status = Some(s.trim() == "active");
            } else if let Some(r) = l.strip_prefix("inet ") {
                let ip = r.split_whitespace().next().unwrap_or_default();
                if b.address.is_none() && !ip.starts_with("169.254.") {
                    b.address = Some(ip.to_string());
                }
            }
        }
    }
    if let Some(b) = cur {
        let (n, f) = b.finish();
        out.insert(n, f);
    }
    out
}

/// Interface that carries the default route, from `route -n get default`.
pub fn parse_default_route(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(|s| s.trim().to_string())
}

/// `port` is the hardware port name when `networksetup` knows the device.
pub fn mac_sys_info(
    name: &str,
    port: Option<&str>,
    facts: &IfFacts,
    default_iface: Option<&str>,
) -> SysInfo {
    let p = port.unwrap_or_default().to_lowercase();
    let starts = |keys: &[&str]| keys.iter().any(|k| name.starts_with(k));
    let devtype = match () {
        () if p.contains("bluetooth") => "bluetooth",
        () if p.contains("bridge") || name.starts_with("bridge") => "bridge",
        () if starts(&["utun", "ipsec", "ppp"]) => "vpn",
        () if starts(&["awdl", "llw"]) => "awdl",
        () if starts(&["gif", "stf", "anpi", "ap", "vmenet", "vnic", "feth", "p2p"]) => "virtual",
        () => "",
    };
    let wireless = devtype.is_empty()
        && ["wi-fi", "wifi", "airport", "wlan"]
            .iter()
            .any(|k| p.contains(k));
    let physical = devtype.is_empty() && (port.is_some() || name.starts_with("en"));
    SysInfo {
        present: true,
        physical,
        wireless,
        arphrd: ARPHRD_ETHER,
        devtype: devtype.to_string(),
        default_route: default_iface == Some(name),
        address: facts.address.clone(),
        ..SysInfo::default()
    }
}

fn out_text(tool: &str, args: &[&str]) -> String {
    run(Path::new(tool), args)
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Fills `sys`, `is_up` and `is_loopback` for every interface `ifconfig` knows about.
pub fn apply(list: &mut [Interface]) {
    let facts = parse_ifconfig(&out_text("/sbin/ifconfig", &["-a"]));
    if facts.is_empty() {
        return;
    }
    let ports = parse_hardware_ports(&out_text(
        "/usr/sbin/networksetup",
        &["-listallhardwareports"],
    ));
    let default = parse_default_route(&out_text("/sbin/route", &["-n", "get", "default"]));
    for i in list {
        if let Some(f) = facts.get(&i.name) {
            i.is_up = f.up;
            i.is_loopback = i.is_loopback || f.loopback;
            i.sys = mac_sys_info(
                &i.name,
                ports.get(&i.name).map(String::as_str),
                f,
                default.as_deref(),
            );
        }
    }
}

pub fn counters(names: &[String]) -> HashMap<String, u64> {
    let all = parse_netstat_ib(&out_text("/usr/sbin/netstat", &["-ib"]));
    names
        .iter()
        .filter_map(|n| Some((n.clone(), *all.get(n)?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSTAT: &str = "\
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                         100     0       5000      100     0       6000     0
lo0        16384 127           127.0.0.1          100     -       5000      100     -       6000     -
en0        1500  <Link#6>      a4:83:e7:00:00:01  2000    0     900000     1500     0     100000     0
en0        1500  192.168.1     192.168.1.20       2000    -     900000     1500     -     100000     -
utun3*     1380  <Link#9>                          10     0        700       12     0        800     0
";
    const IFCONFIG: &str = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether a4:83:e7:00:00:01
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: active
en1: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
\tstatus: inactive
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 10.8.0.2 --> 10.8.0.2 netmask 0xffffffff
";

    #[test]
    fn netstat_counts_come_from_the_link_row() {
        let m = parse_netstat_ib(NETSTAT);
        assert_eq!(m["lo0"], 11000);
        assert_eq!(m["en0"], 1_000_000);
        assert_eq!(m["utun3"], 1500);
    }

    #[test]
    fn ifconfig_state_and_addresses() {
        let m = parse_ifconfig(IFCONFIG);
        assert!(m["lo0"].loopback && m["lo0"].up);
        assert!(m["en0"].up && m["en0"].address.as_deref() == Some("192.168.1.20"));
        assert!(!m["en1"].up);
        assert!(m["utun3"].up);
    }

    #[test]
    fn hardware_ports_and_default_route() {
        let p = parse_hardware_ports(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa\n\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n",
        );
        assert_eq!(p["en0"], "Wi-Fi");
        assert_eq!(p["bridge0"], "Thunderbolt Bridge");
        assert_eq!(
            parse_default_route("   route to: default\n  interface: en0\n"),
            Some("en0".into())
        );
    }

    #[test]
    fn mac_kinds() {
        let f = IfFacts::default();
        let wifi = mac_sys_info("en0", Some("Wi-Fi"), &f, Some("en0"));
        assert!(wifi.wireless && wifi.physical && wifi.default_route);
        assert!(mac_sys_info("en5", Some("USB 10/100/1000 LAN"), &f, None).physical);
        assert_eq!(mac_sys_info("utun3", None, &f, None).devtype, "vpn");
        assert_eq!(mac_sys_info("awdl0", None, &f, None).devtype, "awdl");
        assert_eq!(
            mac_sys_info("bridge0", Some("Thunderbolt Bridge"), &f, None).devtype,
            "bridge"
        );
        assert_eq!(
            mac_sys_info("en6", Some("Bluetooth PAN"), &f, None).devtype,
            "bluetooth"
        );
    }
}
