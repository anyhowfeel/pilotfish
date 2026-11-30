//! Per-adapter byte counters on Windows. The project forbids `unsafe`, so instead of calling
//! `GetIfTable2` a hidden PowerShell streams `<adapter GUID> <rx+tx bytes>` once a second.
//! It starts on first use and stops itself when pilotfish exits.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};

const NPF: &str = "\\Device\\NPF_";

/// One `GUID bytes` line; the key is the upper-case `{GUID}`.
pub fn parse_line(line: &str) -> Option<(String, u64)> {
    let (id, bytes) = line.trim().split_once(' ')?;
    Some((id.to_uppercase(), bytes.trim().parse().ok()?))
}

/// `\Device\NPF_{GUID}` -> `{GUID}` (upper case).
pub fn guid_of(device: &str) -> Option<String> {
    Some(device.strip_prefix(NPF)?.to_uppercase())
}

/// `{GUID} Up|Down|...` lines -> adapter is operationally up.
pub fn parse_status(text: &str) -> HashMap<String, bool> {
    text.lines()
        .filter_map(|l| {
            let (id, st) = l.trim().split_once(' ')?;
            Some((id.to_uppercase(), st.trim() == "Up"))
        })
        .collect()
}

/// Operational status of every adapter, keyed by upper-case `{GUID}` (empty on failure).
pub fn oper_status() -> HashMap<String, bool> {
    let script = "foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())                   { '{0} {1}' -f $n.Id, $n.OperationalStatus }";
    crate::process::run(
        std::path::Path::new("powershell.exe"),
        ["-NoProfile", "-NonInteractive", "-Command", script],
    )
    .ok()
    .map(|o| parse_status(&String::from_utf8_lossy(&o.stdout)))
    .unwrap_or_default()
}

type Shared = Arc<Mutex<HashMap<String, u64>>>;

fn spawn() -> Shared {
    let shared: Shared = Arc::default();
    let script = format!(
        "while (Get-Process -Id {} -ErrorAction SilentlyContinue) {{ \
         foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {{ \
         try {{ $s = $n.GetIPStatistics(); '{{0}} {{1}}' -f $n.Id, ($s.BytesReceived + $s.BytesSent) }} catch {{}} }}; \
         ''; Start-Sleep -Seconds 1 }}",
        std::process::id()
    );
    let mut cmd = crate::process::command("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn()
        && let Some(out) = child.stdout.take()
    {
        let sink = Arc::clone(&shared);
        std::thread::spawn(move || {
            let mut batch = HashMap::new();
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if line.trim().is_empty() {
                    *sink.lock().unwrap_or_else(|e| e.into_inner()) = std::mem::take(&mut batch);
                } else if let Some((k, v)) = parse_line(&line) {
                    batch.insert(k, v);
                }
            }
            let _ = child.wait();
        });
    }
    shared
}

pub fn counters(names: &[String]) -> HashMap<String, u64> {
    static STREAM: OnceLock<Shared> = OnceLock::new();
    let all = STREAM
        .get_or_init(spawn)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    names
        .iter()
        .filter_map(|n| Some((n.clone(), *all.get(&guid_of(n)?)?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_and_device_names_use_the_same_key() {
        let (k, v) = parse_line("{8e5590ba-5d6d-4f31-8837-1ab7752847ad} 123456").expect("line");
        assert_eq!(v, 123_456);
        assert_eq!(
            guid_of("\\Device\\NPF_{8E5590BA-5D6D-4F31-8837-1AB7752847AD}").as_deref(),
            Some(k.as_str())
        );
        assert!(parse_line("garbage").is_none());
        let st = parse_status(
            "{aa-1} Up
{BB-2} Down
{cc-3} Dormant
",
        );
        assert!(st["{AA-1}"] && !st["{BB-2}"] && !st["{CC-3}"]);
    }
}
