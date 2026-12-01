//! Extra checks for the AI incident assistant.
//!
//! The operator lists them per monitor, one per line:
//!
//! ```text
//! tcp 1.1.1.1:443 Internet via Cloudflare
//! ping 192.168.1.1 Office router
//! http https://example.org Third-party site
//! ```
//!
//! When the monitor is confirmed DOWN they run once, in parallel, and their results are handed to
//! the assistant next to the failure, so it can tell "only this service" from "the whole network".
//! The assistant itself never chooses a target: it cannot add, change or run anything outside this
//! operator-written list, so a prompt-injected failure message cannot make this server probe
//! anything. At most six lines, five seconds each, no credentials in URLs, no request body.

use crate::db::Monitor;
use crate::{checks, web};
use std::time::Duration;

pub const MAX_PROBES: usize = 6;
const PROBE_SECS: u64 = 5;

#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    pub kind: &'static str,
    pub target: String,
    pub port: i64,
    pub label: String,
}

impl Probe {
    /// `host:port`, host or URL, as the operator wrote it.
    pub fn address(&self) -> String {
        if self.kind == "tcp" {
            format!("{}:{}", self.target, self.port)
        } else {
            self.target.clone()
        }
    }
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub probe: Probe,
    pub ok: bool,
    pub ms: Option<i64>,
    /// Short reason when the check failed.
    pub note: String,
}

fn split_host_port(t: &str) -> Option<(&str, i64)> {
    let (host, ps) = if let Some(rest) = t.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        let (h, p) = t.rsplit_once(':')?;
        if h.contains(':') {
            return None; // an IPv6 address needs brackets: [::1]:443
        }
        (h, p)
    };
    let port: i64 = ps.parse().ok()?;
    ((1..=65535).contains(&port) && web::valid_host(host)).then_some((host, port))
}

/// Parses and validates the text of the field. Empty lines and lines starting with `#` are ignored.
pub fn parse(text: &str) -> Result<Vec<Probe>, String> {
    let mut v: Vec<Probe> = vec![];
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if v.len() >= MAX_PROBES {
            return Err(format!("At most {MAX_PROBES} extra checks are allowed."));
        }
        let shown: String = line.chars().take(40).collect();
        let bad = || {
            format!(
                "Extra check \"{shown}\" must look like: tcp host:port, ping host or http https://address, then an optional label."
            )
        };
        let mut w = line.split_whitespace();
        let kind = w.next().unwrap_or("").to_ascii_lowercase();
        let target = w.next().ok_or_else(bad)?;
        let label = w.collect::<Vec<_>>().join(" ");
        if label.chars().count() > 60 || label.chars().any(char::is_control) {
            return Err(format!(
                "The label of \"{shown}\" is limited to 60 characters."
            ));
        }
        let label = if label.is_empty() {
            format!("check {}", v.len() + 1)
        } else {
            label
        };
        let probe = match kind.as_str() {
            "tcp" => {
                let (h, port) = split_host_port(target).ok_or_else(bad)?;
                Probe {
                    kind: "tcp",
                    target: h.to_string(),
                    port,
                    label,
                }
            }
            "ping" => {
                if !web::valid_host(target) {
                    return Err(bad());
                }
                Probe {
                    kind: "ping",
                    target: target.to_string(),
                    port: 0,
                    label,
                }
            }
            "http" => {
                let u = reqwest::Url::parse(target).map_err(|_| bad())?;
                if !matches!(u.scheme(), "http" | "https")
                    || u.host_str().is_none()
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || target.len() > 512
                {
                    return Err(bad());
                }
                Probe {
                    kind: "http",
                    target: target.to_string(),
                    port: 0,
                    label,
                }
            }
            _ => return Err(bad()),
        };
        v.push(probe);
    }
    Ok(v)
}

fn short(e: &str) -> String {
    let t: String = e
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(120)
        .collect();
    t.trim().to_string()
}

/// Runs every probe at once. `parent` only lends its network route (e.g. via Tailscale).
pub async fn run_all(parent: &Monitor, probes: &[Probe]) -> Vec<Outcome> {
    let mut jobs = Vec::with_capacity(probes.len());
    for p in probes.iter().take(MAX_PROBES) {
        let mut m = Monitor::blank();
        m.kind = p.kind.to_string();
        m.target = p.target.clone();
        m.port = p.port;
        m.timeout = PROBE_SECS as i64;
        m.net = parent.net;
        m.expect = "200-399".into();
        m.follow = false; // a redirect is a reply; never follow it to somewhere else
        let p = p.clone();
        jobs.push(tokio::spawn(async move {
            let r =
                tokio::time::timeout(Duration::from_secs(PROBE_SECS + 3), checks::run(&m)).await;
            match r {
                Ok(Ok((ms, _, _))) => Outcome {
                    probe: p,
                    ok: true,
                    ms: Some(ms),
                    note: String::new(),
                },
                Ok(Err(e)) => Outcome {
                    probe: p,
                    ok: false,
                    ms: None,
                    note: short(&e),
                },
                Err(_) => Outcome {
                    probe: p,
                    ok: false,
                    ms: None,
                    note: "timed out".into(),
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(jobs.len());
    for (j, p) in jobs.into_iter().zip(probes) {
        out.push(j.await.unwrap_or_else(|_| Outcome {
            probe: p.clone(),
            ok: false,
            ms: None,
            note: "check did not finish".into(),
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_three_kinds() {
        let p = parse("tcp 1.1.1.1:443 Internet via Cloudflare\n# note\n\nping router.lan\nhttp https://example.org/health Site\ntcp [::1]:22 v6").unwrap();
        assert_eq!(p.len(), 4);
        assert_eq!(
            (p[0].kind, p[0].target.as_str(), p[0].port),
            ("tcp", "1.1.1.1", 443)
        );
        assert_eq!(p[0].label, "Internet via Cloudflare");
        assert_eq!(p[1].label, "check 2");
        assert_eq!(p[2].address(), "https://example.org/health");
        assert_eq!((p[3].target.as_str(), p[3].port), ("::1", 22));
    }

    #[test]
    fn rejects_bad_lines() {
        for bad in [
            "tcp 1.1.1.1",
            "tcp 1.1.1.1:0",
            "tcp 1.1.1.1:70000",
            "tcp ::1:443",
            "ping",
            "ping -c5",
            "ping a b\u{7}c",
            "http ftp://example.org",
            "http https://user:pw@example.org",
            "http example.org",
            "udp 1.1.1.1:53",
            "ssh host",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&"ping 1.1.1.1\n".repeat(MAX_PROBES + 1)).is_err());
        assert!(parse(&"ping 1.1.1.1\n".repeat(MAX_PROBES)).is_ok());
        assert!(parse(&format!("ping 1.1.1.1 {}", "x".repeat(61))).is_err());
    }

    #[tokio::test]
    async fn open_and_closed_ports_are_reported() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = l.local_addr().unwrap().port();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        let closed = {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap().port()
        };
        let p = parse(&format!(
            "tcp 127.0.0.1:{open} up\ntcp 127.0.0.1:{closed} down"
        ))
        .unwrap();
        let r = run_all(&Monitor::blank(), &p).await;
        assert!(r[0].ok && r[0].ms.is_some());
        assert!(!r[1].ok && !r[1].note.is_empty());
    }
}
