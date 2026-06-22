//! Per-user IP whitelist with CIDR notation support.
//!
//! Mirrors the Python `IPWhitelist` semantics:
//!   * empty whitelist = allow all
//!   * entries can be single IPs (`192.168.1.50`) or CIDR (`10.0.0.0/8`)
//!   * both IPv4 and IPv6 are supported

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Debug, Clone, Default)]
pub struct IpWhitelist {
    /// Original string entries (kept for display / serialization).
    entries: Vec<String>,
    /// Parsed networks for fast lookup.
    nets: Vec<IpNet>,
}

impl IpWhitelist {
    pub fn new(entries: Vec<String>) -> Self {
        let mut nets = Vec::with_capacity(entries.len());
        for e in &entries {
            if let Ok(net) = parse_entry(e) {
                nets.push(net);
            }
            // silently skip invalid entries (matches Python behavior)
        }
        Self { entries, nets }
    }

    /// Empty whitelist ⇒ allow all.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        self.nets.iter().any(|net| net.contains(ip))
    }

    pub fn is_allowed_str(&self, ip: &str) -> bool {
        match ip.parse::<IpAddr>() {
            Ok(addr) => self.is_allowed(&addr),
            Err(_) => false,
        }
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }
}

fn parse_entry(s: &str) -> Result<IpNet, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.contains('/') {
        Ok(s.parse::<IpNet>()?)
    } else {
        // single IP → /32 or /128
        let addr: IpAddr = s.parse()?;
        Ok(match addr {
            IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32)?),
            IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_allows_all() {
        let wl = IpWhitelist::new(vec![]);
        assert!(wl.is_allowed_str("1.2.3.4"));
        assert!(wl.is_allowed_str("::1"));
    }

    #[test]
    fn cidr_v4() {
        let wl = IpWhitelist::new(vec!["10.0.0.0/8".into()]);
        assert!(wl.is_allowed_str("10.1.2.3"));
        assert!(!wl.is_allowed_str("11.0.0.1"));
    }

    #[test]
    fn single_ip() {
        let wl = IpWhitelist::new(vec!["192.168.1.50".into()]);
        assert!(wl.is_allowed_str("192.168.1.50"));
        assert!(!wl.is_allowed_str("192.168.1.51"));
    }

    #[test]
    fn ipv6() {
        let wl = IpWhitelist::new(vec!["2001:db8::/32".into()]);
        assert!(wl.is_allowed_str("2001:db8::1"));
        assert!(!wl.is_allowed_str("2001:db9::1"));
    }
}
