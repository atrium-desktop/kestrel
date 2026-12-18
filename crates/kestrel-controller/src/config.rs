// SPDX-License-Identifier: LGPL-2.1-or-later

//! Configuration for [`crate::Controller`].

use std::time::Duration;

pub use kestrel_machines::hotspot::HotspotConfig;
pub use kestrel_machines::p2p::SessionConfig;
pub use kestrel_machines::station::StationConfig;
use kestrel_model::{GoIntent, InterfaceName, Ipv4Net};

use crate::subnet::SubnetAllocator;

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub station: StationConfig,
    pub session: SessionConfig,
    pub hotspot: HotspotConfig,
    /// Candidate subnets for links Kestrel serves addresses on.
    pub subnet_pool: Vec<Ipv4Net>,
    /// Wi-Fi Direct device name advertised to peers.
    pub p2p_device_name: String,
    pub default_go_intent: GoIntent,
    /// Upper bound on waiting for an agent (secret prompt, peer
    /// authorization).
    pub agent_timeout: Duration,
    pub wireless_enabled: bool,
    /// Optional administrator-configured preferred wireless interface.
    pub default_device: Option<InterfaceName>,
    /// Optional initial hardware rfkill state read before startup (`None`
    /// queries `WlanProvider::hardware_enabled`).
    pub hardware_enabled: Option<bool>,
}

/// Default Wi-Fi Direct device name: the host's system hostname (truncated to
/// the 32-byte WPS Device Name limit with control characters removed), or
/// `"Kestrel"` when the hostname is unavailable or empty.
pub fn default_p2p_device_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .and_then(|raw| sanitize_p2p_device_name(&raw))
        .unwrap_or_else(|| "Kestrel".to_owned())
}

fn sanitize_p2p_device_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.trim().chars().filter(|ch| !ch.is_control()).collect();
    if cleaned.is_empty() || cleaned == "(none)" {
        return None;
    }
    let mut end = cleaned.len().min(32);
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = cleaned[..end].trim();
    (!truncated.is_empty()).then(|| truncated.to_owned())
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            station: StationConfig::default(),
            session: SessionConfig::default(),
            hotspot: HotspotConfig::default(),
            subnet_pool: SubnetAllocator::default_pool(),
            p2p_device_name: default_p2p_device_name(),
            default_go_intent: GoIntent::default(),
            agent_timeout: Duration::from_secs(120),
            wireless_enabled: true,
            default_device: None,
            hardware_enabled: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_p2p_device_name;

    #[test]
    fn sanitizes_hostnames_for_p2p_device_name() {
        assert_eq!(
            sanitize_p2p_device_name("assassin\n").as_deref(),
            Some("assassin")
        );
        assert_eq!(sanitize_p2p_device_name(""), None);
        assert_eq!(sanitize_p2p_device_name("  (none)\n"), None);
        let long = "a".repeat(40);
        assert_eq!(sanitize_p2p_device_name(&long).unwrap().len(), 32);
        // Multi-byte UTF-8 must truncate on a char boundary without panicking.
        let utf8 = "客厅电脑".repeat(5); // 60 bytes
        let out = sanitize_p2p_device_name(&utf8).unwrap();
        assert!(out.len() <= 32);
        assert_ne!(out, "");
    }
}
