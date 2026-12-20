// SPDX-License-Identifier: LGPL-2.1-or-later

//! Wireless Access Point (SoftAP / hotspot) port.

use std::fmt;

use async_trait::async_trait;
use kestrel_model::{HotspotSecurity, InterfaceName, MacAddress, Secret, Ssid};

use crate::{PortError, PortResult, Subscription};

/// Controller-scoped identity for an AP lifetime, including all callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApId(pub u64);

/// Request to start a SoftAP on a wireless device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApStartRequest {
    pub id: ApId,
    pub ssid: Ssid,
    pub security: HotspotSecurity,
    pub secret: Option<Secret>,
    pub frequency: Option<u32>,
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApEvent {
    Started {
        id: ApId,
        device: InterfaceName,
        frequency: u32,
    },
    Stopped {
        id: ApId,
        device: InterfaceName,
    },
    Failed {
        id: ApId,
        device: InterfaceName,
        error: PortError,
    },
    ClientConnected {
        id: ApId,
        device: InterfaceName,
        mac: MacAddress,
    },
    ClientDisconnected {
        id: ApId,
        device: InterfaceName,
        mac: MacAddress,
    },
}

#[async_trait]
pub trait ApProvider: Send + Sync + fmt::Debug {
    fn subscribe(&self) -> Subscription<ApEvent>;

    async fn start_ap(&self, device: &InterfaceName, request: &ApStartRequest) -> PortResult<()>;

    /// Stops any active SoftAP on `device` and restores station capability.
    /// Idempotent.
    async fn stop_ap(&self, device: &InterfaceName) -> PortResult<()>;
}
