// SPDX-License-Identifier: LGPL-2.1-or-later

//! Bridges the [`Agent`] port callbacks to a consumer's
//! `com.hihusky.Kestrel.Agent` object.
//!
//! The agent interface a consumer exports:
//!
//! - `RequestSecret(o device, o profile, s ssid, s security, s reason) -> s`;
//!   return the error `com.hihusky.Kestrel.Agent.Error.Declined` to
//!   decline.
//! - `AuthorizePeer(o device, s peer, s name, s method) -> (s method, s pin)`,
//!   where `method` is `pbc`, `display`, or `keypad` (with `pin`); decline
//!   with the same error.
//! - `DisplayPin(o session, s peer, s pin)`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_util::StreamExt;
use kestrel_model::{Secret, WpsMethod, WpsPin};
use kestrel_ports::agent::{Agent, PeerRequest, PinDisplay, SecretRequest};
use kestrel_ports::p2p::RequestedMethod;
use zbus::OwnedObjectPath;
use zbus::message::Type;

use super::Shared;
use crate::{ApiError, device_path, profile_path, session_path};

const AGENT_INTERFACE: &str = "com.hihusky.Kestrel.Agent";

#[derive(Debug, Clone)]
pub(crate) struct DbusAgent {
    connection: zbus::Connection,
    owner: String,
    path: OwnedObjectPath,
}

impl DbusAgent {
    pub(crate) const fn new(
        connection: zbus::Connection,
        owner: String,
        path: OwnedObjectPath,
    ) -> Self {
        Self {
            connection,
            owner,
            path,
        }
    }

    async fn proxy(&self) -> Option<zbus::Proxy<'_>> {
        zbus::proxy::Builder::new(&self.connection)
            .destination(self.owner.as_str())
            .path(self.path.as_str())
            .interface(AGENT_INTERFACE)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(|error| tracing::warn!(%error, "cannot reach the agent"))
            .ok()
    }
}

#[async_trait]
impl Agent for DbusAgent {
    async fn request_secret(&self, request: SecretRequest) -> Option<Secret> {
        let proxy = self.proxy().await?;
        let reply = proxy
            .call_method(
                "RequestSecret",
                &(
                    device_path(&request.device),
                    profile_path(request.profile),
                    request.ssid.to_string_lossy(),
                    request.security.as_str(),
                    request.reason.code(),
                ),
            )
            .await
            .map_err(|error| tracing::info!(%error, "agent declined the secret request"))
            .ok()?;
        let secret: String = reply.body().deserialize().ok()?;
        Some(Secret::new(secret))
    }

    async fn authorize_peer(&self, request: PeerRequest) -> Option<WpsMethod> {
        let proxy = self.proxy().await?;
        let method = match request.method {
            RequestedMethod::PushButton => "pbc",
            RequestedMethod::Pin => "pin",
        };
        let reply = proxy
            .call_method(
                "AuthorizePeer",
                &(
                    device_path(&request.device),
                    request.peer.to_string(),
                    request.peer_name.unwrap_or_default(),
                    method,
                ),
            )
            .await
            .map_err(|error| tracing::info!(%error, "agent rejected the peer"))
            .ok()?;
        let (method, pin): (String, String) = reply.body().deserialize().ok()?;
        match method.as_str() {
            "pbc" => Some(WpsMethod::PushButton),
            "display" => Some(WpsMethod::DisplayPin),
            "keypad" => WpsPin::new(pin).ok().map(WpsMethod::EnterPin),
            _ => None,
        }
    }

    async fn display_pin(&self, display: PinDisplay) {
        let Some(proxy) = self.proxy().await else {
            return;
        };
        if let Err(error) = proxy
            .call_method(
                "DisplayPin",
                &(
                    session_path(display.session),
                    display.peer.to_string(),
                    display.pin.as_str(),
                ),
            )
            .await
        {
            tracing::warn!(%error, "agent failed to display the PIN");
        }
    }
}

#[derive(Debug, Default)]
struct SlotState {
    owner: Option<(String, OwnedObjectPath)>,
    generation: u64,
}

/// The registered agent, if any, and its bus owner and object path.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgentSlot {
    state: Arc<Mutex<SlotState>>,
    /// Serializes `RadioControl::set_agent` calls against generation checks so
    /// a delayed disconnect cleanup can never overwrite a newer registration.
    sync: Arc<tokio::sync::Mutex<()>>,
}

impl AgentSlot {
    /// Installs or replaces the caller's agent, returning the caller's
    /// previous path (if re-registering) and the new slot generation.
    pub(crate) fn install(
        &self,
        sender: &str,
        path: &OwnedObjectPath,
    ) -> Result<(Option<OwnedObjectPath>, u64), ApiError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = match guard.owner.as_ref() {
            Some((existing, _)) if existing != sender => {
                return Err(ApiError::Busy("another agent is registered".into()));
            }
            Some((_, prev_path)) => Some(prev_path.clone()),
            None => None,
        };
        guard.owner = Some((sender.to_owned(), path.clone()));
        guard.generation = guard.generation.wrapping_add(1);
        Ok((previous, guard.generation))
    }

    pub(crate) fn rollback(&self, sender: &str, previous: Option<OwnedObjectPath>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .owner
            .as_ref()
            .is_some_and(|(owner, _)| owner == sender)
        {
            guard.owner = previous.map(|path| (sender.to_owned(), path));
            guard.generation = guard.generation.wrapping_add(1);
        }
    }

    pub(crate) fn remove_if_owner(&self, sender: &str) -> Option<u64> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .owner
            .as_ref()
            .is_some_and(|(owner, _)| owner == sender)
        {
            guard.owner = None;
            guard.generation = guard.generation.wrapping_add(1);
            Some(guard.generation)
        } else {
            None
        }
    }

    pub(crate) fn remove_if_owner_and_path(
        &self,
        sender: &str,
        path: &OwnedObjectPath,
    ) -> Option<u64> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .owner
            .as_ref()
            .is_some_and(|(owner, registered)| owner == sender && registered == path)
        {
            guard.owner = None;
            guard.generation = guard.generation.wrapping_add(1);
            Some(guard.generation)
        } else {
            None
        }
    }

    pub(crate) fn current_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .owner
            .is_none()
    }

    pub(crate) async fn sync_lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync.lock().await
    }
}

/// Drops the agent when its owner disconnects from the bus.
///
/// Uses a non-blocking drain/worker split backed by a coalescing
/// [`tokio::sync::Notify`] so transient stream errors never terminate
/// monitoring, bursts of `NameOwnerChanged` signals cannot stall `zbus`'s
/// socket reader or overflow a queue, and a delayed cleanup can never clear a
/// newly registered agent.
pub(crate) async fn watch_owner(shared: Shared) -> Result<Vec<tokio::task::AbortHandle>, ApiError> {
    let rule = zbus::MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .build()?;
    let mut stream = zbus::MessageStream::for_match_rule(rule, &shared.connection, None).await?;
    let notify = Arc::new(tokio::sync::Notify::new());
    let drain_notify = notify.clone();
    let drain_agent = shared.agent.clone();
    let drain = tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let message = match item {
                Ok(message) => message,
                Err(error) => {
                    tracing::debug!(%error, "ignoring malformed NameOwnerChanged signal");
                    continue;
                }
            };
            let Ok((name, _old, new)) = message.body().deserialize::<(String, String, String)>()
            else {
                continue;
            };
            if new.is_empty() && drain_agent.remove_if_owner(&name).is_some() {
                tracing::info!(owner = %name, "agent owner left the bus");
                drain_notify.notify_one();
            }
        }
    });
    let worker = tokio::spawn(async move {
        loop {
            notify.notified().await;
            let _guard = shared.agent.sync_lock().await;
            if shared.agent.is_empty() {
                let _ = shared.controller.radio().set_agent(None).await;
            }
        }
    });
    Ok(vec![drain.abort_handle(), worker.abort_handle()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(p).unwrap()
    }

    #[test]
    fn slot_generation_prevents_stale_cleanup_after_reregistration() {
        let slot = AgentSlot::default();
        assert!(slot.is_empty());

        let (prev_a, gen_a) = slot.install(":1.1", &path("/agent/a")).unwrap();
        assert_eq!(prev_a, None);
        assert!(!slot.is_empty());
        assert_eq!(slot.current_generation(), gen_a);

        // Second caller is rejected while :1.1 owns the slot.
        assert!(slot.install(":1.2", &path("/agent/b")).is_err());

        // :1.1 disconnects.
        let removed_gen = slot.remove_if_owner(":1.1").unwrap();
        assert!(slot.is_empty());
        assert_ne!(removed_gen, gen_a);

        // :1.2 immediately registers before the disconnect worker runs.
        let (prev_b, gen_b) = slot.install(":1.2", &path("/agent/b")).unwrap();
        assert_eq!(prev_b, None);
        assert!(!slot.is_empty());
        assert_ne!(slot.current_generation(), removed_gen);
        assert_eq!(slot.current_generation(), gen_b);

        // Rollback of :1.1 does not touch :1.2.
        slot.rollback(":1.1", None);
        assert!(!slot.is_empty());
        assert_eq!(slot.current_generation(), gen_b);

        // :1.2 unregisters cleanly.
        assert!(
            slot.remove_if_owner_and_path(":1.2", &path("/agent/b"))
                .is_some()
        );
        assert!(slot.is_empty());
    }
}
