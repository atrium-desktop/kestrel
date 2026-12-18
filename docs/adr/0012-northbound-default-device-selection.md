# ADR 0012: Northbound Default Device Selection and Multi-Radio Hinting

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Linux wireless interface names vary across hardware and drivers (`wlan0`, `wlp0s20f3`, `wlp3s0`, `wlx...`). Kestrel's southbound backends already discover wireless interfaces dynamically without hardcoding names, and `kestrel` CLI auto-selects the unique capable device on single-radio hosts (ADR-0010).

On multi-radio hosts (for example, an internal adapter alongside a USB wireless dongle), two gaps remained:

1. **Non-interactive D-Bus consumers** (such as desktop shells, settings panels, and Miracast casting services) had no daemon-authoritative notion of a primary wireless device. Consumers had to guess by sorting interface names lexicographically, which can lock onto an idle adapter while another adapter is actively connected online.
2. **Administrators and CLI users** had no system-wide configuration in `/etc/kestrel/kestrel.toml` to declare a preferred wireless interface across both D-Bus consumers and `kestrel` invocations.
3. **Device resolution logic** lived inside `kestrel-cli` instead of `kestrel-api::client::Client`, forcing Rust consumers to reimplement capability filtering and disambiguation.

At the same time, mutating D-Bus operations must remain explicitly scoped to concrete `com.hihusky.Kestrel.Device` objects—adding implicit "auto-pick a radio" action proxies onto `Manager` would blur ownership semantics and conflict with CLI ambiguity safety.

## Decision

1. **Optional administrator preference in `/etc/kestrel/kestrel.toml`:**
   - `[wireless]` gains an optional `default_device` setting validated as a `kestrel_model::InterfaceName`. Omitting it preserves zero-configuration defaults.
2. **Read-only northbound property on `com.hihusky.Kestrel.Manager`:**
   - `DefaultDevice` (`s`): the configured `[wireless].default_device` interface name, or empty string when unset. Keeping the daemon property strictly to administrator configuration avoids embedding UI ranking heuristics in the system daemon while allowing strict callers to distinguish explicit configuration from client-side ranking.
3. **Reusable client API in `kestrel-api::client::Client`:**
   - `Client::resolve_device(explicit, required_capability)`: ambiguity-safe resolution for CLI and scripted callers—uses `explicit` (`-d`/`KESTREL_DEVICE`), then the unique capable device, then `Manager.DefaultDevice` if present and capable, and otherwise returns `DeviceResolutionError::Ambiguous` without guessing.
   - `Client::select_device(required_capability)`: best-effort selection for desktop shells and non-interactive consumers—prefers `Manager.DefaultDevice` when present and capable, else ranks capable devices by activity (connected + online state > associating/configuring/reconnecting > active hotspot/P2P > waiting > station-capable) and interface name.
4. **CLI integration:**
   - `kestrel-cli` delegates device resolution to `Client::resolve_device`, preserving ADR-0010's ambiguity error when no default is configured while honoring `[wireless].default_device` on multi-radio hosts.
   - `kestrel status` displays the configured `default_device` (and notes when a configured default is currently unavailable) in both human and `--json` output.

## Consequences

- Single-radio hosts remain zero-configuration regardless of interface naming.
- Desktop shells and casting services can follow `Manager.DefaultDevice` (or `Client::select_device(cap)`) instead of guessing by interface name order, and automatically track hotplug and active connections.
- Multi-radio hosts gain a single system-wide `[wireless].default_device` configuration respected consistently by D-Bus consumers and the CLI, while keeping all D-Bus mutations explicitly addressed to `Device` objects and preserving strict CLI safety when unconfigured.
