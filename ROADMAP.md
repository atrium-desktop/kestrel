# Roadmap

Last updated: 2026-12-20

A milestone is done when its code, tests (unit, property, adapter, API, e2e
where applicable), and docs are complete. Anything that needs real radios is
marked **needs hardware** until [the hardware gate](docs/hardware-validation.md)
has been run with evidence kept.

## v0.0.10: Wireless provider and radio recovery

- Use wpa_supplicant for station, hotspot and Wi-Fi Direct connections.
  Remove the iwd backend.
- Notify the supplicant of sleep and resume, and manage Wi-Fi Direct
  discovery across radio power transitions.
- Resume behavior on real radios **needs hardware** verification.

## v0.0.9: Wi-Fi Direct client channels and release packaging

- Install the read-only supplicant configuration for newly created interfaces.
  Existing interfaces retain their own settings.
- Limit automatic frequency fallback to explicit channel rejection and GO
  status 7. The session owns one retry under the original deadline.
- Avoid picking the strongest AP when the associated BSSID is unknown and
  multiple scan entries match. Validate staged installation and removal in CI.
- Track real-radio verification separately in the [hardware gate](docs/hardware-validation.md).

## v0.0.8: P2P same-channel 5 GHz preference and automatic fallback (done)

- Pass the station's current non-DFS 5 GHz channel (UNII-1: 36–48, UNII-3:
  149–165) as the preferred `frequency` on `P2pConnectRequest` and
  `wpa_supplicant` P2P `Connect` calls for same-channel concurrency without CAC.
- Automatically fall back once to a frequency-unconstrained P2P connect on
  either synchronous backend rejection or asynchronous GO negotiation failure,
  clearing the pending fallback once superseded, accepted via fallback, or
  negotiation finishes.
- Add unit and controller tests covering non-DFS 5 GHz channel filtering and
  both synchronous and asynchronous fallback paths.

## v0.0.7: Pre-production hardening, hostname P2P default, and architecture consolidation (done)

- Default `[p2p].device_name` to the host's system hostname (UTF-8 truncated to
  ≤32 bytes, fallback `"Kestrel"`) when unset.
- Read `wpa_supplicant` P2P `Peer` properties individually instead of
  `Properties.GetAll(Peer)` to avoid upstream `libdbus` aborts during concurrent
  group bring-up.
- Enforce hotspot mutual exclusion on `P2pFind`, guard closed catalog event
  streams in `RadioCoordinator`, and log storage/cleanup failures cleanly.
- Consolidate domain/adapter boundaries (move backend-specific formatting out of
  `kestrel-model`, drop unused pull-query port methods, unify `FormedP2pGroup`
  and `HotspotConfig::validate_secret`, deduplicate store and E2E helpers) and
  synchronize documentation.

## v0.0.6: Task-oriented CLI surface and connection history removal (done)

- Top-level task commands (`scan`, `connect`, `disconnect`, `forget`, `on`,
  `off`, `network`, `hotspot`) replace the old nested `wifi`/`p2p`/`agent`
  grammar; P2P, certificates, and agent registration remain on D-Bus.
- Build-time shell completion generation for `bash`, `zsh`, and `fish`,
  installed by `make install`.
- Removed the bounded connection history model, store, and D-Bus surface.

## v0.0.5: Northbound default device selection and multi-radio hinting (done)

- Optional `[wireless].default_device` setting in `/etc/kestrel/kestrel.toml`
  with strict `InterfaceName` validation and graceful hotplug fallback.
- Read-only `Manager.DefaultDevice` (`s`, const) D-Bus property exposing
  `[wireless].default_device` (or empty string when unset)
  ([ADR-0012](docs/adr/0012-northbound-default-device-selection.md)).
- Reusable snapshot-backed `Client::resolve_device()` and
  `Client::select_device()` helpers in `kestrel-api`, integrated into
  `kestrel` CLI with `station` capability filtering and default-device
  reporting in `kestrel status`.

## v0.0.4: CLI contract overhaul and production daemon supervision (done)

- Strict task-oriented CLI grammar, ambiguity-safe automatic device resolution
  (`-d/--device` / `KESTREL_DEVICE`), wait-by-default async semantics,
  build-time shell completions (installed for bash/zsh/fish by `Makefile`), and
  semantic exit codes ([ADR-0010](docs/adr/0010-cli-grammar-and-interaction-contract.md)).
- Production daemon supervision: active-liveness systemd watchdog
  (`WatchdogSec=30s` probing both `RadioCoordinator` and D-Bus), fail-fast exit
  on bus/name/sync loss, bounded non-blocking signal drains with lag resync,
  `systemd-networkd` restart reconciliation, RAII persistent-group suppression
  guards, concurrent BSS scan reads, and single `pkttyagent` guard reuse
  ([ADR-0011](docs/adr/0011-daemon-supervision-liveness-watchdog-and-bounded-monitors.md)).

## v0.0.3: local-seat polkit defaults and CLI authorization preflight (done)

- Allow active local seat sessions to join, modify, and forget wireless
  profiles without root prompts (`com.hihusky.kestrel.modify-profiles`
  `allow_active=yes`); keep inactive and remote sessions protected with
  `auth_admin_keep`.
- Add system-bus polkit authorization preflight in `kestrel` before prompting
  for Wi-Fi passphrases, WPS PINs, or delete confirmations, with automatic
  `pkttyagent --fallback` support on interactive terminals.

## v0.0.2: D-Bus monitor resilience, wire-faithful wpa_supplicant, and user docs (done)

- Non-blocking D-Bus signal drain/worker split across `kestrel-wlan-wpa`,
  `kestrel-l3-networkd`, `kestrel-daemon/power`, and
  `kestrel-cli/agent` with interface/path-scoped `MatchRule`s and unique bus
  owner verification ([ADR-0009](docs/adr/0009-non-blocking-dbus-signal-monitors-and-wire-faithful-adapters.md)).
- Wire-faithful `wpa_supplicant` adapter and `FakeWpa`: native
  `fi.w1.wpa_supplicant1.Interface.PropertiesChanged(a{sv})`, integer
  `GONegotiationSuccess["role_go"]`, and single-RTT `Properties.GetAll` for
  BSS and P2P peer reads.
- Bounded graceful shutdown budgets in `kestrel-controller` and `kestrel-api`.
- CLI improvements in `kestrel wifi join` (skip redundant profile updates on
  unchanged saved profiles and track rapid state transitions in wait loops).
- Restructured user documentation under [docs/index.md](docs/index.md) with
  end-to-end getting started, NetworkManager migration/rollback, 802.1X,
  scripting/agents/polkit, troubleshooting, and failure/capability references.

## v0.0.1: initial release (done)

- Sans-IO station, P2P session, and SoftAP hotspot state machines with
  property-tested rollback invariants.
- Ports and adapters for `wpa_supplicant` (station, P2P, SoftAP, 802.1X blobs,
  signal-driven), and `systemd-networkd`
  (runtime units, `Describe()` status, DHCP server leases).
- Profiles with priorities and autoconnect, plus 802.1X / WPA-Enterprise
  (EAP-TLS/PEAP/TTLS/PWD), a managed public certificate store, and sealed
  secrets (`systemd-creds` bound to their profile or P2P group).
- End-to-end Wi-Fi Direct orchestration: peer discovery, WPS, GO negotiation,
  autonomous GO (`P2P.StartGroup`), WFD subelements, and Kestrel-owned
  persistent groups (reconnect without WPS).
- SoftAP / hotspot orchestration (`com.hihusky.Kestrel.Hotspot`) delegating
  DHCP and NAT to `systemd-networkd` with zero capabilities.
- Explicit device security capability contract (`Device.SupportedSecurity`).
- Self-describing ownership tags, swept at startup and shutdown.
- `com.hihusky.Kestrel` (API version 1): `ObjectManager` tree, polkit,
  agents, client/server feature-split `kestrel-api`, compositor properties
  (`OnlineState`, `WirelessHardwareEnabled`, `Frequency`, `Security`, `Dns`,
  profile-matched `GetScanResults`), and task-oriented `kestrel` CLI.
- Power and radio resilience: `systemd-logind` `PrepareForSleep` with sleep
  delay inhibitor, `/sys/class/rfkill` hardware state, persistent software
  wireless toggle (`/var/lib/kestrel/state.toml`), and self-healing
  `systemd-creds` decryption fallback.
- E2E lab against the real `systemd-networkd` in an unprivileged namespace.

## Next: hardware validation gate (needs hardware)

Run and record the full matrix in
[docs/hardware-validation.md](docs/hardware-validation.md): WPA2, transition,
WPA3-only, OWE, hidden SSIDs, roaming, suspend/resume, rfkill, crash
recovery, P2P GO/client against Android and a Miracast sink, persistent
group reinvocation, SoftAP with a real client, and 802.1X against a RADIUS
server.

## Not planned without a concrete user

- An L3 provider other than networkd (the port allows it; nobody has asked).
- VPN, WWAN, bonds, VLANs: these belong to the L3 daemon, not to Kestrel.
