# ADR 0010: CLI Grammar, Device Resolution, and Interaction Contract

- **Status:** Accepted (Revised 2026-12-17)
- **Date:** 2026-11-23

## Context

Earlier revisions of `kestrel` mirrored the underlying D-Bus interfaces almost one-to-one (`wifi`, `radio`, `profile`, `certificate`, `p2p`, `agent`, `monitor`, `completions`, `hotspot start/stop/status`). That created unnecessary cognitive load and inverted the responsibility boundary between the D-Bus API and the human CLI:

1. **Redundant namespaces for an 802.11-only tool**: requiring `kestrel wifi scan` / `kestrel wifi connect` taxed every daily command even though Kestrel manages wireless only.
2. **Protocol/backend jargon leaking into top-level nouns**: `radio` exposed kernel/D-Bus terminology (`WirelessEnabled`), `profile` felt like system-administration jargon instead of "saved network", `certificate` exposed the daemon's sandboxed PEM store as a two-step prerequisite, and `p2p` surfaced an 11-subcommand, 3-level Miracast/Wi-Fi Direct control tree intended for desktop casting daemons over D-Bus rather than terminal users.
3. **Inconsistent power verbs and invasive utility subcommands**: `radio on/off`, `wifi autoconnect on/off`, and `hotspot start/stop` mixed two toggle vocabularies; `completions` polluted runtime `--help` even though Kestrel is installed via `Makefile`/system packages; `monitor` duplicated `journalctl -u kestrel -f` and `busctl monitor`; `agent` served only rare headless TTY prompts.

## Decision

The D-Bus API (`com.hihusky.Kestrel`) remains the complete control-plane contract (station, profiles, certificate store, SoftAP hotspot, Wi-Fi Direct / P2P, persistent groups, and interactive agents). The `kestrel` CLI (`crates/kestrel-cli`) is deliberately scoped to a minimal, task-oriented human interface with zero backwards-compatibility aliases for legacy layouts:

### 1. Minimal, Task-Oriented Command Grammar

- **Daily wireless verbs at top level** (no `wifi` prefix, no `radio` noun):
  - `kestrel status [DEVICE] [-w, --watch]`: unified overview (wireless state, rfkill, online state, default device, all devices) or single-device detail view.
  - `kestrel scan [-d <IFACE>] [-a, --all] [--cached]`: active scan or cached results.
  - `kestrel connect [TARGET] [-d <IFACE>] [...]`: resolves a unique saved network or scans and creates one for a new SSID; omitting `TARGET` resumes autoconnect after `disconnect`.
  - `kestrel disconnect [-d <IFACE>] [--no-wait] [-t, --timeout <15>]`: disconnects and holds autoconnect until `kestrel connect`.
  - `kestrel forget <NETWORK> [-y, --yes]`: deletes a saved network and its sealed secret.
  - `kestrel on` / `kestrel off`: persistent global wireless switch (disabling stops station, hotspot, and P2P).
- **Focused resource namespaces**:
  - `kestrel network {list, show, add, edit, delete}` — saved network management (`add` and `edit` use distinct argument structs with grouped `help_heading` sections and `ValueEnum` domains). For 802.1X enterprise networks, `--ca-cert` and `--client-cert` accept local PEM file paths and auto-import them into the daemon's certificate store (while still accepting existing certificate IDs or names).
  - `kestrel hotspot [-d <IFACE>]` (status), `kestrel hotspot on <SSID> [-d <IFACE>] [...]`, `kestrel hotspot off [-d <IFACE>]` — unified `on`/`off` switch semantics.
- **Explicit exclusions from the human CLI**:
  - **Shell completions** are generated non-invasively at build time (`crates/kestrel-cli/build.rs` compiling `src/cli.rs`) and installed by `Makefile` into standard bash/zsh/fish vendor directories.
  - **P2P / Wi-Fi Direct, Certificate store administration, D-Bus Agent registration, and signal monitoring** remain first-class D-Bus APIs consumed by desktop shells, casting services, `busctl monitor`, and `journalctl -u kestrel -f` rather than terminal subcommands.

### 2. Zero-Boilerplate, Ambiguity-Safe Device Resolution

- Single-device commands accept `-d, --device <IFACE>` (bound to `KESTREL_DEVICE`).
- When omitted, the CLI filters devices by the required capability (`station` or `access-point`):
  - Exactly 1 capable device → auto-selected.
  - 0 capable devices → explicit error.
  - 2 or more capable devices → uses `[wireless].default_device` when configured and capable ([ADR-0012](0012-northbound-default-device-selection.md)); otherwise fails explicitly listing candidate interface names.

### 3. Wait-by-Default Asynchronous Semantics

- Every state-transition command (`connect <TARGET>`, `disconnect`, `hotspot on`, `hotspot off`) subscribes to D-Bus property changes before issuing the mutation and waits for the terminal state by default.
- Callers opt out via `--no-wait` and tune deadlines via `-t, --timeout <SECONDS>`.

### 4. Uniform Argument Syntax & Clean Output Boundaries

- **Primary subject is positional**: `<TARGET>` on `connect`, `<NETWORK>` on `forget`, `<SSID>` on `network add` and `hotspot on`.
- **Single power vocabulary**: `on` / `off` for both global wireless (`kestrel on/off`) and SoftAP (`kestrel hotspot on/off`).
- **Single field-clearing convention**: explicit `--clear-<field>` flags on `network edit` (conflicting with their setter flags).
- **No D-Bus path leakage in human output**: saved networks display readable names/short IDs (`--json` preserves object paths for programmatic consumers).
- **Strict `stdout`/`stderr` separation and semantic exit codes**: structured data and tables write to `stdout`; prompts, scan progress, confirmations, empty-table notices, and errors write to `stderr`. Secrets are never accepted via `argv`. Exit codes are `0` (success), `1` (runtime/D-Bus error), `2` (CLI usage error), `124` (wait timeout), and `130` (interrupted by `Ctrl-C`).

## Consequences

- Daily terminal usage drops to a minimal, self-explanatory set of verbs with zero protocol jargon.
- Shell completions work out of the box after installation without cluttering `--help` or requiring a runtime subcommand.
- `kestrel-daemon` and `com.hihusky.Kestrel` keep full P2P, 802.1X certificate store, and agent capabilities for desktop and casting consumers.
