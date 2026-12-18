# Scripting, Agents, and Polkit

This guide covers automating Kestrel from scripts, observing daemon state over D-Bus, implementing desktop authentication agents, and customizing polkit authorization rules.

---

## 1. Machine-Readable Output (`--json` and Exit Codes)

The global `--json` flag emits structured JSON across all `kestrel` commands (`status`, `scan`, `connect`, `disconnect`, `forget`, `on`, `off`, `network`, `hotspot`):

```sh
# Query active interface states and IP addresses
kestrel --json status | jq '.devices[] | {interface, state, ssid, addresses}'
```

For reactive monitoring without polling, subscribe directly to `com.hihusky.Kestrel` on D-Bus (or inspect live signals with `busctl monitor com.hihusky.Kestrel` and daemon logs with `journalctl -u kestrel -f`).

Data and JSON always go to `stdout`; prompts, scan progress, empty-list notices, and errors go to `stderr`. Semantic exit codes are:

- `0`: success
- `1`: runtime, validation, authorization, or D-Bus error (with stable D-Bus short names such as `AccessDenied`, `Busy`, `NotSupported`, `InvalidArgument` on `stderr`)
- `2`: CLI argument usage error
- `124`: wait timeout elapsed
- `130`: interrupted by `Ctrl-C` while waiting

---

## 2. Non-Interactive Workflows

Kestrel never accepts passphrases or private key passphrases in command-line arguments (`argv`), preventing exposure in `/proc/<pid>/cmdline`. Use standard input flags and `-y` / `--no-wait` in scripts. On multi-radio hosts, pass `-d <iface>`, export `KESTREL_DEVICE=<iface>`, or configure `[wireless].default_device` in `/etc/kestrel/kestrel.toml`:

```sh
# Create a saved Wi-Fi network without prompting
printf '%s\n' "$WIFI_PSK" | kestrel --json network add "OfficeNet" \
  --security wpa-personal \
  --secret-stdin

# Connect and return immediately instead of waiting for L3
printf '%s\n' "$WIFI_PSK" | kestrel connect "OfficeNet" \
  -d wlp0s20f3 \
  --secret-stdin \
  --no-wait

# Turn on a hotspot non-interactively and wait until active
printf '%s\n' "$AP_PSK" | kestrel --json hotspot on "kestrel-ap" \
  -d wlp0s20f3 \
  --secret-stdin

# Forget a saved network without confirmation prompts
kestrel forget "OfficeNet" -y
```

Each stdin secret flag reads only the first line of standard input and strips the trailing newline.

---

## 3. Desktop & Compositor Agents (`com.hihusky.Kestrel.Agent`)

Some events happen asynchronously while no CLI command is running:

- A saved network fails authentication (`auth-failed`) or its sealed credential was quarantined (`secrets-required`), and Kestrel needs a replacement passphrase (`RequestSecret`).
- A remote Wi-Fi Direct peer initiates an incoming P2P connection (`AuthorizePeer`).
- A P2P connection using WPS `display` generates a PIN that must be shown to the user (`DisplayPin`).

Desktop shells and settings panels export `com.hihusky.Kestrel.Agent` and call `Manager.RegisterAgent(path)` on the system bus:

- Only one agent can be registered with `kestrel-daemon` at a time; a second registration fails with `Busy`.
- Watch `NameOwnerChanged` for `com.hihusky.Kestrel` to re-register if `kestrel-daemon` restarts.
- Agent prompts time out after `[timeouts].agent` seconds (default and maximum `120`).

---

## 4. Polkit Authorization and Custom Rules

Read operations (such as `status`, `scan --cached`, `network list`, `network show`, `hotspot`) are unrestricted. Mutating methods check one of five polkit actions defined in `data/com.hihusky.kestrel.policy`:

| Polkit Action | Operations | Active Local Session | Inactive / Remote Session |
| :--- | :--- | :--- | :--- |
| `com.hihusky.kestrel.connect` | Active scan, connect, disconnect, autoconnect mutation, P2P discovery/sessions/WFD | `yes` | `auth_admin_keep` |
| `com.hihusky.kestrel.hotspot` | Turn SoftAP hotspots on and off | `yes` | `auth_admin_keep` |
| `com.hihusky.kestrel.modify-profiles` | Add/edit/forget saved networks, import/delete certificates, delete persistent P2P groups | `yes` | `auth_admin_keep` |
| `com.hihusky.kestrel.toggle-wireless` | `kestrel on`, `kestrel off` | `yes` | `auth_admin_keep` |
| `com.hihusky.kestrel.register-agent` | Desktop agent registration (`Manager.RegisterAgent`) | `yes` | `auth_admin_keep` |

Root is always authorized by polkit. When `kestrel` runs on the system bus, it checks polkit authorization **before** prompting for a Wi-Fi passphrase or delete confirmation, and automatically spawns `pkttyagent --fallback` on interactive terminals if no desktop polkit agent is running.

### Restricting Network Changes on Multi-User Systems

On a shared multi-user machine where only administrators should modify saved networks, tighten `com.hihusky.kestrel.modify-profiles` with a polkit rule at `/etc/polkit-1/rules.d/50-kestrel.rules`:

```javascript
polkit.addRule(function(action, subject) {
    if (action.id === "com.hihusky.kestrel.modify-profiles" &&
        !subject.isInGroup("wheel")) {
        return polkit.Result.AUTH_ADMIN_KEEP;
    }
});
```

Avoid setting `[api].authorization = "bus-policy"` in `/etc/kestrel/kestrel.toml` on multi-user systems; `bus-policy` disables polkit checks and is intended for private or session-bus testing.
