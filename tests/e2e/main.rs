// SPDX-License-Identifier: LGPL-2.1-or-later

//! Workspace-level end-to-end tests: real `kestrel-daemon`, `kestrel`, and
//! `systemd-networkd` in an unprivileged namespace with `kestrel-fake-wpa`.
//!
//! Run via `./crates/kestrel-e2e/run.sh` (sets `KESTREL_E2E=1`).

use std::time::Duration;

use kestrel_api::client::Client;
use kestrel_e2e::{
    Lab, Process, ctl, daemon_config, enabled, fake_control, fake_wpa, kestrel_daemon, wait_for,
};
use serde_json::{Value, json};
use zbus::OwnedObjectPath;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

async fn dbus_client(lab: &Lab) -> Client {
    let conn = zbus::connection::Builder::address(lab.bus_address().as_str())
        .user_id(0)
        .build()
        .await
        .expect("dbus connect");
    Client::new(conn).await.expect("kestrel client")
}

fn control<T>(lab: &Lab, method: &str, args: &T) -> zbus::Message
where
    T: serde::ser::Serialize + zbus::zvariant::DynamicType,
{
    block_on(async {
        fake_control(lab)
            .await
            .call_method(method, args)
            .await
            .unwrap_or_else(|e| panic!("fake {method}: {e}"))
    })
}

fn fake_calls(lab: &Lab) -> Vec<String> {
    control(lab, "Calls", &())
        .body()
        .deserialize()
        .expect("calls")
}

fn device_state(lab: &Lab, device: &str) -> String {
    ctl(lab, &["status"], None)
        .ok()
        .and_then(|status| {
            status["devices"]
                .as_array()?
                .iter()
                .find(|d| d["interface"] == device)
                .and_then(|d| d["state"].as_str().map(str::to_owned))
        })
        .unwrap_or_default()
}

fn sessions(lab: &Lab) -> Vec<Value> {
    block_on(async {
        let client = dbus_client(lab).await;
        let Ok(list) = client.sessions().await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for s in list {
            let Ok(state) = s.state().await else { continue };
            out.push(json!({
                "path": s.inner().path().as_str(),
                "state": state,
            }));
        }
        out
    })
}

struct E2eSetup {
    lab: Lab,
    _dir: tempfile::TempDir,
    _wpa: Process,
    daemon: Option<Process>,
}

impl E2eSetup {
    fn start() -> Option<Self> {
        if !enabled() {
            eprintln!("skipping: set KESTREL_E2E=1 (crates/kestrel-e2e/run.sh)");
            return None;
        }
        let lab = Lab::start();
        lab.veth("wlan0", "ap0");
        lab.remote_unit(
            "ap0",
            "Address=10.77.0.1/24\nDHCPServer=yes\n\n[DHCPServer]\nPersistLeases=runtime\nEmitDNS=yes\nDNS=10.77.0.1\n",
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let wpa = fake_wpa(&lab, &["wlan0"], dir.path());
        control(
            &lab,
            "AddAccessPoint",
            &("lab-home", "correct horse battery", "wpa2"),
        );
        let config = daemon_config(&lab, dir.path());
        let daemon = kestrel_daemon(&lab, &config, dir.path());
        Some(Self {
            lab,
            _dir: dir,
            _wpa: wpa,
            daemon: Some(daemon),
        })
    }
}

impl Drop for E2eSetup {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Some(daemon) = &self.daemon {
                eprintln!("===== kestrel-daemon log =====\n{}", daemon.log());
            }
            let log = self.lab.networkd_log();
            let tail: Vec<&str> = log.lines().rev().take(60).collect();
            eprintln!("===== networkd log (tail) =====");
            for line in tail.iter().rev() {
                eprintln!("{line}");
            }
        }
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.terminate();
        }
    }
}

#[test]
fn wrong_password_marks_needs_secrets_and_recovers_after_edit() {
    let Some(setup) = E2eSetup::start() else {
        return;
    };
    let lab = &setup.lab;

    // Add profile with an incorrect password.
    let added = ctl(
        lab,
        &[
            "network",
            "add",
            "lab-home",
            "--security",
            "wpa-personal",
            "--secret-stdin",
        ],
        Some("wrong-password\n"),
    )
    .expect("network add");
    let id = added["id"].as_str().expect("id");

    // Autoconnect tries and fails authentication, reporting `last_failure` on the device.
    wait_for(
        "failed attempt reported on wlan0",
        Duration::from_secs(20),
        || ctl(lab, &["status", "wlan0"], None).is_ok_and(|s| s["last_failure"] == "auth-failed"),
    );
    wait_for(
        "wlan0 idle after auth failure",
        Duration::from_secs(10),
        || device_state(lab, "wlan0") == "idle",
    );

    // Fix the secret via `network edit` and connect explicitly.
    ctl(
        lab,
        &["network", "edit", id, "--secret-stdin"],
        Some("correct horse battery\n"),
    )
    .expect("network edit");
    let shown = ctl(lab, &["network", "show", id], None).expect("network show");
    assert_eq!(shown["has_secret"], true);

    ctl(lab, &["connect", id, "--no-wait"], None).expect("connect");
    wait_for(
        "wlan0 connected after secret fix",
        Duration::from_secs(30),
        || device_state(lab, "wlan0") == "connected",
    );
    wait_for(
        "dhcp lease after secret fix",
        Duration::from_secs(15),
        || lab.ipv4("wlan0").iter().any(|a| a.starts_with("10.77.0.")),
    );
}

#[test]
fn profile_crud_and_scan_all_work_end_to_end() {
    let Some(setup) = E2eSetup::start() else {
        return;
    };
    let lab = &setup.lab;

    let added = ctl(
        lab,
        &[
            "network",
            "add",
            "lab-guest",
            "--security",
            "open",
            "--priority",
            "5",
            "--no-autoconnect",
        ],
        None,
    )
    .expect("network add");
    let id = added["id"].as_str().expect("id").to_owned();

    ctl(
        lab,
        &[
            "network",
            "edit",
            &id,
            "--priority",
            "50",
            "--name",
            "Guest Network",
        ],
        None,
    )
    .expect("network edit");

    let shown = ctl(lab, &["network", "show", &id], None).expect("network show");
    assert_eq!(shown["priority"], 50);
    assert_eq!(shown["name"], "Guest Network");
    assert_eq!(shown["autoconnect"], false);

    let scan_all = ctl(lab, &["scan", "--all"], None).expect("scan --all");
    assert!(
        scan_all
            .as_array()
            .expect("array")
            .iter()
            .any(|bss| bss["ssid"] == "lab-home")
    );
    let cached_all = ctl(lab, &["scan", "--cached", "--all"], None).expect("scan --cached --all");
    assert_ne!(cached_all.as_array().expect("array").len(), 0);

    ctl(lab, &["forget", &id, "-y"], None).expect("forget");
    let profiles = ctl(lab, &["network", "list"], None).expect("network list");
    assert!(
        !profiles
            .as_array()
            .expect("array")
            .iter()
            .any(|p| p["id"] == id)
    );
}

#[test]
fn p2p_pin_connect_and_missing_session_close() {
    let Some(setup) = E2eSetup::start() else {
        return;
    };
    let lab = &setup.lab;
    lab.veth("p2p-wlan0-0", "peer0");
    lab.remote_unit(
        "peer0",
        "DHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n",
    );

    let session_path = block_on(async {
        let client = dbus_client(lab).await;
        client
            .p2p("wlan0")
            .await
            .expect("p2p")
            .connect("02:00:00:00:aa:55", "keypad", "12345670", 7, false)
            .await
            .expect("p2p connect")
    });

    wait_for("pin connect issued", Duration::from_secs(10), || {
        fake_calls(lab)
            .iter()
            .any(|c| c.starts_with("P2P.Connect peer=02000000aa55 method=keypad"))
    });

    control(lab, "StartGroup", &("wlan0", "p2p-wlan0-0", true));
    wait_for("p2p session ready", Duration::from_secs(20), || {
        sessions(lab)
            .iter()
            .any(|s| s["path"] == session_path.as_str() && s["state"] == "ready")
    });

    block_on(async {
        let client = dbus_client(lab).await;
        client
            .session(session_path)
            .await
            .expect("session")
            .close()
            .await
            .expect("p2p session close");
    });
    wait_for("session removed", Duration::from_secs(10), || {
        sessions(lab).is_empty()
    });

    // Closing a non-existent session should fail cleanly.
    let err = block_on(async {
        let client = dbus_client(lab).await;
        let missing =
            OwnedObjectPath::try_from("/com/hihusky/Kestrel/P2pSession/999999").expect("path");
        client
            .session(missing)
            .await
            .expect("proxy")
            .close()
            .await
            .unwrap_err()
            .to_string()
    });
    assert_ne!(err, "");
}
