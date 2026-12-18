// SPDX-License-Identifier: LGPL-2.1-or-later

//! Workspace-level integration tests across `kestrel-controller`,
//! `kestrel-catalog`, `kestrel-store`, `kestrel-api`, and the `kestrel` CLI binary.

#![allow(clippy::used_underscore_binding)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kestrel_api::{Action, AllowAll, Server};
use kestrel_catalog::{Catalog, CatalogStores};
use kestrel_controller::{Controller, ControllerConfig, ControllerPorts};
use kestrel_model::{Bss, InterfaceName, MacAddress, P2pRole, ProfileId, Security, Ssid};
use kestrel_ports::p2p::P2pEvent;
use kestrel_store::{CertDirectory, P2pGroupDirectory, ProfileDirectory, StateFile};
use kestrel_testkit::{FakeL3, FakeWlan, MemorySecrets};
use kestrel_tests::{DenyAction, TestBus, TestEnv, run_kestrel, wait_until};
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

async fn cli_json(
    bus: &str,
    args: &[&str],
    stdin_data: Option<&str>,
) -> Result<serde_json::Value, String> {
    let bus = bus.to_owned();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let stdin_data = stdin_data.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_kestrel(&bus, true, &refs, stdin_data.as_deref())?;
        if out.trim().is_empty() {
            Ok(serde_json::Value::Null)
        } else {
            serde_json::from_str(&out).map_err(|e| format!("invalid json: {e}\n{out}"))
        }
    })
    .await
    .expect("join cli task")
}

async fn cli_text(bus: &str, args: &[&str], stdin_data: Option<&str>) -> Result<String, String> {
    let bus = bus.to_owned();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let stdin_data = stdin_data.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_kestrel(&bus, false, &refs, stdin_data.as_deref())
    })
    .await
    .expect("join cli task")
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_and_dbus_station_lifecycle_with_disk_stores() {
    let mut env = TestEnv::start_disk().await;
    let bus = env.bus.address().to_owned();

    let overview = cli_json(&bus, &["status"], None).await.expect("status");
    assert_eq!(overview["wireless_enabled"], true);
    assert_eq!(overview["devices"][0]["interface"], "wlan0");

    let text_status = cli_text(&bus, &["status"], None)
        .await
        .expect("text status");
    assert!(text_status.contains("wlan0"));

    // Implicit single-device resolution: no `-d wlan0` required.
    let scan = cli_json(&bus, &["scan"], None).await.expect("scan");
    assert_eq!(scan[0]["ssid"], "home");
    assert_eq!(scan[0]["known"], false);

    let joined = cli_json(
        &bus,
        &["connect", "home", "--secret-stdin", "-t", "10"],
        Some("super-secret\n"),
    )
    .await
    .expect("connect");
    assert_eq!(joined["state"], "connected");
    assert_eq!(joined["ssid"], "home");

    // Human single-device status prints a friendly network label, not a raw D-Bus path.
    let detail_text = cli_text(&bus, &["status", "wlan0"], None)
        .await
        .expect("status wlan0");
    assert!(detail_text.contains("Network: home ("), "{detail_text}");
    assert!(
        !detail_text.contains("/com/hihusky/Kestrel/"),
        "D-Bus path leaked in human output: {detail_text}"
    );

    let profiles = cli_json(&bus, &["network", "list"], None)
        .await
        .expect("network list");
    assert_eq!(profiles.as_array().expect("array").len(), 1);
    assert_eq!(profiles[0]["ssid"], "home");

    // `disconnect` waits until idle by default and disables autoconnect.
    cli_json(&bus, &["disconnect"], None)
        .await
        .expect("disconnect");
    let dev_status = cli_json(&bus, &["status", "wlan0"], None)
        .await
        .expect("status wlan0");
    assert_eq!(dev_status["state"], "idle");
    assert_eq!(dev_status["autoconnect_enabled"], false);

    // `connect` without a target resumes autoconnect.
    let resumed = cli_json(&bus, &["connect"], None)
        .await
        .expect("connect resume");
    assert_eq!(resumed["autoconnect"], true);

    cli_json(&bus, &["forget", "home", "-y"], None)
        .await
        .expect("forget");
    let profiles_after = cli_json(&bus, &["network", "list"], None)
        .await
        .expect("network list after forget");
    assert_eq!(profiles_after.as_array().expect("array").len(), 0);

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_device_requires_explicit_device_flag() {
    let mut env = TestEnv::start_memory().await;
    env.wlan.add_device("wlan1");
    let bus = env.bus.address().to_owned();

    wait_until(
        "second device registered",
        Duration::from_secs(5),
        || async {
            cli_json(&bus, &["status"], None)
                .await
                .ok()
                .and_then(|v| v["devices"].as_array().map(Vec::len))
                == Some(2)
        },
    )
    .await;

    // Omitting `-d` when two devices exist must fail clearly instead of guessing.
    let err = cli_json(&bus, &["scan", "--cached"], None)
        .await
        .unwrap_err();
    assert!(
        err.contains("wlan0") && err.contains("wlan1") && err.contains("-d/--device"),
        "unexpected ambiguity error: {err}"
    );

    // Explicit `-d wlan1` succeeds cleanly.
    cli_json(&bus, &["scan", "--cached", "-d", "wlan1"], None)
        .await
        .expect("explicit device scan");

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_default_device_resolves_multi_radio_cli() {
    let config = ControllerConfig {
        default_device: Some(InterfaceName::new("wlan1").expect("iface")),
        ..ControllerConfig::default()
    };
    let mut env = TestEnv::start_with_config(config).await;
    env.wlan.add_device("wlan1");
    let bus = env.bus.address().to_owned();

    wait_until(
        "configured default device registered",
        Duration::from_secs(5),
        || async {
            cli_json(&bus, &["status"], None)
                .await
                .ok()
                .and_then(|v| v["default_device"].as_str().map(str::to_owned))
                .as_deref()
                == Some("wlan1")
        },
    )
    .await;

    let overview = cli_json(&bus, &["status"], None).await.expect("status");
    assert_eq!(overview["default_device"], "wlan1");

    // Omitting `-d` automatically targets the configured default device (`wlan1`).
    cli_json(&bus, &["scan", "--cached"], None)
        .await
        .expect("default device scan");

    // Explicit `-d wlan0` still overrides the configured default device.
    cli_json(&bus, &["scan", "--cached", "-d", "wlan0"], None)
        .await
        .expect("explicit override scan");

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn disk_persistence_survives_runtime_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bus = TestBus::start();

    // First run: save profile, connect, disable wireless, shut down.
    {
        let wlan = FakeWlan::new();
        let l3 = FakeL3::new();
        wlan.add_device("wlan0");
        wlan.set_visible(vec![Bss {
            ssid: Ssid::new("office").expect("ssid"),
            bssid: MacAddress::from_octets([2, 0, 0, 0, 0, 2]),
            frequency: 5180,
            signal: -50,
            security: Security::Wpa2Psk,
        }]);
        let profiles = ProfileDirectory::new(dir.path().join("profiles"));
        let state = StateFile::new(dir.path().join("state.toml"));

        let catalog = Catalog::open(CatalogStores {
            profiles: Arc::new(profiles),
            secrets: Arc::new(MemorySecrets::default()),
            certs: Arc::new(CertDirectory::new(dir.path().join("certs"))),
            p2p_groups: Arc::new(P2pGroupDirectory::new(dir.path().join("p2p-groups"))),
        })
        .await
        .expect("catalog 1");
        let controller = Controller::start(
            ControllerConfig::default(),
            ControllerPorts {
                wlan: Arc::new(wlan),
                l3: Arc::new(l3),
                state: Arc::new(state),
            },
            catalog.clone(),
        )
        .await
        .expect("controller 1");
        let server = Server::serve(
            bus.connect().await,
            controller.handle(),
            catalog,
            Arc::new(AllowAll),
        )
        .await
        .expect("server 1");

        cli_json(
            bus.address(),
            &["connect", "office", "--secret-stdin", "-t", "10"],
            Some("office-pass\n"),
        )
        .await
        .expect("connect");
        cli_json(bus.address(), &["off"], None)
            .await
            .expect("wireless off");

        server.stop().await;
        controller.shutdown().await;
    }

    // Second run on the same directory: profile and wireless_enabled=false persist.
    {
        let wlan = FakeWlan::new();
        let l3 = FakeL3::new();
        wlan.add_device("wlan0");
        let profiles = ProfileDirectory::new(dir.path().join("profiles"));
        let state = StateFile::new(dir.path().join("state.toml"));

        let catalog = Catalog::open(CatalogStores {
            profiles: Arc::new(profiles),
            secrets: Arc::new(MemorySecrets::default()),
            certs: Arc::new(CertDirectory::new(dir.path().join("certs"))),
            p2p_groups: Arc::new(P2pGroupDirectory::new(dir.path().join("p2p-groups"))),
        })
        .await
        .expect("catalog 2");
        let controller = Controller::start(
            ControllerConfig::default(),
            ControllerPorts {
                wlan: Arc::new(wlan),
                l3: Arc::new(l3),
                state: Arc::new(state),
            },
            catalog.clone(),
        )
        .await
        .expect("controller 2");
        let server = Server::serve(
            bus.connect().await,
            controller.handle(),
            catalog,
            Arc::new(AllowAll),
        )
        .await
        .expect("server 2");

        let status = cli_json(bus.address(), &["status"], None)
            .await
            .expect("status");
        assert_eq!(status["wireless_enabled"], false);
        assert_eq!(status["devices"][0]["state"], "disabled");

        let profiles = cli_json(bus.address(), &["network", "list"], None)
            .await
            .expect("networks");
        assert_eq!(profiles[0]["ssid"], "office");

        server.stop().await;
        controller.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn authorizer_enforces_permissions_across_dbus_and_cli() {
    let mut env =
        TestEnv::start_with_authorizer(Arc::new(DenyAction(Action::ModifyProfiles)), false).await;
    let bus = env.bus.address().to_owned();

    // Read-only queries still succeed.
    cli_json(&bus, &["status"], None)
        .await
        .expect("status allowed");

    // Profile modification is denied with AccessDenied.
    let err = cli_json(
        &bus,
        &["network", "add", "restricted", "--security", "open"],
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("AccessDenied") || err.contains("denied"),
        "unexpected error: {err}"
    );

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dbus_p2p_session_connect_show_and_close() {
    let mut env = TestEnv::start_memory().await;

    let p2p = env.client.p2p("wlan0").await.expect("p2p proxy");
    let session_path = p2p
        .connect("02:00:00:00:aa:11", "pbc", "", 7, false)
        .await
        .expect("p2p connect");

    let group_if = InterfaceName::new("p2p-wlan0-0").expect("iface");
    let wlan_iface = InterfaceName::new("wlan0").expect("iface");
    env.wlan.emit_p2p(&P2pEvent::GroupStarted {
        device: wlan_iface,
        group_if,
        role: P2pRole::GroupOwner,
    });

    wait_until("session ready", Duration::from_secs(5), || async {
        match env.client.session(session_path.clone()).await {
            Ok(s) => s.state().await.is_ok_and(|st| st == "ready"),
            Err(_) => false,
        }
    })
    .await;

    let session = env
        .client
        .session(session_path.clone())
        .await
        .expect("session proxy");
    assert_eq!(session.state().await.expect("state"), "ready");
    session.close().await.expect("close session");

    wait_until("session closed", Duration::from_secs(5), || async {
        env.client.sessions().await.is_ok_and(|s| s.is_empty())
    })
    .await;

    env.shutdown().await;
}

#[derive(Debug)]
struct TestAgent {
    prompts: Arc<Mutex<Vec<String>>>,
    reply: String,
}

#[zbus::interface(name = "com.hihusky.Kestrel.Agent")]
#[allow(clippy::unnecessary_wraps, clippy::unused_self)]
impl TestAgent {
    fn request_secret(
        &self,
        _device: OwnedObjectPath,
        _profile: OwnedObjectPath,
        ssid: String,
        _security: String,
        _reason: String,
    ) -> zbus::fdo::Result<String> {
        self.prompts.lock().expect("lock").push(ssid);
        Ok(self.reply.clone())
    }

    fn authorize_peer(
        &self,
        _device: OwnedObjectPath,
        _peer: String,
        _name: String,
        _method: String,
    ) -> zbus::fdo::Result<(String, String)> {
        Ok(("pbc".to_owned(), String::new()))
    }

    fn display_pin(&self, _session: OwnedObjectPath, _peer: String, _pin: String) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn dbus_agent_supplies_missing_secret_and_station_connects() {
    let mut env = TestEnv::start_memory().await;
    let prompts = Arc::new(Mutex::new(Vec::new()));

    let agent_conn = env.bus.connect().await;
    let agent_path = "/com/example/TestAgent";
    agent_conn
        .object_server()
        .at(
            agent_path,
            TestAgent {
                prompts: Arc::clone(&prompts),
                reply: "agent-provided-pass".to_owned(),
            },
        )
        .await
        .expect("export agent");

    let agent_client = kestrel_api::client::Client::new(agent_conn)
        .await
        .expect("agent client");
    agent_client
        .manager()
        .await
        .expect("manager")
        .register_agent(&OwnedObjectPath::try_from(agent_path).expect("path"))
        .await
        .expect("register agent");

    // Add a profile without a secret, then connect; the runtime should ask the agent.
    let settings: kestrel_api::ProfileSettings = HashMap::from([
        (
            "ssid".to_owned(),
            OwnedVariant::try_from(Variant::from("home")).expect("variant"),
        ),
        (
            "security".to_owned(),
            OwnedVariant::try_from(Variant::from("wpa-personal")).expect("variant"),
        ),
    ]);
    let profile_path = env
        .client
        .manager()
        .await
        .expect("manager")
        .add_profile(settings, kestrel_api::SecretBundle::new())
        .await
        .expect("add profile");
    let profile = env
        .client
        .profile(profile_path.clone())
        .await
        .expect("profile");
    let id = profile.id().await.expect("id");
    assert_ne!(id, "");
    let _parsed: ProfileId = id.parse().expect("valid profile id");

    env.client
        .device("wlan0")
        .await
        .expect("device")
        .connect(&profile_path)
        .await
        .expect("connect profile");

    wait_until(
        "connected via agent secret",
        Duration::from_secs(5),
        || async {
            env.client
                .device("wlan0")
                .await
                .expect("device")
                .state()
                .await
                .expect("state")
                == "connected"
        },
    )
    .await;

    assert_eq!(prompts.lock().expect("lock").as_slice(), ["home"]);
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn cli_hotspot_lifecycle_and_certificate_store() {
    let mut env = TestEnv::start_disk().await;
    let bus = env.bus.address().to_owned();

    let devices =
        cli_json(&bus, &["status"], None).await.expect("status")["devices"][0]["capabilities"]
            .clone();
    assert!(
        devices
            .as_array()
            .expect("capabilities")
            .iter()
            .any(|c| c == "access-point"),
        "the fake device is AP capable"
    );

    // Status of an idle hotspot is readable before anything starts.
    let idle = cli_json(&bus, &["hotspot", "-d", "wlan0"], None)
        .await
        .expect("hotspot status");
    assert_eq!(idle["state"], "stopped");

    // `hotspot on` waits until active by default and returns full status.
    let active = cli_json(
        &bus,
        &["hotspot", "on", "lab-ap", "--secret-stdin"],
        Some("hotspot-pass\n"),
    )
    .await
    .expect("hotspot on");
    assert_eq!(active["state"], "active");
    assert_eq!(active["ssid"], "lab-ap");
    assert_eq!(active["security"], "wpa-personal");
    assert!(
        active["gateway"].as_str().is_some_and(|g| g.contains('/')),
        "the hotspot serves a subnet: {active:?}"
    );

    // `hotspot off` waits until stopped by default.
    cli_json(&bus, &["hotspot", "off"], None)
        .await
        .expect("hotspot off");
    let stopped = cli_json(&bus, &["hotspot", "-d", "wlan0"], None)
        .await
        .expect("hotspot status");
    assert_eq!(stopped["state"], "stopped");

    // Enterprise network auto-imports a local PEM file passed to `--ca-cert`.
    let dir = tempfile::tempdir().expect("tempdir");
    let pem = dir.path().join("Lab CA.pem");
    std::fs::write(
        &pem,
        "-----BEGIN CERTIFICATE-----\nMAowAwIBAQMDAAEC\n-----END CERTIFICATE-----\n",
    )
    .expect("write pem");

    let created = cli_json(
        &bus,
        &[
            "network",
            "add",
            "corp",
            "--security",
            "wpa-enterprise",
            "--eap",
            "peap",
            "--identity",
            "alice@corp.example",
            "--phase2",
            "mschapv2",
            "--ca-cert",
            pem.to_str().expect("utf8"),
            "--domain-suffix-match",
            "corp.example",
            "--secret-stdin",
            "--priority",
            "1",
        ],
        Some("eap-password\n"),
    )
    .await
    .expect("enterprise network add");
    let profile_id = created["id"].as_str().expect("id").to_owned();
    let shown = cli_json(&bus, &["network", "show", &profile_id], None)
        .await
        .expect("network show");
    assert_eq!(shown["security"], "wpa-enterprise");
    assert_eq!(shown["enterprise.eap"], "peap");
    let cert_id = shown["enterprise.ca_cert"]
        .as_str()
        .expect("auto-imported cert id")
        .to_owned();
    assert_ne!(cert_id, "");
    assert_eq!(shown["enterprise.domain_suffix_match"], "corp.example");
    assert_eq!(shown["has_secret"], true);

    // Verify certificate store invariants over D-Bus:
    // 1. Passing the same PEM file to a second network deduplicates by SHA-256 fingerprint.
    let created2 = cli_json(
        &bus,
        &[
            "network",
            "add",
            "corp-guest",
            "--security",
            "wpa-enterprise",
            "--eap",
            "peap",
            "--identity",
            "bob@corp.example",
            "--phase2",
            "mschapv2",
            "--ca-cert",
            pem.to_str().expect("utf8"),
            "--secret-stdin",
        ],
        Some("eap-password-2\n"),
    )
    .await
    .expect("second enterprise network add");
    let profile_id2 = created2["id"].as_str().expect("id2").to_owned();
    let shown2 = cli_json(&bus, &["network", "show", &profile_id2], None)
        .await
        .expect("network show 2");
    assert_eq!(shown2["enterprise.ca_cert"], cert_id);
    let certs = env.client.certificates().await.expect("certificates");
    assert_eq!(certs.len(), 1, "identical PEM must be deduplicated");
    assert_eq!(certs[0].id().await.expect("cert id"), cert_id);
    assert_eq!(certs[0].name().await.expect("cert name"), "Lab CA");

    // 2. A failed `network add` rolls back any freshly imported certificate instead of leaking it.
    let pem2 = dir.path().join("Orphan CA.pem");
    std::fs::write(
        &pem2,
        "-----BEGIN CERTIFICATE-----\nMAowAwIBAQMDAAED\n-----END CERTIFICATE-----\n",
    )
    .expect("write pem2");
    let _failed = cli_json(
        &bus,
        &[
            "network",
            "add",
            "broken-corp",
            "--security",
            "wpa-enterprise",
            "--eap",
            "peap",
            "--ca-cert",
            pem2.to_str().expect("utf8"),
            "--secret-stdin",
        ],
        Some("pw\n"),
    )
    .await
    .unwrap_err();
    assert_eq!(
        env.client.certificates().await.expect("certs").len(),
        1,
        "failed network add must roll back freshly imported certificate"
    );

    // 3. Deleting a certificate is refused while any saved network references it.
    let err = certs[0].delete().await.unwrap_err().to_string();
    assert!(err.contains("Busy") || err.contains("busy"), "{err}");

    cli_json(&bus, &["forget", &profile_id, "-y"], None)
        .await
        .expect("forget enterprise network 1");
    cli_json(&bus, &["forget", &profile_id2, "-y"], None)
        .await
        .expect("forget enterprise network 2");
    certs[0].delete().await.expect("delete unreferenced cert");
    assert!(env.client.certificates().await.expect("certs").is_empty());

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn p2p_persistent_groups_via_dbus() {
    let mut env = TestEnv::start_memory().await;
    let p2p = env.client.p2p("wlan0").await.expect("p2p proxy");

    let first_session = p2p
        .connect("02:00:00:00:aa:55", "pbc", "", 15, true)
        .await
        .expect("p2p connect");
    env.wlan.emit_p2p(&P2pEvent::PersistentGroupFormed {
        device: InterfaceName::new("wlan0").expect("iface"),
        role: P2pRole::GroupOwner,
        ssid: Ssid::new("DIRECT-lab").expect("ssid"),
        go_address: MacAddress::from_octets([2, 0, 0, 0, 0, 0x55]),
        psk: kestrel_model::Secret::new("group-psk"),
    });

    wait_until("group saved", Duration::from_secs(5), || async {
        env.client.p2p_groups().await.is_ok_and(|g| !g.is_empty())
    })
    .await;
    let groups = env.client.p2p_groups().await.expect("p2p groups");
    let group_path = groups[0].inner().path().to_owned();
    assert_eq!(groups[0].ssid().await.expect("ssid"), "DIRECT-lab");
    assert_eq!(groups[0].role().await.expect("role"), "group-owner");

    let sessions_before = env
        .wlan
        .calls()
        .iter()
        .filter(|c| matches!(c, kestrel_testkit::WlanCall::P2pConnectPersistent { .. }))
        .count();
    // The connect above still holds the device; only one session at a time.
    env.client
        .session(first_session)
        .await
        .expect("session")
        .close()
        .await
        .expect("close first session");
    wait_until("first session closed", Duration::from_secs(5), || async {
        env.client.sessions().await.is_ok_and(|s| s.is_empty())
    })
    .await;

    let second_session = p2p
        .connect_persistent(&group_path, "02:00:00:00:aa:56", 0)
        .await
        .expect("p2p reconnect");
    let sessions_after = env
        .wlan
        .calls()
        .iter()
        .filter(|c| matches!(c, kestrel_testkit::WlanCall::P2pConnectPersistent { .. }))
        .count();
    assert_eq!(sessions_after, sessions_before + 1, "WPS is skipped");

    env.client
        .session(second_session)
        .await
        .expect("session 2")
        .close()
        .await
        .expect("close second session");
    wait_until("sessions closed", Duration::from_secs(5), || async {
        env.client.sessions().await.is_ok_and(|s| s.is_empty())
    })
    .await;

    groups[0].delete().await.expect("group delete");
    assert!(
        env.client
            .p2p_groups()
            .await
            .expect("groups after delete")
            .is_empty()
    );

    env.shutdown().await;
}
