//! End-to-end tests for the pure-userspace `subtty hub` and driverless client bridge.
//!
//! Exercises:
//!   1. `subtty` client -> `UserspaceHubBridge` -> `subtty hub` -> `subtty agent` (obfuscated & plain)
//!      - `info`, `exec --json`, `put`, `get` with BLAKE2b-256 verification
//!   2. Hub security invariants:
//!      - Anti-spoofing drops packets whose inner IPv4 source does not match the peer's assigned IP
//!      - Unauthenticated / garbage UDP datagrams are dropped silently

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;
use subtty::hub::{run_hub_with_shutdown, HubConfig, HubPeerConfig, HubStats};
use subtty::wire::{current_boot_epoch, WireLink};

#[cfg(feature = "desktop")]
fn run_full_hub_chain(obfuscate: bool) {
    use std::net::SocketAddr;
    use subtty::audit::AuditLogger;
    use subtty::client::{run_exec_json, run_file_get, run_file_put, run_node_info};
    use subtty::client_bridge::{ClientBridgeConfig, UserspaceHubBridge};
    use subtty::netstack::{run_tunnel_reactor, NetStats, ReactorConfig};
    use subtty::pty::default_shell;
    use subtty::session::{handle_channel_session, SessionContext};
    use subtty::wire::derive_default_auth_key;

    let client_psk = [0x11u8; 32];
    let agent_psk = [0x22u8; 32];
    let client_ip = Ipv4Addr::new(10, 70, 0, 2);
    let agent_ip = Ipv4Addr::new(10, 70, 0, 10);
    let agent_port = 2222u16;

    // 1. Start pure-userspace `subtty hub`
    let hub_shutdown = Arc::new(AtomicBool::new(false));
    let hub_stats = Arc::new(HubStats::default());
    let (bound_tx, bound_rx) = mpsc::channel();
    let hub_cfg = HubConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        hub_id: 1,
        obfuscate,
        peers: vec![
            HubPeerConfig {
                id: 2,
                ip: client_ip,
                psk: client_psk,
                name: Some("test-client".into()),
            },
            HubPeerConfig {
                id: 10,
                ip: agent_ip,
                psk: agent_psk,
                name: Some("test-agent".into()),
            },
        ],
        debug: false,
    };
    let hub_stop = Arc::clone(&hub_shutdown);
    let hub_st = Arc::clone(&hub_stats);
    let hub_thread = thread::spawn(move || {
        run_hub_with_shutdown(&hub_cfg, hub_stop, hub_st, Some(bound_tx)).unwrap();
    });
    let hub_addr: SocketAddr = bound_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("hub failed to bind");

    // 2. Start `subtty agent` connected to `subtty hub`
    let agent_shutdown = Arc::new(AtomicBool::new(false));
    let agent_stats = Arc::new(NetStats::default());
    let agent_auth_key = derive_default_auth_key(&agent_psk);
    let agent_link = WireLink::new(&agent_psk, 10, 1, obfuscate, current_boot_epoch().unwrap()).unwrap();
    let reactor_cfg = ReactorConfig {
        hub_addr,
        overlay_ip: agent_ip,
        overlay_prefix: 24,
        listen_port: agent_port,
        mtu: 1380,
        keepalive_secs: 5,
        debug: false,
    };
    let agent_stop = Arc::clone(&agent_shutdown);
    let agent_st = Arc::clone(&agent_stats);
    let agent_thread = thread::spawn(move || {
        let ctx_stats = Arc::clone(&agent_st);
        let start_time = std::time::Instant::now();
        run_tunnel_reactor(
            reactor_cfg,
            agent_link,
            agent_stop,
            agent_st,
            move |stream| {
                let ctx = SessionContext {
                    auth_key: agent_auth_key,
                    shell: default_shell().to_string(),
                    overlay_ip: agent_ip,
                    listen_port: agent_port,
                    service_name: "subtty-test".into(),
                    start_time,
                    stats: Arc::clone(&ctx_stats),
                    audit: AuditLogger::noop(),
                    debug: false,
                };
                thread::spawn(move || {
                    handle_channel_session(stream, ctx);
                });
            },
        )
        .unwrap();
    });

    // Give agent a brief moment to send its initial keepalive so hub learns its endpoint.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while hub_stats.keepalive_rx.load(Ordering::Relaxed) == 0
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        hub_stats.keepalive_rx.load(Ordering::Relaxed) >= 1,
        "hub should have received agent initial keepalive"
    );

    // 3. Start driverless `UserspaceHubBridge` for the client
    let bridge_config = ClientBridgeConfig {
        hub_addr,
        hub_id: 1,
        client_id: 2,
        client_ip,
        client_prefix: 24,
        client_psk,
        remote_target: SocketAddr::from((agent_ip, agent_port)),
        mtu: 1380,
        obfuscate,
        keepalive_secs: 5,
        debug: false,
    };
    let bridge = UserspaceHubBridge::start(bridge_config.clone()).expect("start client bridge");
    let target = bridge.local_addr().to_string();

    // 4. Verify `info`
    run_node_info(&target, agent_auth_key, true, Some(10), false)
        .expect("run_node_info through subtty hub");

    // Independent CLI invocations each start a fresh bridge for the same peer.
    // The agent may still have the previous TCP connection in its socket set.
    drop(bridge);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while agent_stats.active_sessions.load(Ordering::Relaxed) != 0
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(agent_stats.active_sessions.load(Ordering::Relaxed), 0);
    let bridge = UserspaceHubBridge::start(bridge_config).expect("restart client bridge");
    let target = bridge.local_addr().to_string();

    // 5. Verify `exec --json`
    let code = run_exec_json(
        &target,
        agent_auth_key,
        "echo subtty-hub-e2e-ok".to_string(),
        Some(10),
        false,
    )
    .expect("run_exec_json through subtty hub");
    assert_eq!(code, 0);

    // 6. Verify `put` & `get` round-trip with BLAKE2b-256 verification
    let tmp_dir = std::env::temp_dir().join(format!(
        "subtty-hub-e2e-{}-{}",
        std::process::id(),
        if obfuscate { "obfs" } else { "plain" }
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let src_file = tmp_dir.join("src.bin");
    let remote_file = tmp_dir.join("remote.bin");
    let dst_file = tmp_dir.join("dst.bin");
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_file, &payload).unwrap();

    run_file_put(
        &target,
        agent_auth_key,
        src_file.to_str().unwrap(),
        remote_file.to_str().unwrap(),
        Some(15),
        false,
    )
    .expect("file put through hub");
    run_file_get(
        &target,
        agent_auth_key,
        remote_file.to_str().unwrap(),
        dst_file.to_str().unwrap(),
        Some(15),
        false,
    )
    .expect("file get through hub");
    assert_eq!(std::fs::read(&dst_file).unwrap(), payload);

    // Confirm traffic genuinely transited the hub in both directions.
    assert!(hub_stats.rx_packets.load(Ordering::Relaxed) > 0);
    assert!(hub_stats.tx_packets.load(Ordering::Relaxed) > 0);

    // Clean shutdown
    drop(bridge);
    agent_shutdown.store(true, Ordering::Relaxed);
    hub_shutdown.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
    let _ = hub_thread.join();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(feature = "desktop")]
#[test]
fn hub_e2e_obfuscated_exec_info_and_file_transfer() {
    run_full_hub_chain(true);
}

#[cfg(feature = "desktop")]
#[test]
fn hub_e2e_plaintext_header_fast_path() {
    run_full_hub_chain(false);
}

#[test]
fn hub_drops_spoofed_source_ip_and_garbage_datagrams() {
    let psk_a = [0x33u8; 32];
    let psk_b = [0x44u8; 32];
    let ip_a = Ipv4Addr::new(10, 70, 0, 2);
    let ip_b = Ipv4Addr::new(10, 70, 0, 10);

    let shutdown = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(HubStats::default());
    let (bound_tx, bound_rx) = mpsc::channel();
    let cfg = HubConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        hub_id: 1,
        obfuscate: true,
        peers: vec![
            HubPeerConfig {
                id: 2,
                ip: ip_a,
                psk: psk_a,
                name: None,
            },
            HubPeerConfig {
                id: 10,
                ip: ip_b,
                psk: psk_b,
                name: None,
            },
        ],
        debug: false,
    };
    let stop = Arc::clone(&shutdown);
    let st = Arc::clone(&stats);
    let hub_thread = thread::spawn(move || {
        run_hub_with_shutdown(&cfg, stop, st, Some(bound_tx)).unwrap();
    });
    let hub_addr = bound_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    // 1. Send unauthenticated garbage datagram
    sock.send_to(b"not-a-valid-wire-v1-packet-at-all-1234567890", hub_addr)
        .unwrap();

    // 2. Send valid Wire v1 packet from Peer 2, but spoof inner IPv4 src as 10.70.0.99
    let mut link_a = WireLink::new(&psk_a, 2, 1, true, current_boot_epoch().unwrap()).unwrap();
    let mut fake_ipv4 = [0u8; 20];
    fake_ipv4[0] = 0x45; // IPv4, IHL=5
    fake_ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
    fake_ipv4[12..16].copy_from_slice(&[10, 70, 0, 99]); // spoofed src
    fake_ipv4[16..20].copy_from_slice(&ip_b.octets());
    let dg = link_a.encode_data(&fake_ipv4).unwrap();
    sock.send_to(&dg, hub_addr).unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while (stats.rx_drop.load(Ordering::Relaxed) == 0
        || stats.spoof_drop.load(Ordering::Relaxed) == 0)
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }

    assert!(stats.rx_drop.load(Ordering::Relaxed) >= 1);
    assert!(stats.spoof_drop.load(Ordering::Relaxed) >= 1);
    assert_eq!(stats.tx_packets.load(Ordering::Relaxed), 0);

    shutdown.store(true, Ordering::Relaxed);
    let _ = hub_thread.join();
}
