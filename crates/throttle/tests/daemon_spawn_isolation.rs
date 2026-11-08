#![cfg(target_os = "linux")]
//! BEY-7368: actual socket ownership and per-attempt migration custody.
//! This process-spawning target is registered only in the sqlite+heavy tier.

mod support;

use std::collections::BTreeSet;
use std::net::TcpListener;

use support::{PortReservations, SpawnOptions, SpawnedDaemon};

#[test]
fn an_attempt_reserves_distinct_ports_until_transfer() {
    let reservations = PortReservations::new(4);
    assert_eq!(reservations.ports().len(), 4);
    assert_eq!(
        reservations
            .ports()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        4,
        "one attempt must never assign the same port to two listeners"
    );
    for port in reservations.ports() {
        let error = TcpListener::bind(("127.0.0.1", *port))
            .expect_err("each port must remain reserved until the actual owner takes it");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_start_cannot_poison_the_next_attempts_migration_backup() {
    let blocker = TcpListener::bind("127.0.0.1:0").expect("hold first control port");
    let blocked_port = blocker.local_addr().unwrap().port();
    let executable =
        std::fs::canonicalize(env!("CARGO_BIN_EXE_throttle")).expect("built daemon absolute path");
    let mut daemon = SpawnedDaemon::spawn_with_opts(
        "retry-migration-custody",
        &executable,
        SpawnOptions {
            first_attempt_control_port: Some(blocked_port),
            ..SpawnOptions::default()
        },
    )
    .await;

    assert_eq!(daemon.health().await["status"], "ok");
    assert_ne!(daemon.control_port(), blocked_port);
    let root = daemon.log_path().parent().unwrap().to_owned();
    let first_config = root.join("attempt-1/config/throttle/config.toml");
    assert_ne!(daemon.config_path(), first_config);
    let first_backup = first_config.with_file_name("config.toml.bak-pre-v5");
    let first_bytes = std::fs::read(&first_backup).expect("failed attempt made a migration backup");
    let first: toml::Value = toml::from_str(std::str::from_utf8(&first_bytes).unwrap()).unwrap();
    assert_eq!(first["schema_version"].as_integer(), Some(4));
    assert_eq!(
        first["server"]["control_port"].as_integer(),
        Some(i64::from(blocked_port))
    );
    let log = std::fs::read_to_string(daemon.log_path()).unwrap();
    assert!(
        log.to_ascii_lowercase().contains("address already in use"),
        "the first real child must have hit the held control socket: {log}"
    );

    let accepted_config = daemon.config_path().to_owned();
    let accepted_backup = accepted_config.with_file_name("config.toml.bak-pre-v5");
    let accepted_bytes = std::fs::read(&accepted_backup).expect("accepted attempt's own backup");
    let accepted: toml::Value =
        toml::from_str(std::str::from_utf8(&accepted_bytes).unwrap()).unwrap();
    assert_eq!(
        accepted["server"]["control_port"].as_integer(),
        Some(i64::from(daemon.control_port()))
    );
    assert_ne!(
        first_bytes, accepted_bytes,
        "attempt backups must retain their own original config"
    );

    // A later startup retry isolates state; an intentional respawn preserves
    // the accepted config, ports and durable directory instead.
    let marker = daemon.data_dir().join("retry-custody-marker");
    std::fs::write(&marker, b"accepted state").unwrap();
    let control_port = daemon.control_port();
    daemon.kill9();
    daemon.respawn().await;
    assert_eq!(daemon.health().await["status"], "ok");
    assert_eq!(daemon.config_path(), accepted_config);
    assert_eq!(daemon.control_port(), control_port);
    assert_eq!(std::fs::read(marker).unwrap(), b"accepted state");
    assert_eq!(std::fs::read(first_backup).unwrap(), first_bytes);
    assert_eq!(std::fs::read(accepted_backup).unwrap(), accepted_bytes);
    drop(daemon);
    assert!(
        !root.exists(),
        "cleanup must include failed attempts and shared logs"
    );
}
