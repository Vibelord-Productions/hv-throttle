//! Independent SQLite observation at the provider boundary.

use std::path::Path;

pub fn committed(root: &Path) -> bool {
    let path = root.join("state.sqlite");
    if !path.exists() {
        return false;
    }
    let connection =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let tables: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'hv_inference_requests'",
        [], |row| row.get(0),
    ).unwrap();
    if tables == 0 {
        return false;
    }
    let rows: i64 = connection.query_row(
        "SELECT count(*) FROM hv_inference_requests WHERE payload_digest IS NOT NULL AND operation_id IS NOT NULL AND principal_id IS NOT NULL AND request_class IS NOT NULL AND catalog_revision IS NOT NULL",
        [], |row| row.get(0),
    ).unwrap();
    rows == 1
}

pub fn observe_dispatch(root: &Path) {
    use std::io::Write as _;
    // Take the independent observation before the provider returns its head.
    let observed = if committed(root) {
        "committed"
    } else {
        "missing"
    };
    let mut calls = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("calls"))
        .unwrap();
    writeln!(calls, "{observed}").unwrap();
    calls.sync_all().unwrap();
    if std::env::var("HV_CP17_RACER").is_ok() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !root.join("provider-release").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "provider release timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
