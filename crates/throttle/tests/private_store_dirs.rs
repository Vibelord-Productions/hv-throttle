//! The provider-credential store creates its own directories owner-only
//! (0700, I7) and leaves an existing directory's mode alone; the file stays
//! 0600. S12 C48.1 (run 26): the store appears after every boot since the
//! GraphLake service token is seeded at boot, so its directories must not be
//! group- or world-listable.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use throttle::config::{CredentialsStore, PoolKind};
use throttle::credential::Credential;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn seed(paths: &RuntimePaths) -> PathBuf {
    throttle::config::set_active_credentials_path(paths);
    CredentialsStore::mutate(|store| {
        store.insert(
            PoolKind::Legacy,
            "c48.probe".to_owned(),
            Credential::Apikey {
                key: "probe".to_owned(),
            },
        );
        Ok(())
    })
    .expect("the store mutation succeeds on a fresh root");
    paths.credentials_file()
}

#[test]
fn the_store_creates_its_directories_owner_only_and_keeps_an_existing_one() {
    // Fresh root: config/ and the store's own directory are created 0700.
    let root = tempfile::tempdir().expect("scratch root");
    let config = root.path().join("config");
    assert!(!config.exists());
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        config.clone(),
        root.path().join("data"),
    );
    let file = seed(&paths);
    let store_dir = file
        .parent()
        .expect("the store file has a parent")
        .to_path_buf();
    assert_eq!(mode(&config), 0o700, "OBSERVED config/ mode; EXPECTED 0700");
    assert_eq!(
        mode(&store_dir),
        0o700,
        "OBSERVED {} mode; EXPECTED 0700",
        store_dir.display()
    );
    assert_eq!(
        mode(&file),
        0o600,
        "OBSERVED store file mode; EXPECTED 0600"
    );

    // An existing config/ keeps its mode (the installer owns what it made);
    // only what the store adds is 0700.
    let root = tempfile::tempdir().expect("scratch root");
    let config = root.path().join("config");
    std::fs::create_dir(&config).expect("pre-made config/");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).expect("0755");
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        config.clone(),
        root.path().join("data"),
    );
    let file = seed(&paths);
    assert_eq!(
        mode(&config),
        0o755,
        "OBSERVED a pre-made config/ changed; EXPECTED untouched"
    );
    let store_dir = file.parent().expect("parent");
    if store_dir != config {
        assert_eq!(
            mode(store_dir),
            0o700,
            "OBSERVED {} mode; EXPECTED 0700",
            store_dir.display()
        );
    }
    assert_eq!(mode(&file), 0o600);
}
