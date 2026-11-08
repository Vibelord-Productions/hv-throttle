//! DEF-622 detector — the provider-credential store is identity-scoped.
//!
//! Before this closed, `src/config.rs`'s credential loader resolved
//! `throttle_base::credentials_path()` (the PRODUCTION identity's
//! `<config>/throttle/credentials.json`) regardless of the composing product,
//! so an RC-identity actuator read — and its live-creds refresh wrote — the
//! deployed product's store. The fix threads the ACTIVE product's
//! `RuntimePaths` through `active_credentials_path()`, which every runtime read
//! ([`CredentialsStore::load`]/[`load_strict_async`]) and every refresh-WRITE
//! ([`CredentialsStore::mutate`] plus its cross-process refresh lock) resolves.
//!
//! This test composes EACH identity and asserts the resolved store path. On the
//! ambient pre-fix code — or with the fix's mechanism removed (the accessor
//! reverted to `credentials_path()`) — the RC composition resolves the
//! production path and this test goes RED, reproducing the original custody
//! shape. The end-to-end companion is `apps/throttle-rc`'s `rc_integrated_proof`
//! (the moved credential plant).

use std::path::PathBuf;

use throttle::config::{active_credentials_path, set_active_credentials_path};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY, RC_IDENTITY};

fn config_root() -> PathBuf {
    // A deterministic scratch root; the paths are pure derivations from it, so
    // nothing is read or written on disk.
    PathBuf::from("/tmp/def622-scope-root/config")
}

fn data_root() -> PathBuf {
    PathBuf::from("/tmp/def622-scope-root/data")
}

#[test]
fn credential_store_resolves_the_active_product_identity() {
    let config = config_root();
    let production = RuntimePaths::from_roots(&PRODUCTION_IDENTITY, config.clone(), data_root());
    let candidate = RuntimePaths::from_roots(&RC_IDENTITY, config.clone(), data_root());

    let production_store = production.credentials_file();
    let candidate_store = candidate.credentials_file();

    // The two products' stores are genuinely different files — the whole point
    // of the custody split. If they ever coincided the assertions below would
    // pass vacuously.
    assert_ne!(
        production_store, candidate_store,
        "production and RC credential stores must be distinct files"
    );
    assert!(
        production_store.ends_with("throttle/credentials.json"),
        "production store is <config>/throttle/credentials.json: {}",
        production_store.display()
    );
    assert!(
        candidate_store.ends_with("throttle-rc/credentials.json"),
        "RC store is <config>/throttle-rc/credentials.json: {}",
        candidate_store.display()
    );

    // Composing the CANDIDATE resolves the CANDIDATE's store — RED on the
    // ambient code, where the loader ignored the composition and resolved the
    // production path.
    set_active_credentials_path(&candidate);
    assert_eq!(
        active_credentials_path(),
        candidate_store,
        "an RC-identity actuator must resolve its OWN credential store for both read and refresh-write"
    );

    // Composing the PRODUCTION identity resolves the production store.
    set_active_credentials_path(&production);
    assert_eq!(
        active_credentials_path(),
        production_store,
        "a production-identity actuator must resolve the production credential store"
    );
}
