//! Lane-bus refusal-table gate.
//!
//! Every lane-bus 4xx/5xx is a named [`super::RefusalSite`] constant emitted
//! through [`super::refuse`]. The unit test below scans the PRODUCTION text of
//! every `src/lane_bus/*.rs` file (comments stripped, everything from the
//! first `#[cfg(test)]` on excluded) and asserts:
//!
//! 1. every `refuse(<SITE>` call names a `const <SITE>: RefusalSite` defined
//!    in the same file whose `(status, code)` appears in
//!    `http::REFUSALS ∪ registry::REFUSALS ∪ inbox::REFUSALS ∪
//!    identity::REFUSALS ∪ lookup::REFUSALS ∪ roles::REFUSALS`;
//! 2. each `(status, code)` appears exactly once in that union and every
//!    union entry is emitted by at least one `refuse(` call (no dead row);
//! 3. no file other than `mod.rs` (which implements `refuse`) names a 4xx/5xx
//!    `StatusCode::` constant — a bare status emission cannot bypass the
//!    table.
//!
//! The ROOT refusal registry closes the rest of the tree: `src/refusal_taxonomy.rs`
//! `REGISTERED_LANE_BUS_REFUSALS` lists every lane-bus `(status, code,
//! file)` and its test turns red on an unregistered, changed or 429 lane-bus
//! refusal (plan condition 2: every new 4xx is registered in the root
//! registry), and
//! `lane_bus_refuse_call_sites_outside_the_module_name_a_registered_table_constant`
//! scans the production text of every `src/**` and `crates/*/src/**` file
//! OUTSIDE src/lane_bus (the provider-fallback guard in `src/proxy.rs` is one
//! such emission) and requires every `lane_bus::refuse(` call to name a
//! `lane_bus::{http,registry,inbox,identity,lookup,roles}::<CONST>` that is in
//! that module's `REFUSALS` table — an inline `RefusalSite { .. }`, a local constant or an
//! imported `refuse` is red. So: this gate proves every emission inside the
//! module is in the tables, the root scan proves every emission outside it
//! is, and the root registry proves every table row is registered. The lane
//! bus emits no 429 by design.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::{http, identity, inbox, lookup, registry, roles, RefusalSite};

    /// Every lane-bus source file, read at compile time so a new file cannot
    /// hide from the scan: `every_lane_bus_file_is_scanned` pins the list
    /// against the directory.
    const SOURCES: &[(&str, &str)] = &[
        ("auth.rs", include_str!("auth.rs")),
        ("delivery.rs", include_str!("delivery.rs")),
        ("http.rs", include_str!("http.rs")),
        ("identity.rs", include_str!("identity.rs")),
        ("inbox.rs", include_str!("inbox.rs")),
        ("lookup.rs", include_str!("lookup.rs")),
        ("mod.rs", include_str!("mod.rs")),
        ("refusals.rs", include_str!("refusals.rs")),
        ("registry.rs", include_str!("registry.rs")),
        ("roles.rs", include_str!("roles.rs")),
    ];

    /// Status constants that are never refusals.
    const SUCCESS_STATUSES: &[&str] = &["OK", "ACCEPTED", "NO_CONTENT", "NOT_MODIFIED"];

    /// Drop `//` comments (outside string literals) and cut the file at its
    /// first `#[cfg(test)]` attribute: only production text is policed.
    fn production_text(source: &str) -> String {
        let mut out = String::new();
        for line in source.lines() {
            if line.trim_start().starts_with("#[cfg(test)]") {
                break;
            }
            let mut in_string = false;
            let mut escaped = false;
            let mut previous = '\0';
            let mut kept = String::new();
            for ch in line.chars() {
                if in_string {
                    kept.push(ch);
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_string = false;
                    }
                } else if ch == '/' && previous == '/' {
                    kept.pop();
                    break;
                } else {
                    if ch == '"' {
                        in_string = true;
                    }
                    kept.push(ch);
                }
                previous = ch;
            }
            out.push_str(&kept);
            out.push('\n');
        }
        out
    }

    type Site = (u16, String);

    /// Run the three checks over `(file, source)` pairs against `table`.
    fn check(sources: &[(&str, &str)], table: &[RefusalSite]) -> Result<(), String> {
        let definition = regex::Regex::new(
            r#"const\s+([A-Z][A-Z0-9_]*)\s*:\s*RefusalSite\s*=\s*RefusalSite\s*\{\s*status:\s*(\d+)\s*,\s*code:\s*"([a-z_]+)""#,
        )
        .unwrap();
        let call =
            regex::Regex::new(r"(^|[^A-Za-z0-9_])refuse\(\s*([A-Za-z_][A-Za-z0-9_:]*)").unwrap();
        let status_name = regex::Regex::new(r"StatusCode::([A-Z][A-Z_]*)").unwrap();

        let mut union: BTreeMap<Site, usize> = BTreeMap::new();
        for site in table {
            *union
                .entry((site.status, site.code.to_owned()))
                .or_default() += 1;
        }
        if let Some(((status, code), count)) = union.iter().find(|(_, count)| **count != 1) {
            return Err(format!(
                "({status}, {code}) appears {count} times in the refusal union"
            ));
        }

        let mut emitted: BTreeSet<Site> = BTreeSet::new();
        for (file, source) in sources {
            let text = production_text(source);
            let mut defined: BTreeMap<String, Site> = BTreeMap::new();
            for captures in definition.captures_iter(&text) {
                let status: u16 = captures[2]
                    .parse()
                    .map_err(|_| format!("{file}: unparsable status in {}", &captures[0]))?;
                defined.insert(captures[1].to_owned(), (status, captures[3].to_owned()));
            }
            for captures in call.captures_iter(&text) {
                let whole = captures.get(0).unwrap();
                let before = &text[..whole.start() + captures[1].len()];
                if before.trim_end().ends_with("fn") {
                    continue; // the `pub fn refuse(` definition itself
                }
                let ident = captures[2].rsplit("::").next().unwrap_or_default();
                let site = defined.get(ident).ok_or_else(|| {
                    format!("{file}: refuse({ident}, ..) names no RefusalSite const in this file")
                })?;
                if !union.contains_key(site) {
                    return Err(format!(
                        "{file}: refuse({ident}) emits ({}, {}) which no REFUSALS table registers",
                        site.0, site.1
                    ));
                }
                emitted.insert(site.clone());
            }
            if *file != "mod.rs" {
                for captures in status_name.captures_iter(&text) {
                    let name = &captures[1];
                    if !SUCCESS_STATUSES.contains(&name) {
                        return Err(format!(
                            "{file}: bare StatusCode::{name} emission bypasses the refusal table"
                        ));
                    }
                }
            }
        }
        for site in union.keys() {
            if !emitted.contains(site) {
                return Err(format!(
                    "registered refusal ({}, {}) is never emitted (dead table row)",
                    site.0, site.1
                ));
            }
        }
        Ok(())
    }

    fn union() -> Vec<RefusalSite> {
        http::REFUSALS
            .iter()
            .chain(registry::REFUSALS)
            .chain(inbox::REFUSALS)
            .chain(identity::REFUSALS)
            .chain(lookup::REFUSALS)
            .chain(roles::REFUSALS)
            .copied()
            .collect()
    }

    #[test]
    fn every_lane_bus_refusal_is_registered_exactly_once_and_emitted() {
        check(SOURCES, &union()).unwrap();
        for site in union() {
            assert!(
                (400..600).contains(&site.status) && site.status != 429,
                "lane-bus refusals are 4xx/5xx and never 429: {site:?}"
            );
            assert!(site.file.starts_with("src/lane_bus/"), "{site:?}");
        }
    }

    #[test]
    fn every_lane_bus_file_is_scanned() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lane_bus");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".rs"))
            .collect();
        on_disk.sort();
        let scanned: Vec<String> = SOURCES.iter().map(|(name, _)| (*name).to_owned()).collect();
        assert_eq!(on_disk, scanned, "a lane-bus file escaped the refusal scan");
    }

    /// Prove the detector: each sabotage flips exactly one check red.
    #[test]
    fn refusal_gate_sabotage_arms_go_red() {
        let table = union();
        let mut bare = SOURCES.to_vec();
        bare.push((
            "planted.rs",
            "fn planted() -> u16 { axum::http::StatusCode::BAD_REQUEST.as_u16() }\n",
        ));
        assert!(check(&bare, &table)
            .unwrap_err()
            .contains("bare StatusCode::BAD_REQUEST"));

        let mut unregistered = SOURCES.to_vec();
        unregistered.push((
            "planted.rs",
            "pub const ROGUE: RefusalSite = RefusalSite { status: 418, code: \"lane_teapot\", file: \"x\" };\n\
             fn planted() { let _ = refuse(ROGUE, \"x\"); }\n",
        ));
        assert!(check(&unregistered, &table)
            .unwrap_err()
            .contains("no REFUSALS table"));

        let mut dead = table.clone();
        dead.push(RefusalSite {
            status: 409,
            code: "lane_never_emitted",
            file: "src/lane_bus/planted.rs",
        });
        assert!(check(SOURCES, &dead).unwrap_err().contains("never emitted"));

        let mut duplicate = table.clone();
        duplicate.push(table[0]);
        assert!(check(SOURCES, &duplicate)
            .unwrap_err()
            .contains("times in the refusal union"));
    }
}
