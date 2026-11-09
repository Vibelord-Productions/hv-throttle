//! Gates over the team usage read (team wave PR 8, spec section 4, "Tests and
//! sabotage twins"):
//!
//! - the economics read role of migration 0008 is never `BYPASSRLS`, holds
//!   only `SELECT`, and reads only through `security_invoker` views, so the
//!   ledger's own row-level security scopes it to one organization (HV-31);
//! - the read path never names a platform usage table (`usage.facts`,
//!   `usage_delivery`, `analytics.`) and never an economics base table: the
//!   fee records are read only through the read role's views.
//!
//! Each gate has a sabotage twin that feeds it the broken text and requires
//! it to go red.

use std::path::{Path, PathBuf};

use super::migrations::{Dialect, MIGRATIONS};

/// The slug of the economics read pair.
const VIEWS_SLUG: &str = "economics_read_views";

/// SQL with its `--` comments removed.
fn strip_sql_comments(sql: &str) -> String {
    sql.lines()
        .map(|line| line.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// What is wrong with the economics read migration's PostgreSQL text.
fn economics_role_problems(sql: &str) -> Vec<String> {
    let text = strip_sql_comments(sql).to_ascii_uppercase();
    let mut problems = Vec::new();
    let ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(found) = text[from..].find("BYPASSRLS") {
        let at = from + found;
        from = at + "BYPASSRLS".len();
        // `NOBYPASSRLS` as a word denies it; `rolbypassrls` is a column.
        let negated =
            at >= 2 && text.get(at - 2..at) == Some("NO") && (at == 2 || !ident(bytes[at - 3]));
        let in_identifier = at > 0 && ident(bytes[at - 1]);
        if !negated && !in_identifier {
            problems.push("the economics read role is granted BYPASSRLS".to_owned());
        }
    }
    if !text.contains("CREATE ROLE HV_INFERENCE_ECONOMICS_READER NOLOGIN NOSUPERUSER NOBYPASSRLS") {
        problems.push("the read role is not created NOLOGIN NOSUPERUSER NOBYPASSRLS".to_owned());
    }
    if !text.contains("IF ROLE_ROW.ROLBYPASSRLS OR ROLE_ROW.ROLSUPER OR ROLE_ROW.ROLCANLOGIN") {
        problems.push("a pre-existing role with BYPASSRLS is not refused".to_owned());
    }
    for statement in text.split(';') {
        let statement = statement.trim();
        if let Some(grant) = statement.strip_prefix("GRANT ") {
            if !(grant.starts_with("SELECT ")
                || grant.starts_with("SELECT(")
                || grant.starts_with("USAGE ON SCHEMA "))
            {
                problems.push(format!(
                    "a grant other than SELECT or schema USAGE: {statement}"
                ));
            }
            if grant.contains("ALL ")
                || grant.contains("INSERT")
                || grant.contains("UPDATE")
                || grant.contains("DELETE")
                || grant.contains("TRUNCATE")
            {
                problems.push(format!("a write grant: {statement}"));
            }
        }
        if statement.starts_with("ALTER ROLE") || statement.starts_with("ALTER USER") {
            problems.push(format!("a role is altered: {statement}"));
        }
        if let Some(view) = statement.strip_prefix("CREATE VIEW ") {
            if !view.starts_with("HV_INFERENCE_ECONOMICS.") {
                problems.push(format!(
                    "a view outside hv_inference_economics: {statement}"
                ));
            }
            if !view.contains("SECURITY_INVOKER = TRUE") {
                problems.push(format!(
                    "a view that does not run as the reader (security_invoker): {statement}"
                ));
            }
        }
    }
    problems
}

/// The forbidden table references of the read path, in Rust source with
/// its comments removed.
const FORBIDDEN: [&str; 10] = [
    "usage.facts",
    "usage_delivery",
    "analytics.",
    "economics.entitlements",
    "economics.entitlement_aliases",
    "economics.service_periods",
    "economics.fee_components",
    "economics.segments",
    "economics.calibration_results",
    "economics.tariffs",
];

/// Rust source without its `//` comments.
fn strip_rust_comments(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn forbidden_references(source: &str) -> Vec<&'static str> {
    // SQL names a relation after one of these words; a Rust field access such
    // as `economics.segments` (an `EconomicsRead`) is not a read. The read
    // role's views are `hv_inference_economics.<view>`, which never follows
    // the word directly as `economics.`.
    let code = strip_rust_comments(source)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    FORBIDDEN
        .iter()
        .copied()
        .filter(|name| {
            let name = name.to_ascii_uppercase();
            ["FROM ", "JOIN ", "INTO ", "UPDATE ", "TABLE "]
                .iter()
                .any(|word| code.contains(&format!("{word}{name}")))
        })
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The read path: the usage module, the store's team usage files and the
/// hv-inferenced root.
fn read_path_sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src/usage"), &mut files);
    files.push(root.join("src/store/usage_rows.rs"));
    files.push(root.join("src/store/sqlite/team_usage.rs"));
    files.push(root.join("src/store/postgres/team_usage.rs"));
    rust_files(&root.join("../../apps/hv-inferenced/src"), &mut files);
    files
}

fn views_sql() -> &'static str {
    MIGRATIONS
        .iter()
        .find(|migration| migration.slug == VIEWS_SLUG)
        .map(|migration| migration.sql(Dialect::Postgres))
        .expect("the economics read pair is in the chain")
}

#[test]
fn the_economics_read_role_has_no_bypassrls_and_reads_only_through_invoker_views() {
    assert_eq!(economics_role_problems(views_sql()), Vec::<String>::new());
    // The SQLite edition creates nothing: an owner file has no ledger.
    let sqlite = MIGRATIONS
        .iter()
        .find(|migration| migration.slug == VIEWS_SLUG)
        .map(|migration| migration.sql(Dialect::Sqlite))
        .unwrap();
    assert!(strip_sql_comments(sqlite).trim().is_empty(), "{sqlite}");
}

/// The sabotage twin: the same migration with BYPASSRLS granted to the read
/// role turns the detector red, and so does a view that runs as its owner.
#[test]
fn sabotage_granting_bypassrls_turns_the_isolation_test_red() {
    let granted = format!(
        "{}\nALTER ROLE hv_inference_economics_reader BYPASSRLS;\n",
        views_sql()
    );
    assert!(!economics_role_problems(&granted).is_empty());
    let created = views_sql().replace(
        "NOLOGIN NOSUPERUSER NOBYPASSRLS",
        "NOLOGIN NOSUPERUSER BYPASSRLS",
    );
    assert!(!economics_role_problems(&created).is_empty());
    let owner_views = views_sql().replace("security_invoker = true", "security_invoker = false");
    assert!(!economics_role_problems(&owner_views).is_empty());
    let write = format!(
        "{}\nGRANT INSERT ON economics.fee_components TO hv_inference_economics_reader;\n",
        views_sql()
    );
    assert!(!economics_role_problems(&write).is_empty());
}

#[test]
fn the_usage_route_never_reads_platform_usage_tables_and_the_fee_records_only_through_views() {
    let files = read_path_sources();
    assert!(files.len() >= 8, "{files:?}");
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        let found = forbidden_references(&source);
        assert!(found.is_empty(), "{} names {found:?}", file.display());
    }
}

/// The sabotage twin: a read of a base table, or of the platform's usage
/// facts, turns the gate red; the view of the same name does not.
#[test]
fn sabotage_reading_a_base_table_turns_the_view_gate_red() {
    assert_eq!(
        forbidden_references("let q = \"SELECT amount FROM economics.fee_components\";"),
        ["economics.fee_components"]
    );
    assert_eq!(
        forbidden_references("let q = \"SELECT * FROM usage.facts\";"),
        ["usage.facts"]
    );
    assert!(forbidden_references(
        "let q = \"SELECT amount FROM hv_inference_economics.fee_components\";"
    )
    .is_empty());
    assert!(forbidden_references("// economics.fee_components in a comment").is_empty());
    assert!(forbidden_references("let s = &economics.segments;").is_empty());
    assert_eq!(
        forbidden_references("\"SELECT 1\n  FROM\n economics.segments s\""),
        ["economics.segments"]
    );
}
