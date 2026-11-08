//! Console route-manifest docs gate (web-console-review D1 follow-up).
//!
//! The release-baseline docs gate ([`docs_release_baseline.rs`]) pins
//! reconciler/README figures and never reads the console IA, so a route the
//! console ships but the design docs never mention — or, worse, a route the
//! docs still claim that the console retired — passes it silently. This gate
//! gives the console IA teeth: it RECONCILES the routes DOCUMENTED in
//! `web-plane.md`'s flat console-IA manifest against the routes SHIPPED in
//! code, and asserts no landed console view is still labeled `[PLANNED]` in
//! `console-authoring.md` §7.
//!
//! The shipped route set is derived from three independent code authorities
//! that must already agree (the console's own unit tier pins them to each
//! other): the `EMBEDDED_VIEWS` table in `console/mod.rs`, the `{VIEW:*}`
//! placeholders in `shell.html`, and each view's `path_pattern` registration
//! in its `view.js`. The documented set is the `/…` routes between the
//! `<!-- console-routes-begin -->` / `<!-- console-routes-end -->` markers in
//! `web-plane.md` §2.1. A drift in either direction is red.
//!
//! This test reads source as text only; it links nothing from
//! `throttle-platform`, so it stays in the root crate's cheap docs-gate tier.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

const CONSOLE: &str = "crates/throttle-platform/src/http/console";
const WEB_PLANE: &str = "docs/v1/design/web-plane.md";
const CONSOLE_AUTHORING: &str = "docs/v1/design/console-authoring.md";

/// The view names `EMBEDDED_VIEWS` ships, in source order. Scoped to the
/// `const EMBEDDED_VIEWS` initializer so a `name:` field elsewhere in the
/// file cannot leak in.
fn embedded_view_names(mod_rs: &str) -> Vec<String> {
    let start = mod_rs
        .find("const EMBEDDED_VIEWS")
        .expect("console/mod.rs declares the EMBEDDED_VIEWS const");
    let tail = &mod_rs[start..];
    let end = tail
        .find("];")
        .expect("the EMBEDDED_VIEWS initializer terminates with `];`");
    let body = &tail[..end];

    let mut names = Vec::new();
    let needle = "name: \"";
    let mut rest = body;
    while let Some(at) = rest.find(needle) {
        let after = &rest[at + needle.len()..];
        let close = after.find('"').expect("a closed name string");
        names.push(after[..close].to_string());
        rest = &after[close..];
    }
    names
}

/// Extract the exact text between two markers (exclusive of the markers).
fn between<'a>(body: &'a str, begin: &str, end: &str) -> &'a str {
    let open = body
        .find(begin)
        .unwrap_or_else(|| panic!("marker `{begin}` not found"))
        + begin.len();
    let close = body[open..]
        .find(end)
        .unwrap_or_else(|| panic!("marker `{end}` not found after `{begin}`"))
        + open;
    &body[open..close]
}

/// Every first-segment route literal (`/word`) inside a block of markdown.
/// A two-segment cell such as `/teams/<word-id>` contributes only its base
/// `/teams` (the second `/` is followed by `<`, not a lowercase letter), so
/// the documented set is the set of top-level view routes.
fn first_segment_routes(block: &str) -> BTreeSet<String> {
    let bytes = block.as_bytes();
    let mut routes = BTreeSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_lowercase() {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit() || bytes[j] == b'-')
            {
                j += 1;
            }
            routes.insert(block[i..j].to_string());
            i = j;
        } else {
            i += 1;
        }
    }
    routes
}

/// The `## 7. Register` section of `console-authoring.md`, up to the next
/// top-level heading or end of file.
fn section_7(authoring: &str) -> &str {
    let start = authoring
        .find("## 7. Register")
        .expect("console-authoring.md carries a §7 Register");
    let tail = &authoring[start..];
    match tail[3..].find("\n## ") {
        Some(rel) => &tail[..rel + 3],
        None => tail,
    }
}

#[test]
fn documented_console_routes_reconcile_with_the_shipped_views() {
    let mod_rs = read(&format!("{CONSOLE}/mod.rs"));
    let shell = read(&format!("{CONSOLE}/shell.html"));

    // The shipped view set, from EMBEDDED_VIEWS.
    let names = embedded_view_names(&mod_rs);
    assert_eq!(
        names,
        [
            "shared-lanes",
            "login",
            "join",
            "overview",
            "analytics",
            "economics",
            "organization",
            "teams",
            "profile",
            "permissions",
            "governance",
            "machines",
            "worlds",
            "inside",
            "workspaces",
            "refinery"
        ],
        "EMBEDDED_VIEWS drifted; move web-plane.md's flat console-IA manifest \
         and this gate together"
    );

    // Each shipped view must have a shell placeholder AND register its own
    // `/name` path_pattern — the three code authorities agreeing.
    let mut shipped_routes = BTreeSet::new();
    for name in &names {
        assert!(
            shell.contains(&format!("{{VIEW:{name}}}")),
            "shell.html is missing the {{VIEW:{name}}} placeholder"
        );
        let view_js = read(&format!("{CONSOLE}/views/{name}/view.js"));
        assert!(
            view_js.contains(&format!("path_pattern: \"/{name}\"")),
            "views/{name}/view.js must register path_pattern \"/{name}\""
        );
        shipped_routes.insert(format!("/{name}"));
    }

    // The DOCUMENTED flat-IA manifest, between the console-routes markers.
    let web_plane = read(WEB_PLANE);
    let manifest = between(
        &web_plane,
        "<!-- console-routes-begin -->",
        "<!-- console-routes-end -->",
    );
    let documented_routes = first_segment_routes(manifest);

    assert_eq!(
        documented_routes, shipped_routes,
        "web-plane.md's flat console-IA manifest does not equal the shipped \
         console routes.\n  documented: {documented_routes:?}\n  shipped:    \
         {shipped_routes:?}\nReconcile the §2.1 manifest with EMBEDDED_VIEWS."
    );

    // The economics place (subscription economics, plan D8/B.5) is
    // documented by ONE row in the brace form the refinery row uses: its
    // four places nest under the view's own root, so a spelled-out
    // `/economics/<place>` (or `x/y` prose) would document a top-level route
    // no view ships. Exactly one row names it, and no place is spelled out.
    let brace = "`/economics` → `/economics/{entitlements,calibration,scenarios,renewal}`";
    assert_eq!(
        manifest.matches(brace).count(),
        1,
        "web-plane.md documents /economics once, in the brace form"
    );
    assert_eq!(
        manifest.matches("| `/economics").count(),
        1,
        "exactly one manifest row documents /economics"
    );
    for place in ["entitlements", "calibration", "scenarios", "renewal"] {
        assert!(
            !manifest.contains(&format!("/economics/{place}")),
            "the manifest spells out /economics/{place}; use the brace form"
        );
    }

    // The retired /identity subtree (#279) must not reappear as a live route
    // inside the manifest block (its retirement is described only in prose
    // outside the markers).
    assert!(
        !manifest.contains("/identity"),
        "the retired /identity route reappeared in the flat console-IA manifest (#279)"
    );
}

/// The lines of web-plane.md's body sections that PRESENT a route: the
/// `**Routes` lines (§6 governance, §8 proposals, §9 identity, …), a block
/// heading of the shape `**<Surface> — `/<segment>` (A?)` (§9.1.1's
/// per-view blocks), and a `**Status:**` line — the places a reader looks
/// for a surface's route — as `(line number, text)`. Phase 5 review round
/// 2: the gate read only `**Routes` lines, so §9.1.1's headings kept
/// presenting `/admin` and `/user` under a `[MEASURED]` tag.
fn routes_lines(web_plane: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = web_plane.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let heading = line.starts_with("**") && line.contains(" — `/") && line.contains("(A");
        if heading {
            out.push((i + 1, (*line).to_owned()));
        } else if line.starts_with("**Status:**") || line.starts_with("**Routes") {
            // A status (or routes) line is a wrapped PARAGRAPH: read it
            // whole, to its blank line, so a route named on its second
            // physical line is still the route it presents (review round 5:
            // `**Routes` lines were read as one physical line, and two of
            // the document's wrap).
            let mut text = (*line).to_owned();
            for next in &lines[i + 1..] {
                if next.trim().is_empty() {
                    break;
                }
                text.push(' ');
                text.push_str(next.trim());
            }
            out.push((i + 1, text));
        }
    }
    out
}

/// The three segments clarity item 5 retired (Throttle Studio Phase 5), and
/// the Usage place W10 retired into `/analytics`: each answers 308 to its
/// one name (`console/redirects.rs PLACE_RENAMES`). A
/// body section that still presents one as the shipped route contradicts
/// the manifest table a few hundred lines above it (Phase 5 review round 1:
/// §8 and §9 did, in present tense, under a `[MEASURED]` tag).
const RETIRED_SEGMENTS: [&str; 4] = ["/admin", "/user", "/proposals", "/usage"];

fn retired_routes_named(lines: &[(usize, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in lines {
        let line = line.as_str();
        // The FIRST route literal after the header is the route the section
        // presents; prose later on the same line may name a retired segment
        // to say it answers 308. A `**Routes…:**` / `**Status:**` line's
        // header ends at `:**`; a block heading's route follows its ` — `.
        let body = if let Some(header_end) = line.find(":**") {
            &line[header_end + 3..]
        } else if let Some(dash) = line.find(" — `/") {
            &line[dash + " — ".len()..]
        } else {
            continue;
        };
        // A status line lists the routes it landed at in its FIRST clause
        // (up to the first `;`); a later clause may name a retired segment
        // to say it answers 308. Every literal of that clause counts.
        //
        // Review round 5: a `**Routes` line and a block heading read only
        // their FIRST literal, so `/governance` (queue), `/proposals/<id>`
        // (detail) — a retired route in SECOND place — passed. Every one of
        // them now reads every literal of its route clause: a `**Routes` /
        // `**Status` line's first clause (up to the first `;` or ` — `, where
        // the 308 prose begins), a heading's text up to its closing `**`.
        let clause: &str = if line.starts_with("**Status:**") {
            body.split(';').next().unwrap_or(body)
        } else if line.starts_with("**Routes") {
            let first = body.split(';').next().unwrap_or(body);
            first.split(" — ").next().unwrap_or(first)
        } else {
            &body[..body.find("**").unwrap_or(body.len())]
        };
        let literals: Vec<&str> = clause.split('`').skip(1).step_by(2).collect();
        for literal in literals {
            for retired in RETIRED_SEGMENTS {
                if literal == retired || literal.starts_with(&format!("{retired}/")) {
                    out.push(format!(
                        "line {n}: {retired} presented as the route: {line}"
                    ));
                }
            }
        }
    }
    out
}

#[test]
fn no_routes_line_in_web_plane_presents_a_retired_segment_as_the_shipped_route() {
    let web_plane = read(WEB_PLANE);
    let lines = routes_lines(&web_plane);
    assert!(
        lines.len() >= 5,
        "web-plane.md carries its **Routes lines: {lines:?}"
    );
    assert_eq!(
        retired_routes_named(&lines),
        Vec::<String>::new(),
        "a body section presents a retired segment as its route; item 5 renamed it"
    );
    // Sabotage arms: the pre-round-1 §8 and §9 lines are refused, a line
    // that names the one name first and mentions the 308 afterwards passes.
    let owned = |rows: &[(usize, &str)]| -> Vec<(usize, String)> {
        rows.iter().map(|(n, l)| (*n, (*l).to_owned())).collect()
    };
    let before = owned(&[
        (
            624usize,
            "**Routes:** `/proposals` (queue), `/proposals/<proposal-ulid>` (detail).",
        ),
        (
            714usize,
            "**Routes (shipped console management, [MEASURED]):** `/admin`",
        ),
    ]);
    // Three since review round 5: the §8 line's SECOND literal
    // (`/proposals/<proposal-ulid>`) is refused too, not only its first.
    assert_eq!(
        retired_routes_named(&before).len(),
        3,
        "{:?}",
        retired_routes_named(&before)
    );
    let after = owned(&[(
        1usize,
        "**Routes:** `/governance` (queue) — the retired `/proposals` subtree answers 308 to these.",
    )]);
    assert_eq!(retired_routes_named(&after), Vec::<String>::new());
    // Review round 5 sabotage arms: a retired route in SECOND place on a
    // Routes line or inside a heading is refused; 308 history after a
    // heading's closing `**` is not.
    let second = owned(&[
        (
            2usize,
            "**Routes:** `/governance` (queue), `/proposals/<proposal-ulid>` (detail).",
        ),
        (
            3usize,
            "**Organization — `/organization` (A8), `/admin` (A8) [MEASURED].**",
        ),
    ]);
    assert_eq!(
        retired_routes_named(&second).len(),
        2,
        "{:?}",
        retired_routes_named(&second)
    );
    let history = owned(&[(
        4usize,
        "**Organization — `/organization` (A8) [MEASURED].** (Shipped at `/admin` until Phase 5.)",
    )]);
    assert_eq!(retired_routes_named(&history), Vec::<String>::new());
    // A WRAPPED Routes paragraph whose retired route sits on its second line reds.
    let wrapped_routes =
        "**Routes:** `/governance` (queue),\n`/proposals/<proposal-ulid>` (detail).\n\nNext.";
    assert_eq!(retired_routes_named(&routes_lines(wrapped_routes)).len(), 1);
    // Review round 2 sabotage arms: the pre-round-2 §9.1.1 block headings
    // and status paragraph are refused; their one-name successors pass.
    let headings = owned(&[
        (757usize, "**Organization admin — `/admin` (A8) [MEASURED].**"),
        (
            794usize,
            "**Personal — `/user` (A4) [MEASURED].** The retired `/identity/people`",
        ),
        (
            742usize,
            "**Status:** **[MEASURED]** — the four core management views landed (#276–#279) at the flat routes `/admin`, `/teams`, `/user`, and `/permissions`; the retired `/identity` subtree has no route",
        ),
    ]);
    assert_eq!(
        retired_routes_named(&headings).len(),
        4,
        "{:?}",
        retired_routes_named(&headings)
    );
    let renamed = owned(&[
        (
            757usize,
            "**Organization — `/organization` (A8) [MEASURED].** The retired `/admin` segment answers 308.",
        ),
        (794usize, "**Profile — `/profile` (A4) [MEASURED].**"),
        (
            742usize,
            "**Status:** **[MEASURED]** — landed at `/organization`, `/teams`, `/profile` and `/permissions`; `/admin` and `/user` answer 308.",
        ),
    ]);
    assert_eq!(retired_routes_named(&renamed), Vec::<String>::new());
    // The real document's headings and its WRAPPED status paragraph are read
    // by routes_lines (the paragraph whole, so a route on its second physical
    // line still counts).
    let real = read(WEB_PLANE);
    let status = routes_lines(&real)
        .into_iter()
        .find(|(_, l)| l.starts_with("**Status:**") && l.contains("`/organization`"))
        .expect("routes_lines reads the §9.1.1 status paragraph");
    assert!(
        status.1.contains("`/permissions`"),
        "the status paragraph is read whole: {}",
        status.1
    );
    assert!(
        routes_lines(&real)
            .iter()
            .any(|(_, l)| l.contains(" — `/") && l.contains("(A")),
        "routes_lines reads the §9.1.1 block headings"
    );
    // A wrapped paragraph whose retired segment sits on its SECOND line reds.
    let wrapped =
        "**Status:** **[MEASURED]** — landed at the flat\nroutes `/admin` and `/teams`.\n\nNext paragraph.";
    assert_eq!(retired_routes_named(&routes_lines(wrapped)).len(), 1);
    // W10 sabotage arm: a Routes line presenting the retired Usage place is
    // refused; its successor, with the 308 named after it, passes.
    let usage = owned(&[(5usize, "**Routes:** `/usage`")]);
    assert_eq!(
        retired_routes_named(&usage).len(),
        1,
        "{:?}",
        retired_routes_named(&usage)
    );
    let analytics = owned(&[(
        6usize,
        "**Routes:** `/analytics` — the retired `/usage` answers 308 here.",
    )]);
    assert_eq!(retired_routes_named(&analytics), Vec::<String>::new());
}

#[test]
fn no_landed_console_view_is_still_labeled_planned_in_section_7() {
    let authoring = read(CONSOLE_AUTHORING);
    let register = section_7(&authoring);

    // The row that names the landed management view directories must be
    // MEASURED, never PLANNED (the four core views landed #276–#279).
    let landed_row = register
        .lines()
        .find(|line| line.contains("views/{") && line.contains("view.js"))
        .expect("console-authoring.md §7 carries the landed view-directories row");
    assert!(
        landed_row.contains("[MEASURED]"),
        "the landed view-directories §7 row must be [MEASURED]: {landed_row}"
    );
    assert!(
        !landed_row.contains("[PLANNED]"),
        "a landed console view is still labeled [PLANNED] in §7: {landed_row}"
    );
    // The row must name the shipped `teams` directory, not the singular
    // `team` (the shipped `views/teams/` dir and `/teams` route).
    assert!(
        landed_row.contains("teams"),
        "the §7 view-directories row must name the shipped `teams` dir: {landed_row}"
    );
    // W10: the row names the landed `analytics` directory that replaced
    // `usage` (and, by the [PLANNED] refusal above, never as planned).
    assert!(
        landed_row.contains("views/analytics/"),
        "the §7 view-directories row must name the landed `analytics` dir: {landed_row}"
    );

    // The shell/login/analytics row (the first binding artifacts; analytics
    // took the retired usage view's slot at W10) is measured too, so every
    // landed view is accounted for as landed.
    let shell_row = register
        .lines()
        .find(|line| line.contains("Console shell"))
        .expect("console-authoring.md §7 carries the console-shell row");
    assert!(
        shell_row.contains("[MEASURED]") && shell_row.contains("login and analytics"),
        "the console-shell §7 row must be [MEASURED] and cover login+analytics: {shell_row}"
    );
    assert!(
        !shell_row.contains("login and usage"),
        "the retired usage view is not presented as a shipped directory: {shell_row}"
    );

    // Subscription economics: the landed `views/economics/` directory has
    // its own §7 row, labelled [MEASURED] and never [PLANNED] beside the
    // landed view.
    let economics_row = register
        .lines()
        .find(|line| line.starts_with("| `views/economics/`"))
        .expect("console-authoring.md §7 carries the views/economics/ row");
    assert!(
        economics_row.contains("[MEASURED]") && !economics_row.contains("[PLANNED]"),
        "the landed economics view must be [MEASURED] in §7, never [PLANNED]: {economics_row}"
    );
}

/// Review round 5: web-plane.md §2.2 still called the scope indicator and the
/// `world_ref` regions "structural placeholders" that "render nothing and
/// grant nothing" while app.js paints `world-default` / `world-active` and
/// the held states (console-authoring.md §6 was corrected in round 3), and
/// §3 described a seven-tile `/overview` with no tag saying it is the 1.0
/// target rather than the shipped home. The stale sentence is refused, and
/// §3 must carry the target tag beside its route.
/// The predicate, factored so the sabotage arms drive the SAME code the live
/// document does (review round 6: the arm was a constant-true
/// `str::contains` over two literals and exercised nothing).
fn scope_and_overview_ok(web_plane: &str) -> Result<(), String> {
    if web_plane.contains("render nothing and grant nothing") {
        return Err("web-plane.md still says the scope indicator renders nothing (it paints world-default / world-active)".into());
    }
    let overview = web_plane
        .split("\n## ")
        .find(|section| section.starts_with("3. Overview") || section.starts_with("3 Overview"))
        .ok_or("web-plane.md carries no §3 Overview")?;
    // The tags must sit in §3 ITSELF (the split ends it at the next `## `).
    if !(overview.contains("[PLANNED]") && overview.contains("[MEASURED]")) {
        return Err("§3 names which part is the 1.0 target ([PLANNED]) and which the shipped home ([MEASURED])".into());
    }
    Ok(())
}

#[test]
fn web_plane_says_what_the_scope_indicator_and_overview_ship() {
    let web_plane = read(WEB_PLANE);
    scope_and_overview_ok(&web_plane).unwrap_or_else(|why| panic!("{why}"));
    // Sabotage arms, each through the same predicate: the stale sentence; a
    // §3 without its [PLANNED] tag; a renumbered heading (no §3 found); and a
    // tag that sits in the NEXT section, not §3.
    let good =
        "# Web plane\n\n## 3. Overview\n\n[PLANNED] target. [MEASURED] shipped.\n\n## 4. Next\n";
    assert_eq!(scope_and_overview_ok(good), Ok(()));
    assert!(scope_and_overview_ok(&format!(
        "{good}\nthey render nothing and grant nothing until"
    ))
    .is_err());
    assert!(scope_and_overview_ok(&good.replace("[PLANNED] target. ", "")).is_err());
    assert!(scope_and_overview_ok(&good.replace("## 3. Overview", "## 5. Overview")).is_err());
    assert!(scope_and_overview_ok(
        "## 3. Overview\n\n[MEASURED] shipped.\n\n## 4. Next\n\n[PLANNED] elsewhere.\n"
    )
    .is_err());
}

/// Every `DEF-<n>` a text cites: a `DEF-` prefix not preceded by an ASCII
/// alphanumeric, followed by at least one digit.
fn defect_citations(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("DEF-") {
        let start = at + found;
        let digits: String = text[start + 4..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let before_ok = start == 0 || !(bytes[start - 1] as char).is_ascii_alphanumeric();
        if !digits.is_empty() && before_ok {
            out.insert(format!("DEF-{digits}"));
        }
        at = start + 4;
    }
    out
}

/// The last `DEF-` id ever allocated. The id space closed on 2026-10-25,
/// when the governance ledgers were frozen and work management moved to
/// Linear (`docs/governance/linear-migration-2026-10-25.md`): a new defect is
/// a Linear issue cited by its `BEY-` key and never receives a `DEF-` id.
const LAST_ALLOCATED_DEF_ID: u64 = 2177;

/// The cited ids that cannot name a historical defect because they lie past
/// the closed id space.
fn beyond_closed_def_space(ids: &BTreeSet<String>) -> Vec<String> {
    ids.iter()
        .filter(|id| {
            !matches!(
                id["DEF-".len()..].parse::<u64>(),
                Ok(n) if n <= LAST_ALLOCATED_DEF_ID
            )
        })
        .cloned()
        .collect()
}

fn studio_citing_files() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "node_modules" {
                continue;
            }
            if path.is_dir() {
                walk(&path, out);
            } else if [
                ".js", ".jsx", ".mjs", ".rs", ".html", ".css", ".json", ".md",
            ]
            .iter()
            .any(|ext| name.ends_with(ext))
            {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    out.push((path.to_string_lossy().into_owned(), text));
                }
            }
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    walk(
        &root.join("crates/throttle-platform/src/http/console"),
        &mut out,
    );
    for doc in [
        "docs/design/throttle-studio.md",
        "docs/throttle/ux-clarity-spec.md",
    ] {
        out.push((doc.to_owned(), read(doc)));
    }
    if let Ok(entries) = std::fs::read_dir(root.join("docs/artifacts")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains("studio-phase5") {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    out.push((name, text));
                }
            }
        }
    }
    out
}

/// Every `DEF-<n>` the Throttle Studio console, its design of record, the
/// clarity handoff and the Phase 5 evidence page cite stays inside the closed
/// `DEF-` id space. This census used to resolve each citation to a row of
/// `docs/defect-ledger.md` (Phase 5 review round 5: `DEF-1198` was re-cited
/// after the round-2 sweep had renumbered it). That ledger is frozen as a
/// historical record and new defects are Linear issues, so the census no
/// longer reads it; what it still refuses is a `DEF-` id nobody could have
/// allocated, which is either a typo or a defect filed outside Linear.
#[test]
fn every_defect_the_studio_console_and_its_docs_cite_stays_in_the_closed_def_id_space() {
    let files = studio_citing_files();
    assert!(
        files.len() > 40,
        "the census is not vacuous: {} files",
        files.len()
    );
    let mut beyond = Vec::new();
    let mut cited = 0usize;
    for (path, text) in &files {
        let ids = defect_citations(text);
        cited += ids.len();
        for id in beyond_closed_def_space(&ids) {
            beyond.push(format!("{path}: {id}"));
        }
    }
    assert!(cited > 100, "citations are found: {cited}");
    assert_eq!(
        beyond,
        Vec::<String>::new(),
        "cited DEF ids past the closed id space; file a Linear issue and cite its BEY- key"
    );
    // Sabotage arms: a planted citation is found and a prefixed word is not
    // one; an id past the closed space is flagged and a historical one is not.
    let planted = defect_citations("the DEF-1198 class; XDEF-7 is not one");
    assert_eq!(
        planted.into_iter().collect::<Vec<_>>(),
        vec!["DEF-1198".to_owned()]
    );
    let past = format!("DEF-{}", LAST_ALLOCATED_DEF_ID + 1);
    let planted = defect_citations(&format!(
        "DEF-{LAST_ALLOCATED_DEF_ID} is historical; {past} was invented"
    ));
    assert_eq!(beyond_closed_def_space(&planted), vec![past]);
}
