//! The Sakio Work selector: the bundled router skill an RC launcher projects
//! so an agent routes a plan, specification, design, campaign, prototype or
//! product commission through the Sakio Work controller (`work_*` /
//! `material_*` MCP tools served by `sakio`'s own stdio entry) instead of
//! improvising the delivery.
//!
//! # What is here, and what is not
//!
//! * [`SAKIO_WORK`] — the one skill corpus of this family. `SKILL.md` and
//!   `agents/openai.yaml` are a BYTE-IDENTICAL mirror of
//!   `tooling/sakio/work/skills/sakio-work/` in `bwllaming/sakio`, pinned per
//!   file by [`MIRROR_JSON`] (`skills/sakio-work/MIRROR.json`:
//!   `sourceRepository`, `sourceCommit`, `path`, one sha256 per mirrored
//!   file). `routing-cases.toml` is authored here, like every other bundled
//!   corpus. `bundled_skill_bodies_within_bounds` holds the mirror to its
//!   pins: a drifted body or a stale `MIRROR.json` is red.
//! * [`BUNDLED_SKILLS`] — the family slice `crate::tool_gateway::skills::FAMILIES`
//!   lists beside the Google family. Same engine, same roots, same marker.
//! * [`WORK_TOOL_NAMES`] — the nine tool names the router teaches, in the
//!   order the skill lists them. The catalog `sakio` package also advertises
//!   `work_job`, a controller-driven job verb the router deliberately does
//!   not teach, so the two sets differ by exactly that name. The bounds test
//!   pins `SKILL.md` to these nine in order: a mirror that stopped naming
//!   one of them would teach a stale surface (it does not, and cannot, pin
//!   the skill to the catalog's full set).
//!
//! There is NO tool family in this module. The `work_*` tools are served by
//! the `sakio` process itself (a catalog `stdio` package and an RC-managed
//! MCP server entry declared by `apps/throttle-rc`), never dispatched by this
//! gateway; projecting the skill installs text only and never selects,
//! enables or grants that server (`tools-skills-governance.md` §8.3).

use super::skills::BundledSkill;

/// The router skill. Written out by hand, not generated: production macros
/// are a reviewed-shape surface for the RC11 child-constructor gate.
pub const SAKIO_WORK: BundledSkill = BundledSkill {
    name: "sakio-work",
    files: &[
        ("SKILL.md", include_str!("../../skills/sakio-work/SKILL.md")),
        (
            "agents/openai.yaml",
            include_str!("../../skills/sakio-work/agents/openai.yaml"),
        ),
        (
            "routing-cases.toml",
            include_str!("../../skills/sakio-work/routing-cases.toml"),
        ),
    ],
};

/// The mirror pin for [`SAKIO_WORK`]'s mirrored files (`skills/sakio-work/
/// MIRROR.json`). Embedded so a change to the pin is a Cargo input like the
/// bodies it pins; it is never projected into an agent's skill root.
pub const MIRROR_JSON: &str = include_str!("../../skills/sakio-work/MIRROR.json");

/// The family: one corpus, projected by the RC launcher
/// (`Step::ProjectSkills`) next to the Google family.
pub const BUNDLED_SKILLS: &[BundledSkill] = &[SAKIO_WORK];

/// The nine Sakio Work MCP tool names the router skill teaches, in the order
/// `SKILL.md` lists them under "Discover the tools first". The catalog
/// `sakio` package also advertises `work_job`, a controller-driven job verb
/// the router deliberately does not teach; the bounds test pins `SKILL.md`
/// to these nine in order, nothing more.
pub const WORK_TOOL_NAMES: [&str; 9] = [
    "work_check",
    "work_prepare",
    "work_start",
    "work_next",
    "work_submit",
    "work_status",
    "work_control",
    "material_resolve",
    "material_read",
];
