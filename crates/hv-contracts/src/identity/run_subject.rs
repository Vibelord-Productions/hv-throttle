//! Whose a run is (row 5a-16, "a run knows whose it is"; design page
//! lanes/wave5/run-subject-design-hypervibe-service.md, PROPOSED, with the
//! conditions of the coordinator, Rocket!, integration, rocket-review and
//! work-ctx).
//!
//! A [`RunSubject`] names the person's account and this installation's device
//! whose stored settings layers, instruction document and folder-yes records
//! a run reads. It is a FACT OF THE SESSION'S START, answered by hv-control's
//! one function from the installation record and a uid the kernel read; it is
//! never a value a client, a page or a command line sends.
//!
//! **It is an id, not a credential and not an identity claim.** Both ids are
//! derived from the installation's id alone (the one id setup mints once into
//! the desired state; the labels `person` and `device` of hv-control's
//! `InstallationIds` derivation), so a second uid that forged an installation
//! record under its own home derives the same ids: the ids separate nothing;
//! the kernel's uid and the files' owners do. An install operation's id is
//! the id of that operation in its receipt, never an input of identity. No program accepts a subject from another program as a claim;
//! each derives it from its own peer read. A copied home is the same device.
//!
//! A run with no subject is told so ([`RunSubjectAnswer::NoSubject`] with its
//! [`NoSubjectReason`]) and reads only the product's settings: nothing of the
//! owner's.

use serde::{Deserialize, Serialize};

use crate::ident::Id;
use crate::model::wire_enum;

/// The account and the device a run reads its person's stored records for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSubject {
    /// The person's account: the installation owner's person id.
    pub account: Id,
    /// This installation's device: the `device` id of the installation's
    /// derivation.
    pub device: Id,
}

wire_enum! {
    /// Why a run has no subject.
    pub enum NoSubjectReason {
        /// The run's uid is not the installing user's: it reads nothing of
        /// the owner's and is never mapped to the owner.
        AnotherUser = "another_user",
        /// No installation record is in the home the run was started with.
        NoInstallation = "no_installation",
        /// The installation record, or a folder above it in the home, is not
        /// owned by the uid the kernel read, or is writable by group or
        /// others, or names another installing uid.
        RecordNotTrusted = "record_not_trusted",
        /// The home lies inside the workspace root the run works in (a
        /// project's own files could then stand in for the record).
        HomeInWorkspace = "home_in_workspace",
    }
}

/// The answer of hv-control's one function: a subject, or none with its
/// reason. The engine and the service return the same value by type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunSubjectAnswer {
    /// The run is the owner's, on this installation's device.
    Subject {
        /// Whose it is.
        subject: RunSubject,
    },
    /// The run is nobody's whose records this installation keeps.
    NoSubject {
        /// Why.
        reason: NoSubjectReason,
    },
}
