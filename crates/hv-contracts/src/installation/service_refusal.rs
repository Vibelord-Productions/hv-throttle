//! The one line the local service prints when it refuses to start or stops
//! serving, the closed word on it, and the exit that word stands beside (the
//! register row LOCAL-SERVICE-JUDGED-AS-THE-STORES-ONE-WRITER-AFTER-THE-CROSSING,
//! 26 November 2026; one definition for both ends, as
//! [`config_refusal`](super::config_refusal) is for the model service).
//!
//! # Who writes it and who reads it
//!
//! `hv-service serve-local` ([`PROGRAM`]) writes the line as the last line of
//! its standard error and exits with the code of the word's class. The
//! installation's supervisor reads the last non-empty line of that role's
//! log when the role exits, through [`read`], and holds the role, starts it
//! again with its ordinary delays, or counts an epoch exit, by the class.
//! Both ends take the words, the classes and the exits from here, so neither
//! holds a spelling of its own. No other verb of the program prints the
//! line.
//!
//! # The bytes
//!
//! [`LINE_PREFIX`], then one compact JSON object with one member, `code`,
//! whose value is one word of [`ServiceRefusalWord`]. Nothing else: no path,
//! no locator, no uid, no store id, no key name and no sentence. Those stay
//! in the service's own log lines before this one. One word has one
//! spelling: [`read`] takes exactly the bytes [`ServiceRefusalWord::to_line`]
//! writes, with or without the line's end, and nothing that merely decodes
//! to the same value.
//!
//! # The exit decides, and the word must agree
//!
//! A class has one exit ([`RefusalClass::exit_code`]). [`read`] answers a
//! record only where the role's exit is the exit of the word's class. A hold
//! word beside the retry exit, a retry word beside the hold exit, any word
//! beside exit 0 or another code, and any word beside a death by signal are
//! no record. So a stale or forged last line cannot relabel a crash, and the
//! line alone never holds a role: the kernel's report of the exit does.
//!
//! "No record" means what the reader did before this line existed: the exit
//! is an ordinary failure. An exit of [`EPOCH_MOVED_EXIT`] stays the epoch
//! reading with or without the word, since an older build writes none; there
//! the word is a second witness.
//!
//! # The classes
//!
//! A word holds only where the same start cannot succeed without an act
//! outside the service ([`RefusalClass::Hold`]): the role then waits for a
//! start request. A cause that can pass by itself is tried again
//! ([`RefusalClass::Retry`]): another process that still holds the store or
//! the socket while an earlier release drains is such a cause. A store that
//! refused a stale owner epoch is [`RefusalClass::EpochMoved`], with the
//! supervisor's bounded window, never the ordinary delays.
//!
//! Three of the four words of the page's listener are the words the
//! service's page module already gives its bind refusals
//! (`web_bind_not_loopback`, `web_port_taken`, `web_bind_failed`), so one
//! cause has one spelling in the service's log and on this line. The
//! fourth, `web_port_file_not_private`, is this record's own: the page
//! module names every port file cause `web_bind_failed`, a word that cannot
//! carry a hold, so the line's writer names this cause apart. The page's
//! listener binds before the command socket and its refusal ends the whole
//! start: none of the four words says that only the page is affected.
//!
//! # Mixed versions
//!
//! Readers first. A word added later is a format change: a reader that does
//! not know a word reads no record. A supervisor older than this module
//! reads nothing at all and shows the row of a role that stopped.
//!
//! It is a log line between two programs of one release set, not a
//! document: it carries no schema id. This module holds no path, no clock
//! and no I/O.

use crate::model::{WireEnum, wire_enum};

/// The program that prints the line: the file name of the local service's
/// role program.
pub const PROGRAM: &str = "hv-service";

/// The one verb of [`PROGRAM`] that prints the line.
pub const VERB: &str = "serve-local";

/// What stands before the record on the line.
pub const LINE_PREFIX: &str = "hv-service serve-local refused ";

/// The most bytes a line may hold. No word's line is longer, so a longer
/// line is no record; a reader may bound its read of the log's end by it.
pub const LINE_MAX_BYTES: usize = 256;

/// The exit beside a word of [`RefusalClass::Hold`]: the service's refused
/// code.
pub const HOLD_EXIT: i32 = 3;

/// The exit beside a word of [`RefusalClass::Retry`]: the service's
/// operational failure code.
pub const RETRY_EXIT: i32 = 1;

/// The exit beside the word of [`RefusalClass::EpochMoved`] (`EX_TEMPFAIL`):
/// the store owner epoch moved.
pub const EPOCH_MOVED_EXIT: i32 = 75;

/// What the supervisor does with a role that ended with a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusalClass {
    /// The same start cannot succeed without an act outside the service:
    /// the role is held until a start request.
    Hold,
    /// The cause can pass by itself: the role is started again with the
    /// ordinary delays.
    Retry,
    /// The store refused a stale owner epoch: the bounded epoch window.
    EpochMoved,
}

impl RefusalClass {
    /// The exit a word of this class stands beside.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Hold => HOLD_EXIT,
            Self::Retry => RETRY_EXIT,
            Self::EpochMoved => EPOCH_MOVED_EXIT,
        }
    }
}

wire_enum! {
    /// Why the local service did not start, or stopped serving: one closed
    /// word for one cause and one remedy. A word names the cause, never a
    /// value of it.
    pub enum ServiceRefusalWord {
        /// The home could not be read from the environment.
        Home = "home",
        /// The local service record refused.
        Record = "record",
        /// This process does not run as the installation's owner.
        OwnerNotServiceUser = "owner_not_service_user",
        /// The store key was not read.
        Key = "key",
        /// No store stands at the canonical locator.
        StoreMissing = "store_missing",
        /// The engine's former store is present without its cutover mark.
        StoreNotCutOver = "store_not_cut_over",
        /// The locator is not a regular file.
        StoreNotAFile = "store_not_a_file",
        /// The key does not open the store.
        StoreKey = "store_key",
        /// The store's migrations are not this build's.
        StoreOtherBuild = "store_other_build",
        /// The store is damaged.
        StoreDamaged = "store_damaged",
        /// The store at the locator is not the one the record binds.
        StoreMismatch = "store_mismatch",
        /// The installation could not be derived from the record.
        Installation = "installation",
        /// The settings registry or a handler did not load, or the build's
        /// own parts do not agree in another way no setting mends (the text
        /// the page's listener writes for its own port, refused by the
        /// build's own reader of it, is such a case).
        Composition = "composition",
        /// The page's listener was given an address that is not the loopback
        /// address.
        WebBindNotLoopback = "web_bind_not_loopback",
        /// The run directory or the page's port file is not the owner's
        /// private one, or is a link.
        WebPortFileNotPrivate = "web_port_file_not_private",
        /// The runtime could not start.
        Runtime = "runtime",
        /// This process's uid could not be read.
        Uid = "uid",
        /// Another process holds the store.
        StoreHeld = "store_held",
        /// The store failed in a way no other store word names.
        StoreFailed = "store_failed",
        /// The command socket could not be prepared or bound.
        Socket = "socket",
        /// Something that is no stale socket stands at the socket's path, or
        /// another server answers on it.
        SocketOccupied = "socket_occupied",
        /// Serving stopped with an error.
        Serve = "serve",
        /// Another program holds the fixed port the page's listener was
        /// given.
        WebPortTaken = "web_port_taken",
        /// The system refused the bind of the page's listener otherwise, or
        /// the write of its port file.
        WebBindFailed = "web_bind_failed",
        /// The serving store refused a stale owner epoch.
        EpochMoved = "epoch_moved",
    }
}

impl ServiceRefusalWord {
    /// The word's class: what the supervisor does, and so the exit the word
    /// stands beside.
    pub const fn class(self) -> RefusalClass {
        match self {
            Self::Home
            | Self::Record
            | Self::OwnerNotServiceUser
            | Self::Key
            | Self::StoreMissing
            | Self::StoreNotCutOver
            | Self::StoreNotAFile
            | Self::StoreKey
            | Self::StoreOtherBuild
            | Self::StoreDamaged
            | Self::StoreMismatch
            | Self::Installation
            | Self::Composition
            | Self::WebBindNotLoopback
            | Self::WebPortFileNotPrivate => RefusalClass::Hold,
            Self::Runtime
            | Self::Uid
            | Self::StoreHeld
            | Self::StoreFailed
            | Self::Socket
            | Self::SocketOccupied
            | Self::Serve
            | Self::WebPortTaken
            | Self::WebBindFailed => RefusalClass::Retry,
            Self::EpochMoved => RefusalClass::EpochMoved,
        }
    }

    /// The exit the program ends with after the word's line.
    pub const fn exit_code(self) -> i32 {
        self.class().exit_code()
    }

    /// The whole line, without its newline: [`LINE_PREFIX`] and the record.
    pub fn to_line(self) -> String {
        format!("{LINE_PREFIX}{{\"code\":\"{}\"}}", self.wire())
    }
}

/// How a role's process ended, as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleExit {
    /// It exited with this code.
    Code(i32),
    /// A signal ended it.
    Signal,
}

/// A record read from a role's last line beside its exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRefusal {
    /// The word on the line.
    pub word: ServiceRefusalWord,
    /// The word's class, which the exit agreed with.
    pub class: RefusalClass,
}

/// The record of `last_line`, read with or without its one line end (a line
/// feed, or a carriage return and a line feed), beside the
/// role's `exit`. `None` for another line, a line over [`LINE_MAX_BYTES`], a
/// word this build does not know, bytes other than the ones
/// [`ServiceRefusalWord::to_line`] writes, and a word whose class's exit is
/// not `exit`.
pub fn read(last_line: &str, exit: RoleExit) -> Option<ServiceRefusal> {
    // Only the line's own end is taken off: a space or a tab after the record
    // is another spelling, and one word has one spelling.
    let line = last_line
        .strip_suffix('\n')
        .map_or(last_line, |line| line.strip_suffix('\r').unwrap_or(line));
    let word = ServiceRefusalWord::ALL
        .iter()
        .copied()
        .find(|word| word.to_line() == line)?;
    let class = word.class();
    (exit == RoleExit::Code(class.exit_code())).then_some(ServiceRefusal { word, class })
}
