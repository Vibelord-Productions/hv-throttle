//! The pure wire contract for the GraphLake engine-token socket.
//!
//! The Reactor supervisor consumes these values. This module has no socket,
//! file, clock, process, or runtime code.

use crate::model::{WireEnum, wire_enum};

/// The engine-token socket name under `$HYPER_HOME/run/`.
pub const SOCKET_NAME: &str = "hv-inferenced-engine.sock";
/// The hello line prefix. A role and LF follow this prefix.
pub const HELLO_PREFIX: &str = "engine-token/1 ";
/// The successful answer line.
pub const OK_LINE: &str = "OK\n";
/// The refusal answer prefix.
pub const ERR_PREFIX: &str = "ERR ";
/// The maximum role length in bytes.
pub const ROLE_MAX_BYTES: usize = 64;
/// The maximum refusal-word length in bytes.
pub const REFUSAL_WORD_MAX_BYTES: usize = 64;

// The class of a refusal, which tells Reactor whether to retry or repair.
wire_enum! {
    pub enum RefusalClass {
        /// The owner is unavailable and the caller may retry.
        Unavailable = "unavailable",
        /// The caller or installation needs configuration repair.
        Configuration = "configuration",
    }
}

// A refusal of the engine-token exchange.
wire_enum! {
    pub enum EngineTokenRefusal {
        /// The daemon has no seeded credential.
        CredentialAbsent = "credential_absent",
        /// The custody store cannot answer now.
        LeaseUnavailable = "lease_unavailable",
        /// The requested role is outside the holder allow-list.
        HolderNotAdmitted = "holder_not_admitted",
        /// The peer is not the installed native supervisor.
        NativePeerNotAdmitted = "native_peer_not_admitted",
    }
}

impl EngineTokenRefusal {
    /// Return the retry or repair class for this refusal.
    pub const fn class(self) -> RefusalClass {
        match self {
            Self::CredentialAbsent | Self::LeaseUnavailable => RefusalClass::Unavailable,
            Self::HolderNotAdmitted | Self::NativePeerNotAdmitted => RefusalClass::Configuration,
        }
    }

    /// Parse one refusal word from an `ERR` line.
    pub fn parse_err_line(line: &str) -> Result<ParsedRefusal, ParseError> {
        let word = line
            .strip_prefix(ERR_PREFIX)
            .ok_or(ParseError::Malformed)?
            .strip_suffix('\n')
            .ok_or(ParseError::Malformed)?;
        if word.is_empty()
            || word.len() > REFUSAL_WORD_MAX_BYTES
            || !word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        {
            return Err(ParseError::Malformed);
        }
        let refusal = EngineTokenRefusal::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.wire() == word);
        Ok(ParsedRefusal {
            class: refusal.map_or(RefusalClass::Configuration, EngineTokenRefusal::class),
            word: word.to_owned(),
            refusal,
        })
    }
}

/// The result of parsing an `ERR` line. Unknown words are configuration
/// refusals and remain available to the caller for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRefusal {
    /// The retry or repair class.
    pub class: RefusalClass,
    /// The exact bounded wire word.
    pub word: String,
    /// The known refusal, when the word is in the closed set.
    pub refusal: Option<EngineTokenRefusal>,
}

/// Errors from parsing the bounded engine-token text protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The line does not have the required `ERR <word>\n` shape.
    #[error("malformed engine-token refusal line")]
    Malformed,
}

/// Errors from building the bounded hello line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HelloError {
    /// The role is empty, too long, or contains a control byte.
    #[error("engine-token role is empty, too long, or contains a control byte")]
    InvalidRole,
}

/// Build `engine-token/1 <role>\n` for a bounded role.
pub fn build_hello(role: &str) -> Result<String, HelloError> {
    if role.is_empty()
        || role.len() > ROLE_MAX_BYTES
        || !role.is_ascii()
        || role
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(HelloError::InvalidRole);
    }
    Ok(format!("{HELLO_PREFIX}{role}\n"))
}

/// Return the stable wire spelling of a refusal.
pub const fn refusal_word(refusal: EngineTokenRefusal) -> &'static str {
    match refusal {
        EngineTokenRefusal::CredentialAbsent => "credential_absent",
        EngineTokenRefusal::LeaseUnavailable => "lease_unavailable",
        EngineTokenRefusal::HolderNotAdmitted => "holder_not_admitted",
        EngineTokenRefusal::NativePeerNotAdmitted => "native_peer_not_admitted",
    }
}
