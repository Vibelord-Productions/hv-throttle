//! The question how a check's job stands at the build service.
//!
//! A holder of the Work store asks it before it serves a session's opening
//! claim that would give a check once more (M35, the road with a session
//! open; rulings R372 and R373): Work spends one of the check's tries at
//! such a claim unless the check's job still waits or runs. Work asks
//! nobody; the holder asks through this port and tells Work the answer with
//! the claim.
//!
//! Nothing here is a wire type. The answer crosses no socket and nothing of
//! it is kept, so it takes no serde derive and no schema; a row that sends
//! it over a wire needs a new document first. The port is one call: the
//! check's attempt id and a bound in, one of four words out. `hv-node-build`
//! implements it over the pinned build client; the engine's verifier
//! answers the same question through `hv-node-runtime`'s verification seam,
//! which re-exports [`CheckJobState`]. This module has no socket, file,
//! clock or process code.

use std::time::Duration;

use crate::ports::work::AttemptId;

/// What is known, at the moment it is asked, of the job a check's attempt
/// was given at the build service. Nothing of it is kept: each answer is a
/// fresh question.
///
/// Only [`CheckJobState::WaitingOrRunning`] spares a try: a check whose job
/// still waits or runs was not shown to be stuck, so a further look at it
/// spends none of its tries. Every other word counts the delivery as if
/// nothing had been asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckJobState {
    /// No job stands for the attempt because the service does not know its
    /// job, or the attempt's id gives no job id.
    NoJob,
    /// The service holds the job and it has not ended: it waits or runs.
    WaitingOrRunning,
    /// The service holds the job and it has ended, whatever its result.
    Ended,
    /// The service could not be asked, or its answer could not be read.
    NotAsked,
}

/// Asks how the job of a check's attempt stands at the build service.
///
/// It only asks: it never starts, cancels or changes a job, writes nothing
/// and keeps nothing of the answer.
pub trait CheckJobPort: Send + Sync {
    /// The state of the job that stands for `attempt` at the build service,
    /// asked now.
    ///
    /// `bound` is the longest the call waits on the build service; the
    /// caller names it, and each holder defines its own. When the
    /// service has not answered within it, the call is ended and the answer
    /// is [`CheckJobState::NotAsked`]; with a zero bound the service is not
    /// asked and the answer is [`CheckJobState::NotAsked`]. An
    /// implementation that readies its client at its first call (the build
    /// client's pin: its version and its program's digest, under the
    /// client's own timeout, with no call to the service) takes the time
    /// that took off the bound and says so.
    fn job_state_within(&self, attempt: &AttemptId, bound: Duration) -> CheckJobState;
}

#[cfg(test)]
mod tests {
    use super::CheckJobState;

    /// What a holder does with each word at an opening claim: `true` when
    /// the word spares the check's try. The match names every word and no
    /// wildcard, so a fifth word, or one renamed, does not compile here.
    fn spares_a_try(word: CheckJobState) -> bool {
        match word {
            // The job waits or runs: the check was not shown to be stuck.
            CheckJobState::WaitingOrRunning => true,
            // The service knows no job of the check.
            CheckJobState::NoJob => false,
            // The job ended, whatever its result.
            CheckJobState::Ended => false,
            // The service could not be asked, or its answer not read.
            CheckJobState::NotAsked => false,
        }
    }

    #[test]
    fn a_checks_job_is_one_of_four_words_and_only_waiting_or_running_spares_a_try() {
        let spared: Vec<(CheckJobState, bool)> = [
            CheckJobState::NoJob,
            CheckJobState::WaitingOrRunning,
            CheckJobState::Ended,
            CheckJobState::NotAsked,
        ]
        .into_iter()
        .map(|word| (word, spares_a_try(word)))
        .collect();
        assert_eq!(
            spared,
            [
                (CheckJobState::NoJob, false),
                (CheckJobState::WaitingOrRunning, true),
                (CheckJobState::Ended, false),
                (CheckJobState::NotAsked, false),
            ],
            "EXPECTED four words, and only WaitingOrRunning sparing a try"
        );
    }
}
