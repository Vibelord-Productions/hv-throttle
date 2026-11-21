//! The instructions a turn ran under (row 5b-7, Rocket!'s instructions
//! design, I5 and I11; row 5a-7's record word 4, R1). A STUB of the readers
//! member's cases commit: the type the cases name, with no value yet.

use serde::{Deserialize, Serialize};

/// The engine's `turn_instructions` record (stub: no value decodes yet).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TurnInstructions {}
