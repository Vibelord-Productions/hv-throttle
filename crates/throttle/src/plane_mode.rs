//! One-release compatibility parser for the retired reconciler selector.
//!
//! The runtime has one durable actuator. `none` survives for one release as a
//! deprecated no-op so existing launch scripts can be upgraded deliberately.
//! The former `shadow` and `live` spellings are parsed only so they can fail
//! with an invariant refusal before daemon mutation.

/// Compatibility value carried by the old CLI/config surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReconcilerMode {
    /// Deprecated no-op; the reconciler is not present.
    #[default]
    None,
    /// Retired observe-only mode; always refused.
    Shadow,
    /// Retired actuator spelling; always refused.
    Live,
}

/// Accepted compatibility spellings. Clap must recognize the retired values so
/// policy can return the invariant-refusal exit instead of an ordinary usage
/// error.
pub const MODE_VALUES: [&str; 3] = ["live", "shadow", "none"];

/// Stable compatibility flag name.
pub const MODE_FLAG: &str = "--reconciler";

/// Actionable one-release warning for the accepted `none` no-op.
pub const NONE_DEPRECATION_WARNING: &str = "`--reconciler none` and `[server].reconciler = \"none\"` are deprecated compatibility aliases; the reconciler is already retired, so remove the option or config key before the next release";

impl ReconcilerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Shadow => "shadow",
            Self::Live => "live",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "shadow" => Ok(Self::Shadow),
            "live" => Ok(Self::Live),
            other => Err(format!(
                "unknown reconciler compatibility value {other:?} (expected one of: {})",
                MODE_VALUES.join(", ")
            )),
        }
    }
}

impl std::fmt::Display for ReconcilerMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for ReconcilerMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

/// Refuse every former active mode before listeners, state files, or daemon
/// replacement. Silent fallback would misrepresent requested behavior.
pub fn ensure_startable(mode: ReconcilerMode) -> Result<(), String> {
    match mode {
        ReconcilerMode::None => Ok(()),
        ReconcilerMode::Shadow | ReconcilerMode::Live => Err(format!(
            "--reconciler {} is retired: Throttle has one durable actuator; remove the option or use the deprecated no-op `--reconciler none` during this compatibility release",
            mode.as_str()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_none_is_a_startable_compatibility_value() {
        assert_eq!(ReconcilerMode::parse("none"), Ok(ReconcilerMode::None));
        assert!(ensure_startable(ReconcilerMode::None).is_ok());

        for value in ["shadow", "live"] {
            let mode = ReconcilerMode::parse(value).expect("retired spelling is recognized");
            let error = ensure_startable(mode).expect_err("retired mode must refuse");
            assert!(error.contains(value), "{error}");
            assert!(error.contains("one durable actuator"), "{error}");
            assert!(error.contains("remove the option"), "{error}");
        }

        for value in ["off", "sideways", ""] {
            assert!(ReconcilerMode::parse(value).is_err(), "{value:?}");
        }
    }
}
