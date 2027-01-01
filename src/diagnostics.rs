//! Read and compare device observations without advancing the machine.
//!
//! ```
//! use rsemu_host::diagnostics::Condition;
//! let reached = Condition::parse(">=", "0x20").unwrap();
//! assert!(reached.matches("32").unwrap());
//! ```

use alloc::{format, string::String, vec::Vec};
use rsemu_core::machine::Machine;

/// Read a device's fields at a safe point. The result owns its data.
/// An unknown device is an error. A device with no fields returns an empty list.
pub fn fields(machine: &Machine, path: &str) -> Result<Vec<rsemu_core::Diagnostic>, String> {
    let entry = machine
        .device(path)
        .ok_or_else(|| format!("no device at `{}`", path.escape_debug()))?;
    let _guard = machine.stop_the_world();
    Ok(entry.device().diagnostics())
}

/// Read one field. Unknown devices and missing field names are errors.
pub fn field(machine: &Machine, path: &str, field: &str) -> Result<rsemu_core::Diagnostic, String> {
    fields(machine, path)?
        .into_iter()
        .find(|f| f.name == field)
        .ok_or_else(|| {
            format!(
                "no diagnostic `{}` for `{}`",
                field.escape_debug(),
                path.escape_debug()
            )
        })
}

/// A reusable test on an unescaped diagnostic value.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Condition {
    /// Exact text equality.
    Equal(String),
    /// Exact text inequality. Use the first value to detect a change.
    Different(String),
    /// Numerically less than.
    Less(u128),
    /// Numerically less than or equal.
    AtMost(u128),
    /// Numerically greater than.
    Greater(u128),
    /// Numerically greater than or equal.
    AtLeast(u128),
}

fn number(value: &str) -> Result<u128, String> {
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u128::from_str_radix(hex, 16),
        None => value.parse(),
    }
    .map_err(|_| format!("expected unsigned decimal or hex, got {value:?}"))
}

impl Condition {
    /// Parse the monitor's `==`, `!=`, `<`, `<=`, `>` and `>=` comparisons.
    /// Equality compares literal text. Ordering accepts unsigned decimal
    /// or hexadecimal (`0x` or `0X`) on both sides.
    pub fn parse(op: &str, operand: &str) -> Result<Self, String> {
        Ok(match op {
            "==" => Self::Equal(operand.into()),
            "!=" => Self::Different(operand.into()),
            "<" => Self::Less(number(operand)?),
            "<=" => Self::AtMost(number(operand)?),
            ">" => Self::Greater(number(operand)?),
            ">=" => Self::AtLeast(number(operand)?),
            _ => return Err(format!("unknown comparison {op:?}")),
        })
    }

    /// Test a sample. A nonnumeric value in an ordered comparison is an error.
    pub fn matches(&self, value: &str) -> Result<bool, String> {
        Ok(match self {
            Self::Equal(s) => s == value,
            Self::Different(s) => s != value,
            Self::Less(n) => number(value)? < *n,
            Self::AtMost(n) => number(value)? <= *n,
            Self::Greater(n) => number(value)? > *n,
            Self::AtLeast(n) => number(value)? >= *n,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_comparisons_use_full_precision_and_equality_preserves_text() {
        let high = Condition::parse(">=", "0Xffffffffffffffffffffffffffffffff").unwrap();
        assert!(
            high.matches("340282366920938463463374607431768211455")
                .unwrap()
        );
        assert!(
            high.matches("340282366920938463463374607431768211456")
                .is_err()
        );
        assert!(high.matches("-1").is_err());
        assert!(Condition::parse(">", "error").is_err());
        assert!(Condition::parse("=", "1").is_err());
        assert!(!Condition::parse("==", "1").unwrap().matches("0x1").unwrap());
        assert!(
            Condition::parse("!=", "a\nb")
                .unwrap()
                .matches("a\\nb")
                .unwrap()
        );
    }
}
