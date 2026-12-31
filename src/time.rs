//! Virtual times accepted by host frontends.

use alloc::format;
use alloc::string::{String, ToString};
use rsemu_core::clock::GlobalTime;

/// Parse a duration or an exact virtual clock reading.
///
/// Durations use [the machine language's units](rsemu_core::props::parse_duration),
/// down to picoseconds. Conversion rounds down once to the clock resolution.
/// `@123` denotes a raw count of 123 units of 2⁻⁶⁴ seconds. Use
/// `format!("@{}", instant.raw())` for an exact round trip.
///
/// # Errors
///
/// Rejects a bare number, a negative value or a count outside the range
/// of the requested representation.
pub fn parse(text: &str) -> Result<GlobalTime, String> {
    if let Some(raw) = text.strip_prefix('@') {
        return raw
            .parse::<u128>()
            .map(GlobalTime::from_raw)
            .map_err(|_| format!("invalid raw time {text:?}"));
    }
    let span = rsemu_core::props::parse_duration(text).map_err(|e| e.to_string())?;
    // The duration is a u64 count. Shifting it into the high half of
    // a u128 before dividing preserves the sub-nanosecond part.
    Ok(GlobalTime::from_raw(
        (u128::from(span.as_picos()) << 64) / 1_000_000_000_000,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_clock_ticks_and_rounds_durations_only_once() {
        assert_eq!(parse("1ps").unwrap().raw(), 18_446_744);
        assert_eq!(parse("1ns500ps").unwrap().raw(), 27_670_116_110);
        assert_eq!(parse("1ms").unwrap(), GlobalTime::from_nanos(1_000_000));
        assert_eq!(parse("1s").unwrap().raw(), 1u128 << 64);
        for count in [0, 1, u128::from(u64::MAX), u128::MAX] {
            assert_eq!(parse(&format!("@{count}")).unwrap().raw(), count);
        }
        for invalid in ["@", "1", "@-1", "@1ns", "-1ps", &format!("@{}0", u128::MAX)] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }
}
