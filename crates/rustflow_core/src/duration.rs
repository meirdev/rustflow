use std::time::Duration;

use jiff::{Span, SpanRelativeTo};

/// A number of seconds, or a duration with units such as `90s`, `10m`,
/// `1h30m` or `7d`.
pub fn parse(value: &str) -> Result<Duration, String> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u32>() {
        return Ok(Duration::from_secs(seconds.into()));
    }
    let span: Span = value.parse().map_err(
        |_| "expected a number of seconds, or a duration such as `90s`, `10m` or `1h30m`",
    )?;
    let duration = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .map_err(|_| "months and years have no fixed length; use weeks, days or less")?;
    Duration::try_from(duration).map_err(|_| "a duration cannot be negative".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_seconds_or_has_units() {
        let seconds = |value| parse(value).map(|duration| duration.as_secs());

        assert_eq!(seconds("600"), Ok(600));
        assert_eq!(seconds("90s"), Ok(90));
        assert_eq!(seconds(" 90 "), Ok(90));
        assert_eq!(seconds("10m"), Ok(600));
        assert_eq!(seconds("1h30m"), Ok(5400));
        assert_eq!(seconds("7d"), Ok(7 * 86400));
        assert_eq!(seconds("2w"), Ok(14 * 86400));
        assert_eq!(parse("500ms"), Ok(Duration::from_millis(500)));
    }

    #[test]
    fn what_is_not_a_length_of_time_is_an_error() {
        for value in ["", "soon", "-5s", "1.5", "99999999999"] {
            assert!(parse(value).is_err(), "{value}");
        }
        assert!(parse("1y").unwrap_err().contains("months and years"));
        assert!(parse("-5s").unwrap_err().contains("negative"));
    }
}
