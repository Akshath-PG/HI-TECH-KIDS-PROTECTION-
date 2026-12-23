//! Minimal UTC calendar arithmetic (proleptic Gregorian).

use crate::error::{HtkError, Result};

pub const DAY: i64 = 86_400;

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn month_len(y: i64, m: i64) -> i64 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    days_from_civil(ny, nm, 1) - days_from_civil(y, m, 1)
}

/// Add calendar months, keeping the time of day and clamping the day (31 Mar + 11 = 28 Feb).
pub fn add_months(t: i64, months: i64) -> i64 {
    let (y, m, d) = civil_from_days(t.div_euclid(DAY));
    let total = y * 12 + (m - 1) + months;
    let (y, m) = (total.div_euclid(12), total.rem_euclid(12) + 1);
    days_from_civil(y, m, d.min(month_len(y, m))) * DAY + t.rem_euclid(DAY)
}

/// Parse `YYYY-MM-DD` to midnight UTC.
pub fn parse(s: &str) -> Result<i64> {
    let bad = || HtkError::Input(format!("date must be YYYY-MM-DD, got {s:?}"));
    let p: Vec<i64> = s.split('-').map(|x| x.parse().map_err(|_| bad())).collect::<Result<_>>()?;
    match p[..] {
        [y @ 1970..=9999, m @ 1..=12, d] if d >= 1 && d <= month_len(y, m) => {
            Ok(days_from_civil(y, m, d) * DAY)
        }
        _ => Err(bad()),
    }
}

pub fn format(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_spec_example_and_round_trips() {
        // The licence example in the specification.
        assert_eq!(add_months(1_767_225_600, 11), 1_796_083_200);
        assert_eq!(format(1_796_083_200), "2026-12-01");
        assert_eq!(format(add_months(parse("2026-03-31").unwrap(), 11)), "2027-02-28");
        for d in (-200_000..200_000).step_by(37) {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        for bad in ["2026-02-29", "2026-13-01", "x", "2026-1", "2026-01-00"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse("2028-02-29").is_ok());
    }
}
