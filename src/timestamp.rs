use crate::parsers::digits;
use std::cell::Cell;
use jiff::{
    ZonedDateTime, civil,
    tz::{Offset, TimeZone},
};
use nom::{
    branch::alt,
    bytes::complete::{tag, take, take_until},
    character::complete::space1,
    combinator::{map, map_res, opt},
    error::{self, ErrorKind},
    IResult, Parser as _,
};

#[inline]
fn parse_2_digits(a: u8, b: u8) -> Result<i8, &'static str> {
    if a.is_ascii_digit() && b.is_ascii_digit() {
        Ok(((a - b'0') * 10 + (b - b'0')) as i8)
    } else {
        Err("invalid digit")
    }
}

#[inline]
fn parse_4_digits(b: &[u8]) -> Result<i16, &'static str> {
    if b.len() == 4 && b.iter().all(u8::is_ascii_digit) {
        Ok(i16::from(b[0] - b'0') * 1000
            + i16::from(b[1] - b'0') * 100
            + i16::from(b[2] - b'0') * 10
            + i16::from(b[3] - b'0'))
    } else {
        Err("invalid year")
    }
}

#[inline]
fn parse_rfc3339(ts: &str) -> Result<ZonedDateTime, &'static str> {
    let b = ts.as_bytes();
    if b.len() < 20 {
        return Err("rfc3339 timestamp too short");
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err("invalid rfc3339 separator");
    }

    let year = parse_4_digits(&b[0..4])?;
    let month = parse_2_digits(b[5], b[6])?;
    let day = parse_2_digits(b[8], b[9])?;
    let hour = parse_2_digits(b[11], b[12])?;
    let minute = parse_2_digits(b[14], b[15])?;
    let second = match parse_2_digits(b[17], b[18])? {
        60 => 59,
        s => s,
    };

    let mut rest = &b[19..];
    let mut nanos: i32 = 0;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let mut count = 0usize;
        for &digit in after_dot {
            if !digit.is_ascii_digit() {
                break;
            }
            if count < 9 {
                nanos = nanos * 10 + i32::from(digit - b'0');
            }
            count += 1;
        }
        if count == 0 {
            return Err("missing fractional digits");
        }
        const POW10: [i32; 9] = [
            1,
            10,
            100,
            1_000,
            10_000,
            100_000,
            1_000_000,
            10_000_000,
            100_000_000,
        ];
        if count < 9 {
            nanos *= POW10[9 - count];
        }
        rest = &after_dot[count..];
    }

    let offset = match rest {
        [b'Z'] | [b'z'] => Offset::UTC,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = parse_2_digits(*h1, *h2)?;
            let om = parse_2_digits(*m1, *m2)?;
            if oh >= 24 || om >= 60 {
                return Err("rfc3339 offset out of range");
            }
            let secs = i32::from(oh) * 3600 + i32::from(om) * 60;
            let secs = if *sign == b'-' { -secs } else { secs };
            Offset::from_seconds(secs).map_err(|_| "invalid rfc3339 offset")?
        }
        _ => return Err("invalid rfc3339 offset"),
    };

    let dt = civil::DateTime::new(year, month, day, hour, minute, second, nanos)
        .map_err(|_| "invalid rfc3339 datetime")?;
    dt.to_zoned_datetime(TimeZone::fixed(offset))
        .map_err(|_| "timestamp out of range")
}

/// The timestamp for 5424 messages yyyy-mm-ddThh:mm:ss.mmmmZ
/// Can be None if the NILVALUE is passed.
#[inline]
pub(crate) fn timestamp_3339(input: &str) -> IResult<&str, Option<ZonedDateTime>> {
    if let Some(rest) = input.strip_prefix('-') {
        return Ok((rest, None));
    }
    let (rest, ts) = take_until(" ").parse(input)?;
    match parse_rfc3339(ts) {
        Ok(zdt) => Ok((rest, Some(zdt))),
        Err(_) => Err(nom::Err::Error(error::Error::new(input, ErrorKind::MapRes))),
    }
}

/// An incomplete date is a tuple of (month, date, hour, minutes, seconds)
pub type IncompleteDate = (i8, i8, i8, i8, i8);

/// The month as a three letter string. Returns the number.
fn parse_month(s: &str) -> Result<i8, String> {
    match s.to_lowercase().as_ref() {
        "jan" => Ok(1),
        "feb" => Ok(2),
        "mar" => Ok(3),
        "apr" => Ok(4),
        "may" => Ok(5),
        "jun" => Ok(6),
        "jul" => Ok(7),
        "aug" => Ok(8),
        "sep" => Ok(9),
        "oct" => Ok(10),
        "nov" => Ok(11),
        "dec" => Ok(12),
        _ => Err(format!("Invalid month {}", s)),
    }
}

/// The timestamp for 3164 messages. MMM DD HH:MM:SS
fn timestamp_3164_no_year(input: &str) -> IResult<&str, IncompleteDate> {
    map(
        (
            map_res(take(3_usize), parse_month),
            space1,
            digits,
            space1,
            digits,
            tag(":"),
            digits,
            tag(":"),
            digits,
            opt(tag(":")),
        ),
        |(month, _, date, _, hour, _, minute, _, seconds, _)| (month, date, hour, minute, seconds),
    )
    .parse(input)
}

/// Timestamp including year. MMM DD YYYY HH:MM:SS
fn timestamp_3164_with_year(input: &str) -> IResult<&str, civil::DateTime> {
    map_res(
        (
            map_res(take(3_usize), parse_month),
            space1,
            digits,
            space1,
            digits,
            space1,
            digits,
            tag(":"),
            digits,
            tag(":"),
            digits,
            opt(tag(":")),
        ),
        |(month, _, date, _, year, _, hour, _, minute, _, seconds, _)| {
            civil::DateTime::new(year, month, date, hour, minute, seconds, 0)
                .map_err(|_| error::Error::new(input, ErrorKind::Fail))
        },
    )
    .parse(input)
}

/// Makes a timestamp given all the fields of the date less the year
/// and a function to resolve the year.
fn make_timestamp<F>(
    idate: IncompleteDate,
    get_year: F,
    tz: &Cell<Option<TimeZone>>,
) -> Option<ZonedDateTime>
where
    F: FnOnce(IncompleteDate) -> i16,
{
    let year = get_year(idate);
    let (mon, d, h, min, s) = idate;
    let dt = civil::DateTime::new(year, mon, d, h, min, s, 0).ok()?;
    let tz = tz.take().unwrap_or_else(TimeZone::system);
    dt.to_zoned_datetime(tz).ok()
}

/// Parse the timestamp in the format specified in RFC3164,
/// either with year or without.
/// MMM DD HH:MM:SS or MMM DD YYYY HH:MM:SS
//
/// # Arguments
///
/// * get_year - a function that is called if the parsed message contains a date with no year.
///   the function takes a (month, date, hour, minute, second) tuple and should return the year to use.
/// * tz - An optional timezone.
///   If None is specified and the parsed date doesn't specify a timezone the date is parsed in time local time.
///
pub(crate) fn timestamp_3164<'a, F>(
    get_year: F,
    tz: Option<TimeZone>,
) -> impl Fn(&str) -> IResult<&str, Option<ZonedDateTime>> + 'a
where
    F: FnOnce(IncompleteDate) -> i16 + Copy + 'a,
{
    let tz = Cell::new(tz);
    move |input| {
        alt((
            map_res(timestamp_3164_no_year, |ts| {
                make_timestamp(ts, get_year, &tz)
                    .ok_or("invalid date")
                    .map(Some)
            }),
            map_res(timestamp_3164_with_year, |dt| {
                let tz = tz.take().unwrap_or_else(TimeZone::system);
                dt.to_zoned_datetime(tz).map(Some)
            }),
            timestamp_3339,
        ))
        .parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{civil::date, tz};

    #[test]
    fn parse_timestamp_3339() {
        assert_eq!(timestamp_3339("-").unwrap(), ("", None));

        assert_eq!(
            timestamp_3339("1985-04-12T23:20:50.52Z ").unwrap(),
            (
                " ",
                Some(
                    date(1985, 4, 12)
                        .at(23, 20, 50, 520_000_000)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );

        let (rest, ts) = timestamp_3339("1985-04-12T23:20:50.52-07:00 ").unwrap();
        assert_eq!(rest, " ");
        let ts = ts.unwrap();
        assert_eq!(
            ts,
            date(1985, 4, 12)
                .at(23, 20, 50, 520_000_000)
                .to_zoned_datetime(TimeZone::fixed(tz::offset(-7)))
                .unwrap()
        );
        assert_eq!(ts.offset(), tz::offset(-7));

        assert_eq!(
            timestamp_3339("2003-10-11T22:14:15.003Z ").unwrap(),
            (
                " ",
                Some(
                    date(2003, 10, 11)
                        .at(22, 14, 15, 3_000_000)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                ),
            )
        )
    }

    #[test]
    fn parse_timestamp_3164() {
        assert_eq!(
            timestamp_3164_no_year("Dec 28 16:49:07 ").unwrap(),
            (" ", (12, 28, 16, 49, 7))
        );
    }

    #[test]
    fn parse_timestamp_3164_trailing_colon() {
        assert_eq!(
            timestamp_3164_no_year("Dec 28 16:49:07:").unwrap(),
            ("", (12, 28, 16, 49, 7))
        );
    }

    #[test]
    fn parse_timestamp_with_year_3164() {
        assert_eq!(
            timestamp_3164(|_| 2019, Some(TimeZone::UTC))("Dec 28 2008 16:49:07 ").unwrap(),
            (
                " ",
                Some(
                    date(2008, 12, 28)
                        .at(16, 49, 7, 0)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );
    }

    #[test]
    fn parse_timestamp_with_year_3164_nonzero_tz() {
        let tz = TimeZone::fixed(tz::offset(2));
        let (rest, ts) = timestamp_3164(|_| 2019, Some(tz))("Jan 5 2020 12:00:00 ").unwrap();
        assert_eq!(rest, " ");
        let ts = ts.unwrap();
        assert_eq!(ts.offset(), tz::offset(2));
        assert_eq!(
            ts,
            date(2020, 1, 5)
                .at(10, 0, 0, 0)
                .to_zoned_datetime(TimeZone::UTC)
                .unwrap()
        );
    }

    #[test]
    fn parse_timestamp_no_year_3164_local_time() {
        assert_eq!(
            timestamp_3164(|_| 2019, None)("Aug 4 16:49:07 ").unwrap(),
            (
                " ",
                Some(
                    date(2019, 8, 4)
                        .at(16, 49, 7, 0)
                        .to_zoned_datetime(TimeZone::system())
                        .unwrap()
                )
            )
        );
    }

    #[test]
    fn parse_timestamp_with_year_3164_local_time() {
        assert_eq!(
            timestamp_3164(|_| 2019, None)("Aug 4 2020 16:49:07 ").unwrap(),
            (
                " ",
                Some(
                    date(2020, 8, 4)
                        .at(16, 49, 7, 0)
                        .to_zoned_datetime(TimeZone::system())
                        .unwrap()
                )
            )
        );
    }

    #[test]
    fn parse_timestamp_3339_rfc3339_semantics() {
        // Non-RFC3339 forms rejected.
        assert!(timestamp_3339("2020-01-01 ").is_err());
        assert!(timestamp_3339("2020-01-01T12:00:00 ").is_err());
        assert!(timestamp_3339("2020-01-01T12:00:00-05:00[America/New_York] ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28-05 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28-05:00 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00-05 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00,5Z ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00+01:02:03 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00.Z ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00+24:00 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00+00:60 ").is_err());
        assert!(timestamp_3339("2025-01-03T17:28:00\u{2212}05:00 ").is_err());
        assert!(timestamp_3339("2016-12-31T23:59:61Z ").is_err());

        // High-precision (>9 fractional digits) truncated to nanoseconds.
        assert_eq!(
            timestamp_3339("2025-01-03T17:28:00.123456789987Z ").unwrap(),
            (
                " ",
                Some(
                    date(2025, 1, 3)
                        .at(17, 28, 0, 123_456_789)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );

        // Lowercase t/z and -00:00 offset accepted.
        assert_eq!(
            timestamp_3339("2025-01-03t17:28:00.5z ").unwrap(),
            (
                " ",
                Some(
                    date(2025, 1, 3)
                        .at(17, 28, 0, 500_000_000)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );
        assert_eq!(
            timestamp_3339("2025-01-03T17:28:00-00:00 ").unwrap(),
            (
                " ",
                Some(
                    date(2025, 1, 3)
                        .at(17, 28, 0, 0)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );

        // Leap seconds (:60) are clamped to :59 while preserving fractional seconds.
        assert_eq!(
            timestamp_3339("2016-12-31T23:59:60.5Z ").unwrap(),
            (
                " ",
                Some(
                    date(2016, 12, 31)
                        .at(23, 59, 59, 500_000_000)
                        .to_zoned_datetime(TimeZone::UTC)
                        .unwrap()
                )
            )
        );

        // Exact Timestamp::MAX is accepted; the following nanosecond is rejected.
        assert_eq!(
            timestamp_3339("9999-12-30T22:00:00.999999999Z ").unwrap(),
            (
                " ",
                Some(jiff::Timestamp::MAX.to_zoned_datetime(TimeZone::UTC))
            )
        );
        assert!(timestamp_3339("9999-12-30T22:00:01Z ").is_err());
        assert!(timestamp_3339("9999-12-31T23:59:59Z ").is_err());
    }

    #[test]
    fn parse_timestamp_3164_dst_and_year_bounds() {
        let ny = TimeZone::get("America/New_York").unwrap();

        // Fold (fall-back): compatible selects earlier offset (-04:00).
        let (_, ts) = timestamp_3164(|_| 2024, Some(ny.clone()))("Nov 3 01:30:00 ").unwrap();
        let ts = ts.unwrap();
        assert_eq!(ts.offset(), tz::offset(-4));

        // Gap (spring-forward): compatible shifts forward to post-gap offset (-04:00).
        let (_, ts) = timestamp_3164(|_| 2024, Some(ny.clone()))("Mar 10 02:30:00 ").unwrap();
        let ts = ts.unwrap();
        assert_eq!(ts.offset(), tz::offset(-4));
        assert_eq!(ts.hour(), 3);

        // Out-of-range year returns parse error instead of panicking or truncating.
        assert!(timestamp_3164(|_| 10_000, Some(TimeZone::UTC))("Jan 1 00:00:00 ").is_err());
    }
}
