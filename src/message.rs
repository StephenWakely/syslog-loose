use crate::pri::{compose_pri, SyslogFacility, SyslogSeverity};
use crate::procid::ProcId;
use crate::structured_data;
use jiff::{ZonedDateTime, tz::Offset};
use std::fmt;

const MAX_RFC3339_OFFSET_SECS: i32 = 23 * 3600 + 59 * 60;
// 0000-01-01T00:00:00Z in Unix epoch seconds.
const YEAR_0_START_SECS: i64 = -62_167_219_200;

fn rfc3339_offset(ts: &ZonedDateTime) -> Offset {
    let offset = ts.offset();
    let secs = offset.seconds();
    if secs % 60 == 0 && secs.abs() <= MAX_RFC3339_OFFSET_SECS && ts.year() >= 0 {
        return offset;
    }

    let instant = ts.timestamp();
    let floor_sec = instant.as_second() - i64::from(instant.subsec_nanosecond() < 0);
    if floor_sec >= YEAR_0_START_SECS {
        return Offset::UTC;
    }

    let deficit = YEAR_0_START_SECS - floor_sec;
    if deficit <= i64::from(MAX_RFC3339_OFFSET_SECS) {
        let offset_secs = ((deficit + 59) / 60 * 60) as i32;
        if let Ok(offset) = Offset::from_seconds(offset_secs) {
            return offset;
        }
    }

    Offset::UTC
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum Protocol {
    RFC3164,
    RFC5424(u32),
}

#[derive(Clone, Debug)]
pub struct Message<S: AsRef<str> + Ord + PartialEq + Clone> {
    pub protocol: Protocol,
    pub facility: Option<SyslogFacility>,
    pub severity: Option<SyslogSeverity>,
    pub timestamp: Option<ZonedDateTime>,
    pub hostname: Option<S>,
    pub appname: Option<S>,
    pub procid: Option<ProcId<S>>,
    pub msgid: Option<S>,
    pub structured_data: Vec<structured_data::StructuredElement<S>>,
    pub msg: S,
}

impl<S: AsRef<str> + Ord + PartialEq + Clone> fmt::Display for Message<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let empty = "-";

        write!(
            f,
            "<{}>",
            compose_pri(
                self.facility.unwrap_or(SyslogFacility::LOG_SYSLOG),
                self.severity.unwrap_or(SyslogSeverity::SEV_DEBUG)
            ),
        )?;
        if let Protocol::RFC5424(version) = self.protocol {
            write!(f, "{}", version)?;
        }
        write!(f, " ")?;
        match &self.timestamp {
            Some(ts) => {
                write!(f, "{}", ts.timestamp().display_with_offset(rfc3339_offset(ts)))?;
            }
            None => write!(f, "{}", empty)?,
        }
        write!(
            f,
            " {} ",
            self.hostname.as_ref().map(|s| s.as_ref()).unwrap_or(empty)
        )?;

        match self.protocol {
            Protocol::RFC5424(_) => {
                write!(
                    f,
                    "{} ",
                    self.appname.as_ref().map(|s| s.as_ref()).unwrap_or(empty)
                )?;
                match &self.procid {
                    None => write!(f, "- ")?,
                    Some(procid) => write!(f, "{} ", procid)?,
                };
            }
            Protocol::RFC3164 => match (&self.appname, &self.procid) {
                (Some(appname), Some(procid)) => write!(f, "{}[{}]: ", appname.as_ref(), procid)?,
                (Some(appname), None) => write!(f, "{}: ", appname.as_ref())?,
                _ => write!(f, ": ")?,
            },
        }

        if let Protocol::RFC5424(_) = self.protocol {
            write!(
                f,
                "{} ",
                self.msgid.as_ref().map(|s| s.as_ref()).unwrap_or(empty)
            )?;
        }

        if self.structured_data.is_empty() {
            if let Protocol::RFC5424(_) = self.protocol {
                write!(f, "- ")?;
            }
        } else {
            for elem in &self.structured_data {
                write!(f, "{}", elem)?;
            }
            write!(f, " ")?;
        }

        write!(f, "{}", self.msg.as_ref())
    }
}

impl<S: AsRef<str> + Ord + Clone> PartialEq for Message<S> {
    fn eq(&self, other: &Self) -> bool {
        self.facility == other.facility
            && self.severity == other.severity
            && self.timestamp == other.timestamp
            && self.hostname == other.hostname
            && self.appname == other.appname
            && self.procid == other.procid
            && self.msgid == other.msgid
            && self.structured_data == other.structured_data
            && self.msg == other.msg
    }
}

impl From<Message<&str>> for Message<String> {
    fn from(message: Message<&str>) -> Self {
        Message {
            facility: message.facility,
            severity: message.severity,
            timestamp: message.timestamp,
            hostname: message.hostname.map(|s| s.to_string()),
            appname: message.appname.map(|s| s.to_string()),
            procid: message.procid.map(|s| s.into()),
            msgid: message.msgid.map(|s| s.to_string()),
            protocol: message.protocol,
            structured_data: message
                .structured_data
                .iter()
                .map(|e| e.clone().into())
                .collect(),
            msg: message.msg.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::{civil::date, tz::TimeZone, Timestamp};

    #[test]
    fn year_0_start_secs_matches_jiff() {
        let ts = Offset::UTC
            .to_timestamp(date(0, 1, 1).at(0, 0, 0, 0))
            .unwrap();
        assert_eq!(ts.as_second(), YEAR_0_START_SECS);
        assert_eq!(ts.subsec_nanosecond(), 0);
    }

    #[test]
    fn rfc3339_offset_keeps_year_non_negative_across_subsecond_boundary() {
        // -0001-12-31T23:59:59.5Z has as_second() == YEAR_0_START_SECS and negative nanos.
        let instant = Timestamp::new(YEAR_0_START_SECS, -500_000_000).unwrap();
        let zdt = instant.to_zoned_datetime(TimeZone::UTC);
        let offset = rfc3339_offset(&zdt);
        assert_eq!(offset, Offset::from_seconds(60).unwrap());
        assert_eq!(
            instant.display_with_offset(offset).to_string(),
            "0000-01-01T00:00:59.5+00:01"
        );

        // Exact earliest representable RFC 3339 instant: 0000-01-01T00:00:00+23:59.
        let earliest = Timestamp::new(YEAR_0_START_SECS - i64::from(MAX_RFC3339_OFFSET_SECS), 0)
            .unwrap();
        let zdt = earliest.to_zoned_datetime(TimeZone::UTC);
        let offset = rfc3339_offset(&zdt);
        assert_eq!(offset, Offset::from_seconds(MAX_RFC3339_OFFSET_SECS).unwrap());
        assert_eq!(
            earliest.display_with_offset(offset).to_string(),
            "0000-01-01T00:00:00+23:59"
        );
    }
}
