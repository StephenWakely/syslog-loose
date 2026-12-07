use jiff::{
    civil::date,
    tz::{self, TimeZone},
};
use syslog_loose::{
    IncompleteDate, Message, ProcId, Protocol, StructuredElement, SyslogFacility, SyslogSeverity,
    Variant, parse_message, parse_message_with_year, parse_message_with_year_exact,
    parse_message_with_year_exact_tz,
};

fn with_year((month, _date, _hour, _min, _sec): IncompleteDate) -> i16 {
    if month == 12 { 2019 } else { 2020 }
}

#[test]
fn parse_nginx() {
    // The nginx logs in 3164.
    let msg = "<190>Dec 28 16:49:07 plertrood-thinkpad-x220 nginx: 127.0.0.1 - - [28/Dec/2019:16:49:07 +0000] \"GET / HTTP/1.1\" 304 0 \"-\" \"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:71.0) Gecko/20100101 Firefox/71.0\"";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::RFC3164),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL7),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2019, 12, 28)
                    .at(16, 49, 7, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("plertrood-thinkpad-x220"),
            appname: Some("nginx"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "127.0.0.1 - - [28/Dec/2019:16:49:07 +0000] \"GET / HTTP/1.1\" 304 0 \"-\" \"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:71.0) Gecko/20100101 Firefox/71.0\"",
        }
    );
}

#[test]
fn parse_jiff_tz() {
    let msg = "<46>Jan  5 15:33:03 plertrood-ThinkPad-X220 rsyslogd: start";

    assert_eq!(
        parse_message_with_year_exact_tz(
            msg,
            with_year,
            Some(TimeZone::get("Europe/Paris").unwrap()),
            Variant::Either
        )
        .unwrap(),
        Message {
            facility: Some(SyslogFacility::LOG_SYSLOG),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 1, 5)
                    .at(15, 33, 3, 0)
                    .to_zoned_datetime(TimeZone::fixed(tz::offset(1)))
                    .unwrap()
            ),
            hostname: Some("plertrood-ThinkPad-X220"),
            appname: Some("rsyslogd"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "start",
        }
    );
}

#[test]
fn parse_rsyslog() {
    // rsyslog sends messages in 3164 with some structured data.
    let msg = "<46>Jan  5 15:33:03 plertrood-ThinkPad-X220 rsyslogd:  [origin software=\"rsyslogd\" swVersion=\"8.32.0\" x-pid=\"20506\" x-info=\"http://www.rsyslog.com\"] start";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_SYSLOG),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 1, 5)
                    .at(15, 33, 3, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("plertrood-ThinkPad-X220"),
            appname: Some("rsyslogd"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![StructuredElement {
                id: "origin",
                params: vec![
                    ("software", "rsyslogd"),
                    ("swVersion", "8.32.0"),
                    ("x-pid", "20506"),
                    ("x-info", "http://www.rsyslog.com"),
                ]
            }],
            msg: "start",
        }
    );
}

#[test]
fn parse_haproxy() {
    // haproxy doesnt include the hostname.
    let msg = "<133>Jan 13 16:33:35 haproxy[73411]: Proxy sticky-servers started.";
    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL0),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2020, 1, 13)
                    .at(16, 33, 35, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: None,
            appname: Some("haproxy"),
            procid: Some(ProcId::PID(73411)),
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "Proxy sticky-servers started.",
        }
    );
}

#[test]
fn parse_5424_no_structured_data() {
    let msg = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - BOM'su root' failed for lonvick on /dev/pts/8";

    assert_eq!(
        parse_message(msg, Variant::RFC5424),
        Message {
            facility: Some(SyslogFacility::LOG_AUTH),
            severity: Some(SyslogSeverity::SEV_CRIT),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("mymachine.example.com"),
            appname: Some("su"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "BOM'su root' failed for lonvick on /dev/pts/8",
        }
    );
}

#[test]
fn parse_5424_structured_data() {
    let msg = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\" eventID=\"1011\"] BOMAn application event log entry...";

    assert_eq!(
        parse_message(msg, Variant::RFC5424),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL4),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("mymachine.example.com"),
            appname: Some("evntslog"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![StructuredElement {
                id: "exampleSDID@32473",
                params: vec![
                    ("iut", "3"),
                    ("eventSource", "Application"),
                    ("eventID", "1011")
                ]
            },],
            msg: "BOMAn application event log entry...",
        }
    );
}

#[test]
fn parse_5424_empty_structured_data() {
    let msg = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"\" eventID=\"1011\"] BOMAn application event log entry...";

    assert_eq!(
        parse_message(msg, Variant::RFC5424),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL4),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("mymachine.example.com"),
            appname: Some("evntslog"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![StructuredElement {
                id: "exampleSDID@32473",
                params: vec![("iut", "3"), ("eventSource", ""), ("eventID", "1011")]
            },],
            msg: "BOMAn application event log entry...",
        }
    );
}

#[test]
fn parse_5424_multiple_structured_data() {
    let msg = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource= \"Application\" eventID=\"1011\"][examplePriority@32473 class=\"high\"] BOMAn application event log entry...";

    assert_eq!(
        parse_message(msg, Variant::RFC5424),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL4),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("mymachine.example.com"),
            appname: Some("evntslog"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![
                StructuredElement {
                    id: "exampleSDID@32473",
                    params: vec![
                        ("iut", "3"),
                        ("eventSource", "Application"),
                        ("eventID", "1011")
                    ]
                },
                StructuredElement {
                    id: "examplePriority@32473",
                    params: vec![("class", "high"),]
                }
            ],
            msg: "BOMAn application event log entry...",
        }
    );
}

#[test]
fn parse_3164_invalid_structured_data() {
    // Can 3164 parse ok when there is something looking similar to structured data - but not quite.
    // Remove the id from the rsyslog messages structured data. This should now go into the msg.
    let msg = "<46>Jan  5 15:33:03 plertrood-ThinkPad-X220 rsyslogd:  [software=\"rsyslogd\" swVersion=\"8.32.0\" x-pid=\"20506\" x-info=\"http://www.rsyslog.com\"] start";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_SYSLOG),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 1, 5)
                    .at(15, 33, 3, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("plertrood-ThinkPad-X220"),
            appname: Some("rsyslogd"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "[software=\"rsyslogd\" swVersion=\"8.32.0\" x-pid=\"20506\" x-info=\"http://www.rsyslog.com\"] start",
        }
    );
}

#[test]
fn parse_3164_no_tag() {
    let msg = "<46>Jan  5 15:33:03 plertrood-ThinkPad-X220  [software=\"rsyslogd\" swVersion=\"8.32.0\" x-pid=\"20506\" x-info=\"http://www.rsyslog.com\"] start";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_SYSLOG),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 1, 5)
                    .at(15, 33, 3, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("plertrood-ThinkPad-X220"),
            appname: None,
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "[software=\"rsyslogd\" swVersion=\"8.32.0\" x-pid=\"20506\" x-info=\"http://www.rsyslog.com\"] start",
        }
    );
}

#[test]
fn parse_european_chars() {
    let msg = "<46>Jan 5 10:01:00 Übergröße außerplanmäßig größenordnungsmäßig";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_SYSLOG),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 1, 5)
                    .at(10, 1, 0, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("Übergröße"),
            appname: Some("außerplanmäßig"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "größenordnungsmäßig",
        }
    );
}

#[test]
fn parse_invalid_message() {
    let msg = "complete and utter gobbledegook";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: None,
            severity: None,
            timestamp: None,
            hostname: None,
            appname: None,
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "complete and utter gobbledegook",
        }
    );
}

#[test]
fn parse_blank_msg() {
    let ook = Message {
        facility: Some(SyslogFacility::LOG_CRON),
        severity: Some(SyslogSeverity::SEV_ERR),
        timestamp: Some(
            date(1969, 12, 3)
                .at(23, 58, 58, 0)
                .to_zoned_datetime(TimeZone::UTC)
                .unwrap(),
        ),
        hostname: None,
        appname: None,
        procid: None,
        msgid: None,
        protocol: Protocol::RFC5424(1),
        structured_data: vec![],
        msg: "",
    };

    println!("{}", ook);
    let msg = format!("{}", ook);

    assert_eq!(
        parse_message(&msg, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_CRON),
            severity: Some(SyslogSeverity::SEV_ERR),
            timestamp: Some(
                date(1969, 12, 3)
                    .at(23, 58, 58, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap(),
            ),
            hostname: None,
            appname: None,
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "",
        }
    );
}

/*

The following tests have been taken from Vector (vector.dev)
https://github.com/timberio/vector/blob/fff92728c9490824ff9d0ae76669adc901bb5499/src/sources/syslog.rs

*/

#[test]
fn syslog_ng_network_syslog_protocol() {
    let msg = "i am foobar";
    let raw = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {}{} {}"#,
        r#"[meta sequenceId="1" sysUpTime="37" language="EN"]"#,
        r#"[origin ip="192.168.0.1" software="test"]"#,
        msg
    );

    assert_eq!(
        parse_message(&raw, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(19, 48, 34, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8449)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![
                StructuredElement {
                    id: "meta",
                    params: vec![("sequenceId", "1"), ("sysUpTime", "37"), ("language", "EN")]
                },
                StructuredElement {
                    id: "origin",
                    params: vec![("ip", "192.168.0.1"), ("software", "test"),]
                }
            ],
            msg: "i am foobar",
        }
    )
}

#[test]
fn handles_incorrect_sd_element() {
    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[incorrect x]"#
    );

    let should = Message {
        facility: Some(SyslogFacility::LOG_USER),
        severity: Some(SyslogSeverity::SEV_NOTICE),
        timestamp: Some(
            date(2019, 2, 13)
                .at(19, 48, 34, 0)
                .to_zoned_datetime(TimeZone::UTC)
                .unwrap(),
        ),
        hostname: Some("74794bfb6795"),
        appname: Some("root"),
        procid: Some(ProcId::PID(8449)),
        msgid: None,
        protocol: Protocol::RFC5424(1),
        structured_data: vec![],
        msg: "qwerty",
    };

    assert_eq!(parse_message(&msg, Variant::Either), should);

    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[incorrect x=]"#
    );

    assert_eq!(parse_message(&msg, Variant::Either), should);
}

#[test]
fn handles_empty_sd_element() {
    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[empty]"#
    );

    assert_eq!(
        parse_message(&msg, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(19, 48, 34, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8449)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![StructuredElement {
                id: "empty",
                params: vec![]
            }],
            msg: "qwerty",
        }
    );

    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[non_empty x="1"][empty]"#
    );

    assert_eq!(
        parse_message(&msg, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(19, 48, 34, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8449)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![
                StructuredElement {
                    id: "non_empty",
                    params: vec![("x", "1")]
                },
                StructuredElement {
                    id: "empty",
                    params: vec![]
                },
            ],
            msg: "qwerty",
        }
    );

    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[empty][non_empty x="1"]"#
    );

    assert_eq!(
        parse_message(&msg, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(19, 48, 34, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8449)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![
                StructuredElement {
                    id: "empty",
                    params: vec![]
                },
                StructuredElement {
                    id: "non_empty",
                    params: vec![("x", "1")]
                },
            ],
            msg: "qwerty",
        }
    );

    let msg = format!(
        r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - {} qwerty"#,
        r#"[empty not_really="testing the test"]"#
    );

    assert_eq!(
        parse_message(&msg, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(19, 48, 34, 0)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8449)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![StructuredElement {
                id: "empty",
                params: vec![("not_really", "testing the test")]
            },],
            msg: "qwerty",
        }
    );
}

#[test]
fn handles_weird_whitespace() {
    // this should also match rsyslog omfwd with template=RSYSLOG_SyslogProtocol23Format
    let raw = r#"
            <13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - [meta sequenceId="1"] i am foobar
            "#;
    let cleaned = r#"<13>1 2019-02-13T19:48:34+00:00 74794bfb6795 root 8449 - [meta sequenceId="1"] i am foobar"#;

    assert_eq!(
        parse_message(raw, Variant::Either),
        parse_message(cleaned, Variant::Either)
    );
}

#[test]
fn syslog_ng_default_network() {
    let raw = r#"<13>Feb 13 20:07:26 74794bfb6795 root[8539]: i am foobar"#;

    assert_eq!(
        parse_message_with_year(raw, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2020, 2, 13)
                    .at(20, 7, 26, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8539)),
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "i am foobar",
        }
    );
}

#[test]
fn rsyslog_omfwd_tcp_default() {
    let raw = r#"<190>Feb 13 21:31:56 74794bfb6795 liblogging-stdlog:  [origin software="rsyslogd" swVersion="8.24.0" x-pid="8979" x-info="http://www.rsyslog.com"] start"#;

    assert_eq!(
        parse_message_with_year(raw, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL7),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2020, 2, 13)
                    .at(21, 31, 56, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("liblogging-stdlog"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![StructuredElement {
                id: "origin",
                params: vec![
                    ("software", "rsyslogd"),
                    ("swVersion", "8.24.0"),
                    ("x-pid", "8979"),
                    ("x-info", "http://www.rsyslog.com")
                ]
            }],
            msg: "start",
        }
    );
}

#[test]
fn rsyslog_omfwd_tcp_forward_format() {
    let raw = r#"<190>2019-02-13T21:53:30.605850+00:00 74794bfb6795 liblogging-stdlog:  [origin software="rsyslogd" swVersion="8.24.0" x-pid="9043" x-info="http://www.rsyslog.com"] start"#;

    assert_eq!(
        parse_message_with_year(raw, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL7),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: Some(
                date(2019, 2, 13)
                    .at(21, 53, 30, 605_850_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("liblogging-stdlog"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![StructuredElement {
                id: "origin",
                params: vec![
                    ("software", "rsyslogd"),
                    ("swVersion", "8.24.0"),
                    ("x-pid", "9043"),
                    ("x-info", "http://www.rsyslog.com")
                ]
            }],
            msg: "start",
        }
    );
}

#[test]
fn logical_system_juniper_routers() {
    let raw = r#"<28>1 2020-05-22T14:59:09.250-03:00 OX-XXX-MX204 OX-XXX-CONTEUDO:rpd 6589 - - bgp_listen_accept: %DAEMON-4: Connection attempt from unconfigured neighbor: 2001:XXX::219:166+57284"#;

    assert_eq!(
        parse_message_with_year(raw, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_DAEMON),
            severity: Some(SyslogSeverity::SEV_WARNING),
            timestamp: Some(
                date(2020, 5, 22)
                    .at(14, 59, 9, 250_000_000)
                    .to_zoned_datetime(TimeZone::fixed(tz::offset(-3)))
                    .unwrap()
            ),
            hostname: Some("OX-XXX-MX204"),
            appname: Some("OX-XXX-CONTEUDO:rpd"),
            procid: Some(ProcId::PID(6589)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "bgp_listen_accept: %DAEMON-4: Connection attempt from unconfigured neighbor: 2001:XXX::219:166+57284",
        }
    );
}

#[test]
fn parse_missing_pri() {
    let msg = "Dec 28 16:49:07 plertrood-thinkpad-x220 nginx: 127.0.0.1 - - [28/Dec/2019:16:49:07 +0000] \"GET / HTTP/1.1\" 304 0 \"-\" \"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:71.0) Gecko/20100101 Firefox/71.0\"";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: None,
            severity: None,
            timestamp: Some(
                date(2019, 12, 28)
                    .at(16, 49, 7, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("plertrood-thinkpad-x220"),
            appname: Some("nginx"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "127.0.0.1 - - [28/Dec/2019:16:49:07 +0000] \"GET / HTTP/1.1\" 304 0 \"-\" \"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:71.0) Gecko/20100101 Firefox/71.0\"",
        }
    );
}

#[test]
fn parse_missing_pri_5424() {
    let raw = r#"1 2020-05-22T14:59:09.250-03:00 OX-XXX-MX204 OX-XXX-CONTEUDO:rpd 6589 - - bgp_listen_accept: %DAEMON-4: Connection attempt from unconfigured neighbor: 2001:XXX::219:166+57284"#;

    assert_eq!(
        parse_message_with_year(raw, with_year, Variant::Either),
        Message {
            facility: None,
            severity: None,
            timestamp: Some(
                date(2020, 5, 22)
                    .at(14, 59, 9, 250_000_000)
                    .to_zoned_datetime(TimeZone::fixed(tz::offset(-3)))
                    .unwrap()
            ),
            hostname: Some("OX-XXX-MX204"),
            appname: Some("OX-XXX-CONTEUDO:rpd"),
            procid: Some(ProcId::PID(6589)),
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "bgp_listen_accept: %DAEMON-4: Connection attempt from unconfigured neighbor: 2001:XXX::219:166+57284",
        }
    );
}

#[test]
fn parse_exact_error() {
    let raw = r#"I am an invalid syslog message, but I do like cheese"#;

    assert_eq!(
        parse_message_with_year_exact(raw, with_year, Variant::Either),
        Err("unable to parse input as valid syslog message".to_string())
    );
}

#[test]
fn parse_exact_with_tz() {
    let raw = r#"<13>Feb 13 20:07:26 74794bfb6795 root[8539]: i am foobar"#;
    let tz = TimeZone::fixed(tz::offset(5));
    assert_eq!(
        parse_message_with_year_exact_tz(raw, with_year, Some(tz.clone()), Variant::Either)
            .unwrap(),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(date(2020, 2, 13).at(20, 7, 26, 0).to_zoned_datetime(tz).unwrap()),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8539)),
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "i am foobar",
        }
    );
}

#[test]
fn parse_invalid_date() {
    fn non_leapyear((_month, _date, _hour, _min, _sec): IncompleteDate) -> i16 {
        2019
    }

    let raw = r#"<134> Feb 29 14:07:19 myhostname sshd - - - this is my message"#;
    assert!(parse_message_with_year_exact(raw, non_leapyear, Variant::Either).is_err());
}

#[test]
fn parse_vrl() {
    let msg = "<13>Feb 13 20:07:26 74794bfb6795 root[8539]:syslog message";

    assert_eq!(
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_NOTICE),
            timestamp: Some(
                date(2020, 2, 13)
                    .at(20, 7, 26, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("74794bfb6795"),
            appname: Some("root"),
            procid: Some(ProcId::PID(8539)),
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "syslog message",
        },
        parse_message_with_year(msg, with_year, Variant::Either)
    )
}

#[test]
fn parse_ipv4_hostname() {
    let msg = "<34>1 2003-10-11T22:14:15.003Z 42.52.1.1 su - ID47 - bananas and peas";
    assert_eq!(
        Message {
            facility: Some(SyslogFacility::LOG_AUTH),
            severity: Some(SyslogSeverity::SEV_CRIT),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("42.52.1.1"),
            appname: Some("su"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "bananas and peas",
        },
        parse_message(msg, Variant::RFC5424)
    )
}

#[test]
fn parse_ipv6_hostname() {
    let msg = "<34>1 2003-10-11T22:14:15.003Z ::FFFF:129.144.52.38 su - ID47 - bananas and peas";
    assert_eq!(
        Message {
            facility: Some(SyslogFacility::LOG_AUTH),
            severity: Some(SyslogSeverity::SEV_CRIT),
            timestamp: Some(
                date(2003, 10, 11)
                    .at(22, 14, 15, 3_000_000)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
            ),
            hostname: Some("::FFFF:129.144.52.38"),
            appname: Some("su"),
            procid: None,
            msgid: Some("ID47"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "bananas and peas",
        },
        parse_message(msg, Variant::RFC5424)
    )
}

#[test]
fn parse_3164_ubnt_iptables() {
    // Can 3164 parse ok when there is something looking similar to structured data - but not quite.
    let msg = "<4>Jan 26 05:59:54 ubnt kernel: [WAN_LOCAL-default-D]IN=eth0 OUT= MAC=b4:fb:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:08:00 SRC=135.148.25.121 DST=xxx.xxx.xxx.xxx LEN=60 TOS=0x00 PREC=0x00 TTL=46 ID=59401 DF PROTO=TCP SPT=46146 DPT=4433 WINDOW=5840 RES=0x00 SYN URGP=0";

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_KERN),
            severity: Some(SyslogSeverity::SEV_WARNING),
            timestamp: Some(
                date(2020, 1, 26)
                    .at(5, 59, 54, 0)
                    .to_zoned_datetime(TimeZone::system())
                    .unwrap()
            ),
            hostname: Some("ubnt"),
            appname: Some("kernel"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC3164,
            structured_data: vec![],
            msg: "[WAN_LOCAL-default-D]IN=eth0 OUT= MAC=b4:fb:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:08:00 SRC=135.148.25.121 DST=xxx.xxx.xxx.xxx LEN=60 TOS=0x00 PREC=0x00 TTL=46 ID=59401 DF PROTO=TCP SPT=46146 DPT=4433 WINDOW=5840 RES=0x00 SYN URGP=0",
        }
    );
}

#[test]
fn parse_5424_f5_logs() {
    let msg = r#"<131>1 2025-05-09T09:56:18.906539+02:00 Host-Name.network.example appname 1234 01230456:1: [F5@1234 hostname="Host-Name.network.example" errdefs_msgno="01230456:1:"] RST sent from 192.0.2.1:443 to 192.0.2.2:1176, [0xdeadbef:1010] RST from BIG-IP internal Linux host"#;

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_LOCAL0),
            severity: Some(SyslogSeverity::SEV_ERR),
            timestamp: Some(
                date(2025, 5, 9)
                    .at(9, 56, 18, 906_539_000)
                    .to_zoned_datetime(TimeZone::fixed(tz::offset(2)))
                    .unwrap()
            ),
            hostname: Some("Host-Name.network.example"),
            appname: Some("appname"),
            procid: Some(ProcId::PID(1234)),
            msgid: Some("01230456:1:"),
            protocol: Protocol::RFC5424(1),
            structured_data: vec![StructuredElement {
                id: "F5@1234",
                params: vec![
                    ("hostname", "Host-Name.network.example"),
                    ("errdefs_msgno", "01230456:1:"),
                ]
            }],
            msg: "RST sent from 192.0.2.1:443 to 192.0.2.2:1176, [0xdeadbef:1010] RST from BIG-IP internal Linux host",
        }
    );
}

#[test]
fn parse_5424_no_timestamp() {
    let msg = r#"<14>1 - 10.0.4.87 Serial-Debugger - - - Serializer started!"#;

    assert_eq!(
        parse_message_with_year(msg, with_year, Variant::Either),
        Message {
            facility: Some(SyslogFacility::LOG_USER),
            severity: Some(SyslogSeverity::SEV_INFO),
            timestamp: None,
            hostname: Some("10.0.4.87"),
            appname: Some("Serial-Debugger"),
            procid: None,
            msgid: None,
            protocol: Protocol::RFC5424(1),
            structured_data: vec![],
            msg: "Serializer started!",
        }
    );
}

#[test]
fn display_roundtrip_non_rfc3339_offsets() {
    for offset in [
        tz::offset(25),
        tz::Offset::from_seconds(3601).unwrap(),
    ] {
        let tz = TimeZone::fixed(offset);
        let raw = "<13>Feb 13 20:07:26 74794bfb6795 root[8539]: i am foobar";
        let parsed =
            parse_message_with_year_exact_tz(raw, with_year, Some(tz), Variant::RFC3164).unwrap();
        let formatted = parsed.to_string();
        let reparsed = parse_message(&formatted, Variant::Either);
        assert_eq!(reparsed.timestamp, parsed.timestamp);
    }
}

#[test]
fn display_roundtrip_year_zero_non_rfc3339_offset() {
    for (raw, offset, expected_ts) in [
        (
            "<13>Jan 1 00:00:00 host app: msg",
            tz::Offset::from_seconds(1).unwrap(),
            "0000-01-01T00:00:59+00:01",
        ),
        (
            "<13>Jan 1 00:00:01 host app: msg",
            tz::Offset::from_seconds(23 * 3600 + 59 * 60 + 1).unwrap(),
            "0000-01-01T00:00:00+23:59",
        ),
        (
            "<13>Jan 1 01:00:00 host app: msg",
            tz::offset(24),
            "0000-01-01T00:00:00+23:00",
        ),
    ] {
        let tz = TimeZone::fixed(offset);
        let parsed =
            parse_message_with_year_exact_tz(raw, |_| 0, Some(tz), Variant::RFC3164).unwrap();
        let formatted = parsed.to_string();
        assert!(
            formatted.contains(expected_ts),
            "expected {} in {}",
            expected_ts,
            formatted
        );
        let reparsed = parse_message(&formatted, Variant::Either);
        assert_eq!(reparsed.timestamp, parsed.timestamp);
        assert_eq!(reparsed.msg, parsed.msg);
    }
}
