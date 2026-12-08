# Changelog

## [Unreleased]

## [0.24.0] 2026-12-08
### Breaking Changes
- Migrated from `chrono` to `jiff`:
  - `Message::timestamp` is now `Option<jiff::ZonedDateTime>` instead of `Option<chrono::DateTime<chrono::FixedOffset>>`.
  - `parse_message_with_year_tz` and `parse_message_with_year_exact_tz` no longer take a generic `Tz: chrono::TimeZone + Copy` type parameter; `tz` is now `Option<jiff::tz::TimeZone>`.
  - `IncompleteDate` is now `(i8, i8, i8, i8, i8)` instead of `(u32, u32, u32, u32, u32)`.
  - `get_year` callbacks in `parse_message_with_year*` functions now return `i16` instead of `i32`.
  - Explicit-year RFC 3164 timestamps (`MMM DD YYYY HH:MM:SS`) with a supplied `tz` are now interpreted as local time in `tz` (previously they were treated as UTC).
  - RFC 3164 timestamps in DST gaps now use `jiff` compatible disambiguation (shifting forward across the gap), instead of failing to parse (yearless) or falling back to UTC (explicit-year with `tz = None`).
  - RFC 3339 leap-second timestamps (`:60`) are clamped to `:59`, because `jiff` does not represent leap seconds.
  - RFC 3339 timestamps exceeding `jiff::Timestamp::MAX` (such as `9999-12-31T23:59:59Z`) or using a Unicode minus (`−`) instead of ASCII `-` in the UTC offset are no longer accepted.
- Minimum supported Rust version (MSRV) is now `1.85` (required by `jiff`).

## [0.23.0] 2025-08-13
### Fixed
- Timestamps are Nullable. Null timestamps use the `-` NULLVALUE character.

## [0.22.0] 2025-06-16
### Fixed
- `:` at the end of msgid can now be parsed successfully, F5 logs can be parsed now.
- 3164 messages with invalid structured data segments will parse successfully. The structured data segment is considered part of the message.
