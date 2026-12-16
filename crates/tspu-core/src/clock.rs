//! Wall-clock time of the modelled box: the local time and weekday that
//! rule hours are checked against.

use serde::Deserialize;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

const DAY_SECS: i64 = 86_400;

/// Offset of the box's local time from UTC, written `+07:00`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct UtcOffset {
    minutes: i32,
}

impl UtcOffset {
    /// Moscow time, the default.
    pub const MOSCOW: Self = Self { minutes: 180 };
}

impl Default for UtcOffset {
    fn default() -> Self {
        Self::MOSCOW
    }
}

impl FromStr for UtcOffset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("`{s}` is not a UTC offset like +03:00");
        let (sign, rest) = match s.as_bytes().first() {
            Some(b'+') => (1, &s[1..]),
            Some(b'-') => (-1, &s[1..]),
            _ => return Err(err()),
        };
        let minutes = clock_minutes(rest).filter(|m| *m <= 14 * 60).ok_or_else(err)?;
        Ok(Self { minutes: sign * i32::from(minutes) })
    }
}

impl TryFrom<String> for UtcOffset {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl fmt::Display for UtcOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.minutes < 0 { '-' } else { '+' };
        let m = self.minutes.unsigned_abs();
        write!(f, "{sign}{:02}:{:02}", m / 60, m % 60)
    }
}

/// Day of the week.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(missing_docs)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    const ALL: [Self; 7] = [Self::Mon, Self::Tue, Self::Wed, Self::Thu, Self::Fri, Self::Sat, Self::Sun];

    fn before(self) -> Self {
        Self::ALL[(self as usize + 6) % 7]
    }
}

impl FromStr for Weekday {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|d| format!("{d:?}").eq_ignore_ascii_case(s))
            .ok_or_else(|| format!("`{s}` is not a weekday like mon"))
    }
}

/// A local time of day and weekday.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    /// Minutes since local midnight.
    pub minute: u16,
    /// Local weekday.
    pub weekday: Weekday,
}

impl LocalTime {
    /// The local time at `unix` seconds since the epoch.
    pub fn at(unix: Duration, offset: UtcOffset) -> Self {
        let secs = i64::try_from(unix.as_secs()).unwrap_or(i64::MAX) + i64::from(offset.minutes) * 60;
        let day = secs.div_euclid(DAY_SECS);
        // 1 January 1970 was a Thursday.
        let weekday = Weekday::ALL[usize::try_from((day + 3).rem_euclid(7)).unwrap_or(0)];
        let minute = u16::try_from(secs.rem_euclid(DAY_SECS) / 60).unwrap_or(0);
        Self { minute, weekday }
    }
}

impl fmt::Display for LocalTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} {:02}:{:02}", self.weekday, self.minute / 60, self.minute % 60)
    }
}

/// Hours of the day, written `08:00-23:00`; a window that ends before it
/// starts runs past midnight (`22:00-06:00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Window {
    start: u16,
    end: u16,
}

impl Window {
    /// Whether the window covers `t`. With `days`, the window must have
    /// started on one of them: 01:00 on Saturday is inside a Friday
    /// `22:00-06:00` window.
    pub fn covers(self, t: LocalTime, days: &[Weekday]) -> bool {
        let started_on = |d: Weekday| days.is_empty() || days.contains(&d);
        if self.start < self.end {
            (self.start..self.end).contains(&t.minute) && started_on(t.weekday)
        } else if t.minute >= self.start {
            started_on(t.weekday)
        } else {
            t.minute < self.end && started_on(t.weekday.before())
        }
    }
}

impl fmt::Display for Window {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hm = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
        write!(f, "{}-{}", hm(self.start), hm(self.end))
    }
}

impl FromStr for Window {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("`{s}` is not an hours window like 08:00-23:00");
        let (a, b) = s.split_once('-').ok_or_else(err)?;
        let start = clock_minutes(a.trim()).filter(|m| *m < 24 * 60).ok_or_else(err)?;
        let end = clock_minutes(b.trim()).ok_or_else(err)?;
        if start == end % (24 * 60) {
            return Err(format!("`{s}` is empty or the whole day; leave `active` out instead"));
        }
        Ok(Self { start, end })
    }
}

impl TryFrom<String> for Window {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

/// A start time for a run, written `23:58` or `sat 23:58`: the run pretends
/// that the box's local clock showed this when it began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartTime {
    weekday: Option<Weekday>,
    minute: u16,
}

impl StartTime {
    /// Unix time of this start in the local week that contains `around`.
    pub fn unix(self, around: Duration, offset: UtcOffset) -> Duration {
        let now = LocalTime::at(around, offset);
        let shift_days = self.weekday.map_or(0, |d| i64::from(d as u8) - i64::from(now.weekday as u8));
        let around = i64::try_from(around.as_secs()).unwrap_or(i64::MAX);
        let midnight = around - i64::from(now.minute) * 60 - around.rem_euclid(60);
        let secs = midnight + shift_days * DAY_SECS + i64::from(self.minute) * 60;
        Duration::from_secs(u64::try_from(secs).unwrap_or(0))
    }
}

impl FromStr for StartTime {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (weekday, time) = match s.trim().split_once(' ') {
            Some((d, t)) => (Some(d.parse()?), t.trim()),
            None => (None, s.trim()),
        };
        let minute = clock_minutes(time)
            .filter(|m| *m < 24 * 60)
            .ok_or_else(|| format!("`{s}` is not a time like 23:58 or sat 23:58"))?;
        Ok(Self { weekday, minute })
    }
}

/// Minutes of `HH:MM`, up to 24:00.
fn clock_minutes(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (m < 60 && h * 60 + m <= 24 * 60 && h <= 24).then_some(h * 60 + m)
}
