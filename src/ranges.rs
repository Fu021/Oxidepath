use std::{fmt, io, ops::RangeInclusive};

/// An integer accepted by mihomo's unsigned range lists, which parse each
/// bound as a 64-bit value and then convert it to the target width.
pub(crate) trait Bound: Copy + Ord + fmt::Display {
    fn truncate(value: u64) -> Self;
}

impl Bound for u16 {
    fn truncate(value: u64) -> Self {
        value as u16
    }
}

impl Bound for u8 {
    fn truncate(value: u64) -> Self {
        value as u8
    }
}

impl Bound for u32 {
    fn truncate(value: u64) -> Self {
        value as u32
    }
}

#[derive(Clone)]
pub(crate) struct Ranges<T>(Vec<RangeInclusive<T>>);

pub(crate) type U16Ranges = Ranges<u16>;
pub(crate) type U32Ranges = Ranges<u32>;
pub(crate) type U8Ranges = Ranges<u8>;

impl<T> Default for Ranges<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Bound> Ranges<T> {
    pub fn parse(input: &str) -> io::Result<Self> {
        let input = input.trim();
        if input.is_empty() || input == "*" {
            return Ok(Self::default());
        }
        let mut ranges = Vec::new();
        for (index, segment) in input.split(['/', ',']).enumerate() {
            if index >= 28 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "too many ranges",
                ));
            }
            if segment.is_empty() {
                continue;
            }
            let segment = segment.trim();
            let (start, end) = if segment.is_empty() {
                (T::truncate(0), T::truncate(0))
            } else if let Some((start, end)) = segment.split_once('-') {
                (parse_bound(start)?, parse_bound(end)?)
            } else {
                let value = parse_bound(segment)?;
                (value, value)
            };
            ranges.push(start.min(end)..=start.max(end));
        }
        Ok(Self(ranges))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, value: T) -> bool {
        self.0.iter().any(|range| range.contains(&value))
    }

    pub fn exceeds(&self, limit: T) -> bool {
        self.0.iter().any(|range| *range.end() > limit)
    }
}

impl U16Ranges {
    pub fn values(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().cloned().flatten()
    }
}

impl<T: Bound> fmt::Display for Ranges<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return formatter.write_str("*");
        }
        for (index, range) in self.0.iter().enumerate() {
            if index != 0 {
                formatter.write_str("/")?;
            }
            write!(formatter, "{}", range.start())?;
            if range.start() != range.end() {
                write!(formatter, "-{}", range.end())?;
            }
        }
        Ok(())
    }
}

fn parse_bound<T: Bound>(bound: &str) -> io::Result<T> {
    let bound = bound.trim_matches(['[', ']', ' ']);
    if bound.starts_with('+') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid range"));
    }
    bound
        .parse::<u64>()
        .map(T::truncate)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}
