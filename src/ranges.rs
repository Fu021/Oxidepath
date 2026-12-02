use std::{fmt, io, ops::RangeInclusive};

#[derive(Clone, Default)]
pub(crate) struct U16Ranges(Vec<RangeInclusive<u16>>);

impl U16Ranges {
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
                (0, 0)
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

    pub fn contains(&self, value: u16) -> bool {
        self.0.iter().any(|range| range.contains(&value))
    }

    pub fn values(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().cloned().flatten()
    }
}

impl fmt::Display for U16Ranges {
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

fn parse_bound(bound: &str) -> io::Result<u16> {
    let bound = bound.trim_matches(['[', ']', ' ']);
    if bound.starts_with('+') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid range"));
    }
    bound
        .parse::<u64>()
        .map(|value| value as u16)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}
