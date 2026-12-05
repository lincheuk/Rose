//! Sets of UDP ports, as a client with port hopping and a server that listens on
//! several ports are configured with: `443,20000-20063`.

use std::fmt;

/// A set of UDP ports: sorted, disjoint, non-empty ranges; never port 0, never empty.
#[derive(Clone, PartialEq, Eq)]
pub struct PortSet {
    /// Inclusive ranges, sorted, neither overlapping nor adjacent.
    ranges: Vec<(u16, u16)>,
    len: u32,
    /// The port that was listed first.
    first: u16,
}

impl PortSet {
    /// Parses a comma-separated list of ports and `a-b` ranges. Overlapping and adjacent
    /// entries are merged.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut ranges = Vec::new();
        let mut first = None;
        for item in text.split(',') {
            let item = item.trim();
            let port = |text: &str| -> Result<u16, String> {
                match text.trim().parse::<u16>() {
                    Ok(0) | Err(_) => Err(format!("{item}: expected a port between 1 and 65535")),
                    Ok(port) => Ok(port),
                }
            };
            let (low, high) = match item.split_once('-') {
                Some((low, high)) => (port(low)?, port(high)?),
                None => {
                    let port = port(item)?;
                    (port, port)
                }
            };
            if low > high {
                return Err(format!("{item}: the range ends before it starts"));
            }
            first.get_or_insert(low);
            ranges.push((low, high));
        }
        // `split` yields at least one item, and every item sets `first` or fails.
        let first = first.ok_or_else(|| "expected a port".to_owned())?;
        Ok(Self::from_ranges(ranges, first))
    }

    /// The set of one port. Port 0 is not a port; it is taken as port 1.
    pub fn single(port: u16) -> Self {
        let port = port.max(1);
        Self::from_ranges(vec![(port, port)], port)
    }

    fn from_ranges(mut ranges: Vec<(u16, u16)>, first: u16) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            match merged.last_mut() {
                Some(last) if u32::from(low) <= u32::from(last.1) + 1 => last.1 = last.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        let len = merged
            .iter()
            .map(|(low, high)| u32::from(*high) - u32::from(*low) + 1)
            .sum();
        Self {
            ranges: merged,
            len,
            first,
        }
    }

    /// This set and `other` together; the first port stays this set's.
    pub fn union(&self, other: &Self) -> Self {
        let mut ranges = self.ranges.clone();
        ranges.extend_from_slice(&other.ranges);
        Self::from_ranges(ranges, self.first)
    }

    /// The port that was listed first: the one a set is named by.
    pub fn first(&self) -> u16 {
        self.first
    }

    /// Whether `port` is in the set.
    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .binary_search_by(|(low, high)| {
                if port < *low {
                    std::cmp::Ordering::Greater
                } else if port > *high {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// The number of ports.
    #[allow(clippy::len_without_is_empty)] // a set is never empty
    pub fn len(&self) -> u32 {
        self.len
    }

    /// The port at `index` in ascending order, `index` taken modulo [`PortSet::len`].
    pub fn nth(&self, index: u32) -> u16 {
        let mut index = index % self.len;
        for (low, high) in &self.ranges {
            let size = u32::from(*high) - u32::from(*low) + 1;
            if index < size {
                return (u32::from(*low) + index) as u16;
            }
            index -= size;
        }
        // Not reached: `index` is below the sum of the sizes.
        self.first
    }

    /// Every port, in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|(low, high)| *low..=*high)
    }
}

impl fmt::Display for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (low, high)) in self.ranges.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            if low == high {
                write!(f, "{low}")?;
            } else {
                write!(f, "{low}-{high}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PortSet({self})")
    }
}

#[cfg(test)]
#[path = "../tests/unit/ports.rs"]
mod tests;
