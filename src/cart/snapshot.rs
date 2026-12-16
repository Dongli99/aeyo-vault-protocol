//! §5.4: what a snapshot part carries besides its operations (which part of how many) and, on the last part, the
//! coverage: which batches the snapshot's state already holds. Writing and reading apply one set of checks.

use crate::{Error, cart::cursor::Cursor};
use std::collections::BTreeSet;

/// Applied batch numbers `first` to `last`, with `1 ≤ first ≤ last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub first: u64,
    pub last: u64,
}

/// §5.4: a set of batch numbers as a lane's ranges: ascending, neither overlapping nor touching, so one set has one list.
/// The numbers may come in any order and more than once; 0 is no batch number, and is left out.
pub fn ranges(numbers: impl IntoIterator<Item = u64>) -> Vec<Range> {
    merged(&numbers.into_iter().map(|n| Range { first: n, last: n }).collect::<Vec<_>>())
}

/// §5.4: the same for ranges a reader holds, applied numbers (each a range of one) and a coverage's ranges together, in
/// any order and overlapping or touching. **Ranges stay ranges:** no number is counted out, so a range as wide as `u64`
/// costs what a range of one does, and arithmetic on `last` saturates. A range that starts at 0 or ends before it starts
/// is left out.
pub fn merged(held: &[Range]) -> Vec<Range> {
    let mut spans: Vec<Range> = held.iter().copied().filter(|r| r.first >= 1 && r.first <= r.last).collect();
    spans.sort_by_key(|r| r.first);
    let mut out: Vec<Range> = vec![];
    for r in spans {
        match out.last_mut() {
            Some(o) if r.first <= o.last.saturating_add(1) => o.last = o.last.max(r.last),
            _ => out.push(r),
        }
    }
    out
}

/// §5.3, §5.4: **the holes of a lane,** the numbers from 1 up to the highest it holds that it does not hold, as ranges,
/// ascending. `held` is everything a reader holds of the lane, in any order and overlapping or not: the numbers it has
/// applied (each a range of one) and a snapshot's coverage. A number above the highest held is no hole: nothing names it
/// yet. A gap is filled by a lookup of a hole's numbers (§9.3); a covered number is never missing (§8).
pub fn holes(held: &[Range]) -> Vec<Range> {
    let mut spans: Vec<Range> = held.iter().copied().filter(|r| r.first >= 1 && r.first <= r.last).collect();
    spans.sort_by_key(|r| r.first);
    let (mut out, mut next) = (vec![], 1u64);
    for r in spans {
        if r.first > next {
            out.push(Range { first: next, last: r.first - 1 });
        }
        next = next.max(r.last.saturating_add(1));
    }
    out
}

/// One lane's record: who wrote it, its tip batch's hash, and the ranges of numbers applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneCoverage {
    pub membership_id: [u8; 16],
    pub lane: [u8; 16],
    /// The batch hash of the tip.
    pub tip: [u8; 32],
    /// At least one, ascending, neither overlapping nor touching.
    pub ranges: Vec<Range>,
}

/// The lanes the snapshot holds, strictly ascending by `(membership id, lane)`, each lane once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub lanes: Vec<LaneCoverage>,
}

impl Coverage {
    /// §5.4's order rules, which a writer and a reader both apply.
    fn check(&self) -> Result<(), Error> {
        for lane in &self.lanes {
            if lane.ranges.is_empty() {
                return Err(Error::CoverageNoRange);
            }
            if lane.ranges.iter().any(|r| r.first == 0 || r.first > r.last) {
                return Err(Error::CoverageRangeInvalid);
            }
            if lane.ranges.windows(2).any(|w| w[1].first <= w[0].last.saturating_add(1)) {
                return Err(Error::CoverageRangeOrder);
            }
        }
        if self.lanes.windows(2).any(|w| (w[0].membership_id, w[0].lane) >= (w[1].membership_id, w[1].lane)) {
            return Err(Error::CoverageRecordOrder);
        }
        // A lane belongs to one membership (§5.1), so it is listed once.
        let mut lanes = BTreeSet::new();
        if !self.lanes.iter().all(|l| lanes.insert(l.lane)) {
            return Err(Error::CoverageLaneRepeated);
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let count = u32::try_from(self.lanes.len()).map_err(|_| Error::CoverageTooLarge)?;
        out.extend_from_slice(&count.to_be_bytes());
        for lane in &self.lanes {
            out.extend_from_slice(&lane.membership_id);
            out.extend_from_slice(&lane.lane);
            out.extend_from_slice(&lane.tip);
            let k = u16::try_from(lane.ranges.len()).map_err(|_| Error::CoverageTooLarge)?;
            out.extend_from_slice(&k.to_be_bytes());
            for r in &lane.ranges {
                out.extend_from_slice(&r.first.to_be_bytes());
                out.extend_from_slice(&r.last.to_be_bytes());
            }
        }
        Ok(())
    }

    /// §5.4's layout of a coverage alone, checked as a sealer checks it: what a device keeps beside a snapshot part it has
    /// yet to seal, so a seal after a restart signs the same coverage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut out = vec![];
        self.encode(&mut out)?;
        Ok(out)
    }

    /// The same bytes read back, with every §5.4 rule a reader checks, and no byte left over.
    pub fn from_bytes(bytes: &[u8]) -> Result<Coverage, Error> {
        let mut c = Cursor::new(bytes, Error::EnvelopeFieldsOverrun);
        let coverage = Coverage::read(&mut c)?;
        coverage.check()?;
        if !c.rest.is_empty() {
            return Err(Error::EnvelopeFieldsOverrun);
        }
        Ok(coverage)
    }

    fn read(c: &mut Cursor) -> Result<Coverage, Error> {
        let count = c.u32()?;
        // Nothing is reserved for a count: each record takes bytes, so a count the plaintext cannot hold fails at the
        // first record that is missing.
        let lanes = (0..count)
            .map(|_| {
                let (membership_id, lane, tip) = (c.array()?, c.array()?, c.array()?);
                let ranges = (0..c.u16()?)
                    .map(|_| Ok(Range { first: c.u64()?, last: c.u64()? }))
                    .collect::<Result<_, Error>>()?;
                Ok(LaneCoverage { membership_id, lane, tip, ranges })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Coverage { lanes })
    }
}

/// A snapshot part's place: `part` from 1 to `parts`, with the coverage on the last part and on no other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub part: u16,
    pub parts: u16,
    pub coverage: Option<Coverage>,
}

impl Snapshot {
    fn check_part(part: u16, parts: u16) -> Result<(), Error> {
        if part == 0 || part > parts {
            return Err(Error::SnapshotPartNumber);
        }
        Ok(())
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        Snapshot::check_part(self.part, self.parts)?;
        if self.coverage.is_some() != (self.part == self.parts) {
            return Err(Error::SnapshotCoveragePlace);
        }
        out.extend_from_slice(&self.part.to_be_bytes());
        out.extend_from_slice(&self.parts.to_be_bytes());
        if let Some(coverage) = &self.coverage {
            coverage.check()?;
            coverage.encode(out)?;
        }
        Ok(())
    }

    pub(crate) fn read(c: &mut Cursor) -> Result<Snapshot, Error> {
        let (part, parts) = (c.u16()?, c.u16()?);
        Snapshot::check_part(part, parts)?;
        let coverage = if part == parts {
            let coverage = Coverage::read(c)?;
            coverage.check()?;
            Some(coverage)
        } else {
            None
        };
        Ok(Snapshot { part, parts, coverage })
    }
}
