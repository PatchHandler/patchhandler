use super::Result;
const DAY: u64 = 86_400;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revision {
    day: u64,
    update: u64,
}
impl Revision {
    pub(super) fn from_manifest(issued: u64, sequence: u64, update: Option<u64>) -> Result<Self> {
        let day = issued / DAY;
        // All legacy publications were issued on 2026-12-19 UTC.
        let update = match update {
            Some(n) if n > 0 && n <= sequence => n,
            None if day == 1797711475 / DAY && sequence > 0 => sequence,
            _ => return Err("invalid daily publication number".into()),
        };
        if day >= 2_932_897 {
            return Err("publication year exceeds 9999".into());
        }
        Ok(Self { day, update })
    }
    pub fn next_update(self, issued: u64) -> Result<u64> {
        match (issued / DAY).cmp(&self.day) {
            std::cmp::Ordering::Less => Err("publication date moved backwards".into()),
            std::cmp::Ordering::Greater => Ok(1),
            std::cmp::Ordering::Equal => self
                .update
                .checked_add(1)
                .ok_or_else(|| "publication count overflow".into()),
        }
    }
}
impl std::fmt::Display for Revision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut days = self.day;
        let mut year = 1970u64;
        let leap = loop {
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            let length = 365 + u64::from(leap);
            if days < length {
                break leap;
            }
            days -= length;
            year += 1;
        };
        for (i, n) in [
            31,
            28 + u64::from(leap),
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ]
        .into_iter()
        .enumerate()
        {
            if days < n {
                return write!(f, "{year:04}.{:02}.{:02}.{}", i + 1, days + 1, self.update);
            }
            days -= n;
        }
        unreachable!()
    }
}
#[test]
fn revision_rollover() -> Result<()> {
    let r = Revision::from_manifest(1797711475, 7, None)?;
    assert_eq!(r.to_string(), "2026.12.19.7");
    assert_eq!(r.next_update(1797711476)?, 8);
    let midnight = (r.day + 1) * DAY;
    assert_eq!(r.next_update(midnight - 1)?, 8);
    assert_eq!(r.next_update(midnight)?, 1);
    assert_eq!(
        Revision::from_manifest(midnight, 8, Some(1))?.to_string(),
        "2026.12.20.1"
    );
    assert!(r.next_update(0).is_err());
    for n in [None, Some(0), Some(9)] {
        assert!(Revision::from_manifest(midnight, 8, n).is_err());
    }
    assert_eq!(
        Revision::from_manifest(1709164800, 99, Some(2))?.to_string(),
        "2024.02.29.2"
    );
    Ok(())
}
