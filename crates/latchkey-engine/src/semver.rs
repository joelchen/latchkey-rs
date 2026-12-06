//! Semver validation, canonicalization, and comparison matching `golang.org/x/mod/semver`.

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: String,
}

impl Semver {
    /// Parses a version string (with or without leading `v`, and allowing `v1` or `v1.2` as `golang.org/x/mod/semver` does).
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() {
            return None;
        }
        let s = raw.strip_prefix('v').unwrap_or(raw);
        if s.is_empty() {
            return None;
        }
        // Strip optional +build metadata
        let without_build = match s.split_once('+') {
            Some((before, build)) => {
                if !valid_build(build) {
                    return None;
                }
                before
            }
            None => s,
        };
        let (core, prerelease) = match without_build.split_once('-') {
            Some((c, pre)) => {
                if !valid_prerelease(pre) {
                    return None;
                }
                (c, pre.to_string())
            }
            None => (without_build, String::new()),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }
        let major = parse_num(parts[0])?;
        let minor = if parts.len() >= 2 {
            parse_num(parts[1])?
        } else {
            0
        };
        let patch = if parts.len() == 3 {
            parse_num(parts[2])?
        } else {
            0
        };
        // Per golang.org/x/mod/semver, prerelease or build metadata requires all 3 numbers
        if parts.len() < 3 && (!prerelease.is_empty() || s.contains('+')) {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn canonical(&self) -> String {
        if self.prerelease.is_empty() {
            format!("v{}.{}.{}", self.major, self.minor, self.patch)
        } else {
            format!(
                "v{}.{}.{}-{}",
                self.major, self.minor, self.patch, self.prerelease
            )
        }
    }
}

impl Ord for Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| compare_prerelease(&self.prerelease, &other.prerelease))
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_num(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse::<u64>().ok()
}

fn valid_prerelease(pre: &str) -> bool {
    if pre.is_empty() {
        return false;
    }
    for part in pre.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
        if part.bytes().all(|b| b.is_ascii_digit()) && part.len() > 1 && part.starts_with('0') {
            return false;
        }
    }
    true
}

fn valid_build(build: &str) -> bool {
    if build.is_empty() {
        return false;
    }
    for part in build.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater, // normal release > prerelease
        (false, true) => Ordering::Less,
        (false, false) => {
            for (pa, pb) in a.split('.').zip(b.split('.')) {
                if pa == pb {
                    continue;
                }
                let na = pa.parse::<u64>().ok();
                let nb = pb.parse::<u64>().ok();
                let ord = match (na, nb) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            a.split('.').count().cmp(&b.split('.').count())
        }
    }
}

pub fn is_semver(version: &str) -> bool {
    Semver::parse(version).is_some()
}

pub fn canonical_version(version: &str) -> Option<String> {
    Semver::parse(version).map(|s| s.canonical())
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (Semver::parse(a), Semver::parse(b)) {
        (Some(sa), Some(sb)) => sa.cmp(&sb),
        _ => a.cmp(b),
    }
}
