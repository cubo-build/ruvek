// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Linux `/proc` process table reader for descendant discovery.

#[cfg(target_os = "linux")]
use std::fs;

use super::{Member, Pid};

#[cfg(target_os = "linux")]
pub(super) fn process_table() -> impl Iterator<Item = (Pid, Member)> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            let stat = fs::read(entry.path().join("stat")).ok()?;
            process_stat(pid, &String::from_utf8_lossy(&stat))
        })
}

pub(super) fn process_stat(pid: Pid, stat: &str) -> Option<(Pid, Member)> {
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split_whitespace().skip(1);
    let parent = fields.next()?.parse().ok()?;
    let group = fields.next()?.parse().ok()?;
    if pid <= 1 || group <= 1 {
        return None;
    }
    Some((
        parent,
        Member {
            pid,
            group,
            #[cfg(target_os = "linux")]
            started: fields.nth(16)?.parse().ok()?,
            #[cfg(not(target_os = "linux"))]
            started: fields.nth(16)?.to_owned(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::process_stat;

    #[test]
    fn linux_stat_uses_the_last_parenthesis_before_the_fields() {
        let stat = concat!(
            "42 (a b) R 1 ) (\n) S 10 42",
            " 0 0 0 0 0 0 0 0",
            " 0 0 0 0 0 0 0 0",
            " 98765 0 0"
        );
        let (parent, member) = process_stat(42, stat).unwrap();
        assert_eq!(parent, 10);
        assert_eq!(member.pid, 42);
        assert_eq!(member.group, 42);
        #[cfg(target_os = "linux")]
        assert_eq!(member.started, 98_765);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(member.started, "98765");
    }
}
