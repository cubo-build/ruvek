// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unix descendant discovery and signaling for supervised process trees.

use std::collections::{HashMap, HashSet};
#[cfg(any(not(target_os = "linux"), test))]
use std::os::unix::process::CommandExt as _;
#[cfg(any(not(target_os = "linux"), test))]
use std::path::Path;
#[cfg(any(not(target_os = "linux"), test))]
use std::process::Command;

use super::{Liveness, Pid, Signal, kill_group, kill_pid, process_liveness};

#[cfg(any(target_os = "linux", test))]
mod procfs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TableError;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Identity {
    pid: Pid,
    started: StartTime,
}

#[derive(Default)]
pub(super) struct Descendants {
    members: HashMap<Identity, Pid>,
    uncertain: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Member {
    pub(super) pid: Pid,
    pub(super) group: Pid,
    pub(super) started: StartTime,
}

impl Member {
    fn identity(&self) -> Identity {
        #[cfg(target_os = "linux")]
        let started = self.started;
        #[cfg(not(target_os = "linux"))]
        let started = self.started.clone();
        Identity {
            pid: self.pid,
            started,
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) type StartTime = u64;
#[cfg(not(target_os = "linux"))]
pub(super) type StartTime = String;

impl Descendants {
    pub(super) fn is_uncertain(&self) -> bool {
        self.uncertain
    }

    pub(super) fn capture_with<F>(leader: Pid, mut table_fn: F) -> Result<Self, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let mut descendants = Self::default();
        descendants.extend_with(leader, &mut table_fn)?;
        Ok(descendants)
    }

    pub(super) fn extend_with<F>(&mut self, leader: Pid, mut table_fn: F) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let table = table_fn()?;
        self.extend_from(leader, table);
        Ok(())
    }

    fn extend_from(&mut self, leader: Pid, table: impl IntoIterator<Item = (Pid, Member)>) {
        let rows: Vec<(Pid, Member)> = table.into_iter().collect();
        let mut children: HashMap<Pid, Vec<Member>> = HashMap::new();
        let mut pending = vec![leader];
        for (parent, member) in &rows {
            let id = member.identity();
            if self.members.contains_key(&id) || (member.group == leader && member.pid != leader) {
                pending.push(member.pid);
                if member.pid != leader {
                    self.members.insert(id, member.group);
                }
            }
            children.entry(*parent).or_default().push(member.clone());
        }
        while let Some(parent) = pending.pop() {
            for child in children.remove(&parent).into_iter().flatten() {
                pending.push(child.pid);
                if child.pid != leader {
                    self.members.insert(child.identity(), child.group);
                }
            }
        }

        let mut adopted_subgroups = HashSet::new();
        loop {
            let next_subgroups: Vec<Pid> = self
                .owned_subgroups(leader, &rows)
                .into_iter()
                .filter(|group| adopted_subgroups.insert(*group))
                .collect();
            if next_subgroups.is_empty() {
                break;
            }
            for (_, member) in &rows {
                if member.pid != leader && next_subgroups.contains(&member.group) {
                    pending.push(member.pid);
                    self.members.insert(member.identity(), member.group);
                }
            }
            while let Some(parent) = pending.pop() {
                for child in children.remove(&parent).into_iter().flatten() {
                    pending.push(child.pid);
                    if child.pid != leader {
                        self.members.insert(child.identity(), child.group);
                    }
                }
            }
        }

        // If a previously observed descendant exited before we observed it enter its own
        // `pid == group` sub-group, yet an unverified live process now carries `group == pid`
        // (without `pid` itself having been recycled to a live foreign process), do not
        // signal the unverified process and mark cleanup uncertain so `Complete` is never
        // claimed prematurely.
        let mut foreign_pids = HashSet::new();
        for (_, member) in &rows {
            if member.pid != leader && !self.members.contains_key(&member.identity()) {
                foreign_pids.insert(member.pid);
            }
        }
        let mut unconfirmed_groups = HashSet::new();
        for (known_id, &known_group) in &self.members {
            if known_id.pid > 1
                && known_id.pid != leader
                && known_group != known_id.pid
                && !foreign_pids.contains(&known_id.pid)
            {
                unconfirmed_groups.insert(known_id.pid);
            }
        }
        if !unconfirmed_groups.is_empty() {
            for (_, member) in &rows {
                if member.pid != leader
                    && !self.members.contains_key(&member.identity())
                    && unconfirmed_groups.contains(&member.group)
                {
                    self.uncertain = true;
                }
            }
        }
    }

    fn owned_subgroups(&self, leader: Pid, rows: &[(Pid, Member)]) -> HashSet<Pid> {
        let mut foreign_pids = HashSet::new();
        for (_, member) in rows {
            if member.pid != leader && !self.members.contains_key(&member.identity()) {
                foreign_pids.insert(member.pid);
            }
        }
        let mut subgroups = HashSet::new();
        for (known_id, &known_group) in &self.members {
            if known_id.pid > 1
                && known_id.pid != leader
                && known_group == known_id.pid
                && !foreign_pids.contains(&known_id.pid)
            {
                subgroups.insert(known_id.pid);
            }
        }
        subgroups
    }

    pub(super) fn send_with<F>(
        &mut self,
        leader: Pid,
        signal: Signal,
        mut table_fn: F,
    ) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let table = table_fn()?;
        let (pids, groups, collision) = self.plan_signals(leader, &table);
        if collision {
            self.uncertain = true;
        }
        for pid in pids {
            if kill_pid(pid, signal).is_err_and(|error| error.raw_os_error() != Some(super::ESRCH))
            {
                self.uncertain = true;
            }
        }
        for group in groups {
            if kill_group(group, signal)
                .is_err_and(|error| error.raw_os_error() != Some(super::ESRCH))
            {
                self.uncertain = true;
            }
        }
        Ok(())
    }

    fn plan_signals(&mut self, leader: Pid, table: &[(Pid, Member)]) -> (Vec<Pid>, Vec<Pid>, bool) {
        self.extend_from(leader, table.iter().cloned());

        let owned_subgroups = self.owned_subgroups(leader, table);
        let mut foreign_groups = HashSet::new();
        for (_, member) in table {
            if member.pid != leader && !self.members.contains_key(&member.identity()) {
                foreign_groups.insert(member.group);
            }
        }

        let mut pids = Vec::new();
        let mut groups = HashSet::new();
        let mut collision = false;
        for (_, member) in table {
            if member.pid == leader || !self.members.contains_key(&member.identity()) {
                continue;
            }
            if owned_subgroups.contains(&member.group) && !foreign_groups.contains(&member.group) {
                groups.insert(member.group);
            } else {
                if member.group != leader && foreign_groups.contains(&member.group) {
                    collision = true;
                }
                pids.push(member.pid);
            }
        }
        let mut group_list: Vec<Pid> = groups.into_iter().collect();
        group_list.sort_unstable();
        pids.sort_unstable();
        pids.dedup();
        (pids, group_list, collision)
    }

    pub(super) fn alive_count_with<F>(
        &mut self,
        leader: Pid,
        table_fn: F,
    ) -> Result<usize, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        self.alive_count_from(leader, table_fn, process_liveness)
    }

    fn alive_count_from<F, L>(
        &mut self,
        leader: Pid,
        mut table_fn: F,
        mut liveness_fn: L,
    ) -> Result<usize, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
        L: FnMut(Pid) -> Liveness,
    {
        let table = table_fn()?;
        self.extend_from(leader, table.iter().cloned());
        let mut alive = HashSet::new();
        for (_, member) in table {
            if member.pid == leader {
                continue;
            }
            if self.members.contains_key(&member.identity()) || member.group == leader {
                match liveness_fn(member.pid) {
                    Liveness::Alive => {
                        alive.insert(member.pid);
                    }
                    Liveness::Dead => {}
                    Liveness::Uncertain => {
                        self.uncertain = true;
                    }
                }
            }
        }
        Ok(alive.len())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    procfs::process_table()
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    let self_pid = Pid::try_from(std::process::id())
        .ok()
        .filter(|pid| *pid > 0);
    run_ps_table(Path::new("/bin/ps"), self_pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn run_ps_table(
    ps_program: &Path,
    expected_self_pid: Option<Pid>,
) -> Result<Vec<(Pid, Member)>, TableError> {
    let output = Command::new(ps_program)
        .args([
            "-A", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "lstart=",
        ])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
        .map_err(|_| TableError)?;
    if !output.status.success() {
        return Err(TableError);
    }
    let listing = String::from_utf8(output.stdout).map_err(|_| TableError)?;
    parse_ps_output(&listing, expected_self_pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_ps_output(
    listing: &str,
    expected_self_pid: Option<Pid>,
) -> Result<Vec<(Pid, Member)>, TableError> {
    let mut rows = Vec::new();
    let mut saw_self = expected_self_pid.is_none();

    for line in listing.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (pid, row) = parse_ps_line(line)?;
        if expected_self_pid == Some(pid) {
            saw_self = true;
        }
        if let Some(entry) = row {
            rows.push(entry);
        }
    }

    if !saw_self {
        return Err(TableError);
    }
    Ok(rows)
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_ps_line(line: &str) -> Result<(Pid, Option<(Pid, Member)>), TableError> {
    let mut columns = line.split_whitespace();
    let pid: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let parent: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let group: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let started = columns.collect::<Vec<_>>();
    if started.is_empty() {
        return Err(TableError);
    }
    if pid <= 1 || group <= 1 {
        return Ok((pid, None));
    }
    Ok((
        pid,
        Some((
            parent,
            Member {
                pid,
                group,
                #[cfg(target_os = "linux")]
                started: u64::try_from(started.join(" ").len()).unwrap_or(u64::MAX),
                #[cfg(not(target_os = "linux"))]
                started: started.join(" "),
            },
        )),
    ))
}

#[cfg(test)]
fn process_row(line: &str) -> Option<(Pid, Member)> {
    parse_ps_line(line).ok().and_then(|(_, row)| row)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Descendants, Identity, Liveness, Member, StartTime, TableError, parse_ps_output,
        process_row, run_ps_table,
    };

    fn sample_start() -> StartTime {
        sample_start_at(100)
    }

    fn sample_start_at(seed: u64) -> StartTime {
        #[cfg(target_os = "linux")]
        {
            seed
        }
        #[cfg(not(target_os = "linux"))]
        {
            format!("Thu Jan 1 12:00:{seed:02} 2027")
        }
    }

    #[test]
    fn parses_bsd_ps_row_with_full_lstart() {
        let row = "  420   100   100 Thu Jan  1 12:00:00 2027";
        let (parent, member) = process_row(row).unwrap();
        assert_eq!(parent, 100);
        assert_eq!(member.pid, 420);
        assert_eq!(member.group, 100);
    }

    #[test]
    fn rejects_init_or_missing_start_time_rows() {
        assert!(process_row("1 0 1 Thu Jan 1 12:00:00 2027").is_none());
        assert!(process_row("42 10 1 Thu Jan 1 12:00:00 2027").is_none());
        assert!(process_row("42 10 42").is_none());
    }

    #[test]
    fn ps_enumeration_distinguishes_empty_or_malformed_output_from_system_rows() {
        assert_eq!(
            run_ps_table(Path::new("/nonexistent/ruvek-ps-binary"), Some(50)),
            Err(TableError)
        );
        assert_eq!(parse_ps_output("", Some(50)), Err(TableError));
        assert_eq!(
            parse_ps_output("1 0 1 Thu Jan 1 12:00:00 2027\n", Some(50)),
            Err(TableError)
        );
        assert_eq!(
            parse_ps_output("50 1 nope Thu Jan 1 12:00:00 2027\n", Some(50)),
            Err(TableError)
        );

        let clean_listing = concat!(
            "  1   0   1 Thu Jan  1 12:00:00 2027\n",
            " 50   1   1 Thu Jan  1 12:00:01 2027\n",
            "420 100 100 Thu Jan  1 12:00:02 2027\n",
        );
        let rows = parse_ps_output(clean_listing, Some(50)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 100);
        assert_eq!(rows[0].1.pid, 420);
    }

    #[test]
    fn extends_transitive_descendants_and_group_members() {
        let table = vec![
            (
                100,
                Member {
                    pid: 101,
                    group: 100,
                    started: sample_start(),
                },
            ),
            (
                101,
                Member {
                    pid: 102,
                    group: 101,
                    started: sample_start(),
                },
            ),
            (
                1,
                Member {
                    pid: 103,
                    group: 100,
                    started: sample_start(),
                },
            ),
            (
                1,
                Member {
                    pid: 999,
                    group: 999,
                    started: sample_start(),
                },
            ),
        ];

        let mut descendants = Descendants::default();
        descendants.extend_from(100, table);
        let pids: Vec<i32> = descendants.members.keys().map(|id| id.pid).collect();
        assert!(pids.contains(&101));
        assert!(pids.contains(&102));
        assert!(pids.contains(&103));
        assert!(!pids.contains(&999));
    }

    #[test]
    fn preserves_identity_across_group_mutation_orphan_reparenting_and_protects_foreign_pids() {
        // Snapshot 1: grandchild 200 is observed under intermediate 150 in leader group 100.
        let initial = vec![
            (
                100,
                Member {
                    pid: 150,
                    group: 100,
                    started: sample_start_at(10),
                },
            ),
            (
                150,
                Member {
                    pid: 200,
                    group: 100,
                    started: sample_start_at(20),
                },
            ),
        ];
        let mut descendants = Descendants::capture_with(100, || Ok(initial.clone())).unwrap();

        // Snapshot 2: intermediate 150 exited and its PID 150 was recycled to an unrelated
        // process (`sample_start_at(40) != sample_start_at(10)`); grandchild 200 changed its
        // mutable group to 200, became orphaned (`ppid = 1`), and double-forked
        // great-grandchild 201 (`ppid = 1`, `group = 200`); unrelated foreign process 900
        // runs in group 900.
        let hopped = vec![
            (
                1,
                Member {
                    pid: 150,
                    group: 150,
                    started: sample_start_at(40),
                },
            ),
            (
                1,
                Member {
                    pid: 200,
                    group: 200,
                    started: sample_start_at(20),
                },
            ),
            (
                1,
                Member {
                    pid: 201,
                    group: 200,
                    started: sample_start_at(30),
                },
            ),
            (
                1,
                Member {
                    pid: 900,
                    group: 900,
                    started: sample_start_at(50),
                },
            ),
        ];

        let (pids, groups, collision) = descendants.plan_signals(100, &hopped);
        assert!(!collision);
        assert!(pids.is_empty());
        assert_eq!(groups, vec![200]);
        assert_eq!(
            descendants.members.get(&Identity {
                pid: 200,
                started: sample_start_at(20),
            }),
            Some(&200)
        );
        assert!(
            !descendants
                .members
                .keys()
                .any(|known| known.pid == 150 && known.started != sample_start_at(10))
        );

        let alive = descendants
            .alive_count_from(100, || Ok(hopped.clone()), |_| Liveness::Alive)
            .unwrap();
        assert_eq!(alive, 2);
        assert!(!descendants.is_uncertain());

        // Snapshot 3: sub-group leader 200 exits while orphaned great-grandchild 201 remains
        // alive in sub-group 200; sub-group 200 stays owned and 201 stays tracked.
        let leader_exited = vec![
            (
                1,
                Member {
                    pid: 201,
                    group: 200,
                    started: sample_start_at(30),
                },
            ),
            (
                1,
                Member {
                    pid: 900,
                    group: 900,
                    started: sample_start_at(50),
                },
            ),
        ];
        let (pids, groups, collision) = descendants.plan_signals(100, &leader_exited);
        assert!(!collision);
        assert!(pids.is_empty());
        assert_eq!(groups, vec![200]);
        let alive_after_200 = descendants
            .alive_count_from(100, || Ok(leader_exited.clone()), |_| Liveness::Alive)
            .unwrap();
        assert_eq!(alive_after_200, 1);

        // Snapshot 4: if 200 joins a group 900 shared with unrelated foreign PID 900,
        // `plan_signals` targets only verified PID 200 (never `kill_group(900)`) and flags
        // collision uncertainty; uncertain liveness also flags `is_uncertain()`.
        let shared_group = vec![
            (
                1,
                Member {
                    pid: 200,
                    group: 900,
                    started: sample_start_at(20),
                },
            ),
            (
                1,
                Member {
                    pid: 900,
                    group: 900,
                    started: sample_start_at(50),
                },
            ),
        ];
        let (pids, groups, collision) = descendants.plan_signals(100, &shared_group);
        assert!(collision);
        assert_eq!(pids, vec![200]);
        assert!(groups.is_empty());

        let alive_uncertain = descendants
            .alive_count_from(100, || Ok(shared_group.clone()), |_| Liveness::Uncertain)
            .unwrap();
        assert_eq!(alive_uncertain, 0);
        assert!(descendants.is_uncertain());
    }

    #[test]
    fn unconfirmed_exited_descendant_group_marks_uncertain_without_signaling_unverified_pid() {
        let initial = vec![(
            100,
            Member {
                pid: 300,
                group: 100,
                started: sample_start_at(15),
            },
        )];
        let mut descendants = Descendants::capture_with(100, || Ok(initial.clone())).unwrap();
        assert!(!descendants.is_uncertain());

        let unverified_orphan = vec![(
            1,
            Member {
                pid: 301,
                group: 300,
                started: sample_start_at(25),
            },
        )];
        let (pids, groups, _) = descendants.plan_signals(100, &unverified_orphan);
        assert!(pids.is_empty());
        assert!(groups.is_empty());
        assert!(descendants.is_uncertain());
    }
}
