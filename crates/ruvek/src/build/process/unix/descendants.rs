// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unix descendant discovery and signaling for supervised process trees.

use std::collections::{HashMap, HashSet};
use std::io;
#[cfg(any(not(target_os = "linux"), test))]
use std::os::unix::process::CommandExt as _;
#[cfg(any(not(target_os = "linux"), test))]
use std::path::Path;
#[cfg(any(not(target_os = "linux"), test))]
use std::process::Command;

use super::{Liveness, Pid, Signal, process_liveness};

#[cfg(any(target_os = "linux", test))]
mod procfs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TableError;

#[cfg(target_os = "linux")]
pub(super) type StartTime = u64;
#[cfg(not(target_os = "linux"))]
pub(super) type StartTime = String;

#[cfg_attr(
    target_os = "linux",
    expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "StartTime is String on non-Linux Unix targets"
    )
)]
fn clone_start_time(started: &StartTime) -> StartTime {
    #[cfg(target_os = "linux")]
    {
        *started
    }
    #[cfg(not(target_os = "linux"))]
    {
        started.clone()
    }
}

#[derive(Clone, Debug)]
pub(super) struct Leader {
    pub(super) pid: Pid,
    pub(super) started: Option<StartTime>,
    pub(super) reaped: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Identity {
    pid: Pid,
    started: StartTime,
}

#[derive(Clone, Debug)]
struct TrackedMember {
    group: Pid,
    active: bool,
}

pub(super) struct Descendants {
    leader_pid: Pid,
    leader_started: Option<StartTime>,
    leader_reaped: bool,
    leader_active: bool,
    leader_group_active: bool,
    saw_snapshot: bool,
    members: HashMap<Identity, TrackedMember>,
    active_subgroups: HashSet<Pid>,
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
        Identity {
            pid: self.pid,
            started: clone_start_time(&self.started),
        }
    }
}

impl Descendants {
    pub(super) fn new(leader: Leader) -> Self {
        let missing_identity = leader.started.is_none();
        Self {
            leader_pid: leader.pid,
            leader_started: leader.started,
            leader_reaped: leader.reaped,
            leader_active: !leader.reaped && !missing_identity,
            leader_group_active: !missing_identity,
            saw_snapshot: false,
            members: HashMap::new(),
            active_subgroups: HashSet::new(),
            uncertain: missing_identity,
        }
    }

    pub(super) fn is_uncertain(&self) -> bool {
        self.uncertain
    }

    pub(super) fn snapshot(&self, inspection_failed: bool) -> super::super::TrackedTree {
        let mut descendant_pids = Vec::new();
        let mut subgroup_pgids = Vec::new();

        for (id, tracked) in &self.members {
            if !tracked.active {
                continue;
            }
            if let Ok(pid) = u32::try_from(id.pid)
                && pid > 1
            {
                descendant_pids.push(pid);
            }
            if tracked.group > 1
                && tracked.group != self.leader_pid
                && let Ok(pgid) = u32::try_from(tracked.group)
            {
                subgroup_pgids.push(pgid);
            }
        }
        for &group in &self.active_subgroups {
            if group > 1
                && group != self.leader_pid
                && let Ok(pgid) = u32::try_from(group)
            {
                subgroup_pgids.push(pgid);
            }
        }

        descendant_pids.sort_unstable();
        descendant_pids.dedup();
        subgroup_pgids.sort_unstable();
        subgroup_pgids.dedup();

        super::super::TrackedTree {
            descendant_pids,
            subgroup_pgids,
            complete: !inspection_failed && !self.uncertain && self.saw_snapshot,
        }
    }

    pub(super) fn mark_leader_reaped(&mut self) {
        self.leader_reaped = true;
        self.leader_active = false;
        if !self.saw_snapshot {
            self.leader_group_active = false;
            self.uncertain = true;
        }
    }

    pub(super) fn capture_with<F>(leader: Leader, mut table_fn: F) -> Result<Self, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let mut descendants = Self::new(leader);
        descendants.extend_with(&mut table_fn)?;
        Ok(descendants)
    }

    pub(super) fn extend_with<F>(&mut self, mut table_fn: F) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let table = table_fn()?;
        self.extend_from(table);
        Ok(())
    }

    #[cfg_attr(
        target_os = "linux",
        expect(
            clippy::trivially_copy_pass_by_ref,
            reason = "StartTime is String on non-Linux Unix targets"
        )
    )]
    fn started_not_before(child: &StartTime, ancestor: &StartTime) -> bool {
        #[cfg(target_os = "linux")]
        {
            *child >= *ancestor
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (child, ancestor);
            true
        }
    }

    #[cfg_attr(
        target_os = "linux",
        expect(
            clippy::trivially_copy_pass_by_ref,
            reason = "StartTime is String on non-Linux Unix targets"
        )
    )]
    fn started_not_before_leader(&self, started: &StartTime) -> bool {
        match &self.leader_started {
            Some(leader_started) => Self::started_not_before(started, leader_started),
            None => false,
        }
    }

    fn extend_from(&mut self, table: impl IntoIterator<Item = (Pid, Member)>) {
        let is_first_snapshot = !self.saw_snapshot;
        self.saw_snapshot = true;

        let was_leader_active_prev = self.leader_active;
        let was_leader_group_active_prev = self.leader_group_active;
        let prev_active_subgroups = self.active_subgroups.clone();
        let mut was_active_prev = HashSet::new();
        let mut prev_groups = HashMap::new();
        for (id, tracked) in &self.members {
            if tracked.active {
                was_active_prev.insert(id.clone());
                prev_groups.insert(id.clone(), tracked.group);
            }
        }

        let rows: Vec<(Pid, Member)> = table.into_iter().collect();
        let mut unique_by_pid: HashMap<Pid, Member> = HashMap::new();
        let mut duplicate_pids: HashSet<Pid> = HashSet::new();
        for (_, member) in &rows {
            if duplicate_pids.contains(&member.pid) {
                continue;
            }
            if let Some(existing) = unique_by_pid.get(&member.pid) {
                if existing.identity() != member.identity() || existing.group != member.group {
                    unique_by_pid.remove(&member.pid);
                    duplicate_pids.insert(member.pid);
                    self.uncertain = true;
                }
            } else {
                unique_by_pid.insert(member.pid, member.clone());
            }
        }

        // Validate leader identity and unbroken continuity before trusting `parent == leader`
        // or `group == leader`. Once the leader has been reaped or disappeared from an earlier
        // snapshot, any row carrying `pid == leader` is a recycled process.
        let mut leader_verified_row: Option<Member> = None;
        let mut leader_recycled_now = false;
        if duplicate_pids.contains(&self.leader_pid) {
            self.leader_active = false;
            self.leader_group_active = false;
            self.uncertain = true;
        } else if let Some(leader_row) = unique_by_pid.get(&self.leader_pid) {
            let matches_leader = !self.leader_reaped
                && was_leader_active_prev
                && self.leader_started.as_ref() == Some(&leader_row.started);
            if matches_leader {
                leader_verified_row = Some(leader_row.clone());
            } else {
                leader_recycled_now = true;
                self.leader_active = false;
                if is_first_snapshot || was_leader_group_active_prev {
                    self.uncertain = true;
                }
                self.leader_group_active = false;
            }
        } else {
            self.leader_active = false;
        }

        let mut children_by_parent: HashMap<Pid, Vec<Member>> = HashMap::new();
        for (parent, member) in &rows {
            children_by_parent
                .entry(*parent)
                .or_default()
                .push(member.clone());
        }

        let mut seen_active: HashSet<Identity> = HashSet::new();
        let mut pending: Vec<Member> = Vec::new();
        if let Some(leader_row) = leader_verified_row.clone() {
            pending.push(leader_row);
        }

        let must_witness_leader_group = self.leader_reaped;

        for (_, member) in &rows {
            if member.pid == self.leader_pid || duplicate_pids.contains(&member.pid) {
                continue;
            }
            let id = member.identity();
            if let Some(tracked) = self.members.get_mut(&id) {
                if was_active_prev.contains(&id) {
                    tracked.group = member.group;
                    tracked.active = true;
                    if seen_active.insert(id) {
                        pending.push(member.clone());
                    }
                } else {
                    self.uncertain = true;
                }
                continue;
            }
            if !must_witness_leader_group
                && self.leader_group_active
                && member.group == self.leader_pid
            {
                if !self.started_not_before_leader(&member.started) {
                    self.uncertain = true;
                    continue;
                }
                self.members.insert(
                    id.clone(),
                    TrackedMember {
                        group: member.group,
                        active: true,
                    },
                );
                if seen_active.insert(id) {
                    pending.push(member.clone());
                }
            }
        }

        self.drain_verified_children(
            &mut pending,
            &mut children_by_parent,
            &duplicate_pids,
            &was_active_prev,
            &mut seen_active,
        );

        let mut confirmed_subgroups: HashSet<Pid> = HashSet::new();
        let mut processed_groups: HashSet<Pid> = HashSet::new();
        let mut leader_group_witnessed = false;
        loop {
            let mut next_groups = Vec::new();
            if must_witness_leader_group
                && was_leader_group_active_prev
                && !leader_recycled_now
                && self.leader_pid > 1
                && !duplicate_pids.contains(&self.leader_pid)
                && !unique_by_pid.contains_key(&self.leader_pid)
            {
                let has_continuous_witness = seen_active.iter().any(|id| {
                    was_active_prev.contains(id)
                        && prev_groups.get(id) == Some(&self.leader_pid)
                        && self
                            .members
                            .get(id)
                            .is_some_and(|tracked| tracked.group == self.leader_pid)
                });
                if has_continuous_witness && processed_groups.insert(self.leader_pid) {
                    leader_group_witnessed = true;
                    next_groups.push(self.leader_pid);
                }
            }
            for id in &seen_active {
                let candidate_from_leader = id.pid > 1
                    && id.pid != self.leader_pid
                    && self
                        .members
                        .get(id)
                        .is_some_and(|tracked| tracked.group == id.pid);
                if candidate_from_leader
                    && !duplicate_pids.contains(&id.pid)
                    && unique_by_pid
                        .get(&id.pid)
                        .is_none_or(|row_g| seen_active.contains(&row_g.identity()))
                    && processed_groups.insert(id.pid)
                {
                    next_groups.push(id.pid);
                }
            }
            for &prev_g in &prev_active_subgroups {
                if prev_g <= 1
                    || prev_g == self.leader_pid
                    || duplicate_pids.contains(&prev_g)
                    || !unique_by_pid
                        .get(&prev_g)
                        .is_none_or(|row_g| seen_active.contains(&row_g.identity()))
                {
                    continue;
                }
                let has_continuous_witness = seen_active.iter().any(|id| {
                    was_active_prev.contains(id)
                        && prev_groups.get(id) == Some(&prev_g)
                        && self
                            .members
                            .get(id)
                            .is_some_and(|tracked| tracked.group == prev_g)
                });
                if has_continuous_witness && processed_groups.insert(prev_g) {
                    next_groups.push(prev_g);
                }
            }

            if next_groups.is_empty() {
                break;
            }
            for &group in &next_groups {
                if group != self.leader_pid {
                    confirmed_subgroups.insert(group);
                }
            }
            for (_, member) in &rows {
                if member.pid == self.leader_pid
                    || duplicate_pids.contains(&member.pid)
                    || !next_groups.contains(&member.group)
                {
                    continue;
                }
                if !self.started_not_before_leader(&member.started) {
                    self.uncertain = true;
                    continue;
                }
                let id = member.identity();
                if self.members.contains_key(&id)
                    && !was_active_prev.contains(&id)
                    && !seen_active.contains(&id)
                {
                    self.uncertain = true;
                    continue;
                }
                self.members.insert(
                    id.clone(),
                    TrackedMember {
                        group: member.group,
                        active: true,
                    },
                );
                if seen_active.insert(id) {
                    pending.push(member.clone());
                }
            }
            self.drain_verified_children(
                &mut pending,
                &mut children_by_parent,
                &duplicate_pids,
                &was_active_prev,
                &mut seen_active,
            );
        }

        if must_witness_leader_group {
            self.leader_group_active = leader_group_witnessed;
            if was_leader_group_active_prev
                && !leader_group_witnessed
                && !leader_recycled_now
                && !duplicate_pids.contains(&self.leader_pid)
                && !unique_by_pid.contains_key(&self.leader_pid)
                && rows.iter().any(|(_, member)| {
                    member.pid != self.leader_pid
                        && !seen_active.contains(&member.identity())
                        && member.group == self.leader_pid
                })
            {
                self.uncertain = true;
            }
        }

        for &old_g in &prev_active_subgroups {
            if !confirmed_subgroups.contains(&old_g)
                && !duplicate_pids.contains(&old_g)
                && unique_by_pid
                    .get(&old_g)
                    .is_none_or(|row_g| seen_active.contains(&row_g.identity()))
                && rows.iter().any(|(_, member)| {
                    member.pid != self.leader_pid
                        && !seen_active.contains(&member.identity())
                        && member.group == old_g
                })
            {
                self.uncertain = true;
            }
        }
        self.active_subgroups = confirmed_subgroups;

        let prev_active_pids: HashSet<Pid> = was_active_prev.iter().map(|id| id.pid).collect();
        for (parent, member) in &rows {
            if member.pid == self.leader_pid || seen_active.contains(&member.identity()) {
                continue;
            }
            let missing_leader_parent = *parent == self.leader_pid
                && !leader_recycled_now
                && !unique_by_pid.contains_key(&self.leader_pid)
                && (is_first_snapshot || was_leader_active_prev || was_leader_group_active_prev);
            let missing_member_parent = *parent != self.leader_pid
                && prev_active_pids.contains(parent)
                && !unique_by_pid.contains_key(parent);
            let unconfirmed_subgroup = member.group > 1
                && member.group != self.leader_pid
                && prev_active_pids.contains(&member.group)
                && !unique_by_pid.contains_key(&member.group);
            if missing_leader_parent || missing_member_parent || unconfirmed_subgroup {
                self.uncertain = true;
            }
        }

        let leader_in_own_group = leader_verified_row
            .as_ref()
            .is_some_and(|row| row.group == self.leader_pid);
        let member_in_leader_group = seen_active.iter().any(|id| {
            self.members
                .get(id)
                .is_some_and(|tracked| tracked.group == self.leader_pid)
        });
        if !leader_in_own_group && !member_in_leader_group {
            self.leader_group_active = false;
        }

        for (id, tracked) in &mut self.members {
            if !seen_active.contains(id) {
                tracked.active = false;
            }
        }
    }

    fn drain_verified_children(
        &mut self,
        pending: &mut Vec<Member>,
        children_by_parent: &mut HashMap<Pid, Vec<Member>>,
        duplicate_pids: &HashSet<Pid>,
        was_active_prev: &HashSet<Identity>,
        seen_active: &mut HashSet<Identity>,
    ) {
        while let Some(parent_member) = pending.pop() {
            for child in children_by_parent
                .remove(&parent_member.pid)
                .into_iter()
                .flatten()
            {
                if child.pid == self.leader_pid || duplicate_pids.contains(&child.pid) {
                    continue;
                }
                if !Self::started_not_before(&child.started, &parent_member.started) {
                    self.uncertain = true;
                    continue;
                }
                let child_id = child.identity();
                if self.members.contains_key(&child_id)
                    && !was_active_prev.contains(&child_id)
                    && !seen_active.contains(&child_id)
                {
                    self.uncertain = true;
                    continue;
                }
                self.members.insert(
                    child_id.clone(),
                    TrackedMember {
                        group: child.group,
                        active: true,
                    },
                );
                if seen_active.insert(child_id) {
                    pending.push(child);
                }
            }
        }
    }

    pub(super) fn send_from<F, KP, KG>(
        &mut self,
        signal: Signal,
        mut table_fn: F,
        mut kill_pid_fn: KP,
        mut kill_group_fn: KG,
    ) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
        KP: FnMut(Pid, Signal) -> io::Result<()>,
        KG: FnMut(Pid, Signal) -> io::Result<()>,
    {
        let table = table_fn()?;
        let (pids, groups, collision) = self.plan_signals(&table);
        if collision {
            self.uncertain = true;
        }
        for pid in pids {
            if kill_pid_fn(pid, signal)
                .is_err_and(|error| error.raw_os_error() != Some(super::ESRCH))
            {
                self.uncertain = true;
            }
        }
        for group in groups {
            if kill_group_fn(group, signal)
                .is_err_and(|error| error.raw_os_error() != Some(super::ESRCH))
            {
                // On macOS/BSD (XNU), `killpg` returns `EPERM` when every remaining member of
                // `group` is already a zombie (`SZOMB`), whereas `kill(pid, sig)` succeeds (or
                // returns `ESRCH` once reaped) on zombies and still fails with `EPERM` on a
                // genuinely un-signalable process.
                let mut group_pids = Vec::new();
                if group == self.leader_pid && self.leader_active && !self.leader_reaped {
                    group_pids.push(self.leader_pid);
                }
                for (_, member) in &table {
                    if member.pid != self.leader_pid
                        && member.group == group
                        && self
                            .members
                            .get(&member.identity())
                            .is_some_and(|tracked| tracked.active)
                    {
                        group_pids.push(member.pid);
                    }
                }
                group_pids.sort_unstable();
                group_pids.dedup();
                if group_pids.is_empty() {
                    self.uncertain = true;
                } else {
                    for pid in group_pids {
                        if kill_pid_fn(pid, signal)
                            .is_err_and(|error| error.raw_os_error() != Some(super::ESRCH))
                        {
                            self.uncertain = true;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn plan_signals(&mut self, table: &[(Pid, Member)]) -> (Vec<Pid>, Vec<Pid>, bool) {
        self.extend_from(table.iter().cloned());

        let mut foreign_groups = HashSet::new();
        for (_, member) in table {
            if member.pid == self.leader_pid {
                if !self.leader_active {
                    foreign_groups.insert(member.group);
                }
                continue;
            }
            let is_active_member = self
                .members
                .get(&member.identity())
                .is_some_and(|tracked| tracked.active);
            if !is_active_member {
                foreign_groups.insert(member.group);
            }
        }

        let mut pids = Vec::new();
        let mut groups = HashSet::new();
        let mut collision = false;

        if self.leader_active && !self.leader_reaped {
            if self.leader_group_active && !foreign_groups.contains(&self.leader_pid) {
                groups.insert(self.leader_pid);
            } else {
                if foreign_groups.contains(&self.leader_pid) {
                    collision = true;
                }
                pids.push(self.leader_pid);
            }
        }

        for (_, member) in table {
            if member.pid == self.leader_pid {
                continue;
            }
            let is_active_member = self
                .members
                .get(&member.identity())
                .is_some_and(|tracked| tracked.active);
            if !is_active_member {
                continue;
            }
            let group_owned = (member.group == self.leader_pid && self.leader_group_active)
                || self.active_subgroups.contains(&member.group);
            if group_owned && !foreign_groups.contains(&member.group) {
                groups.insert(member.group);
            } else {
                if foreign_groups.contains(&member.group) {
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

    pub(super) fn alive_count_with<F>(&mut self, table_fn: F) -> Result<usize, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        self.alive_count_from(table_fn, process_liveness)
    }

    fn alive_count_from<F, L>(
        &mut self,
        mut table_fn: F,
        mut liveness_fn: L,
    ) -> Result<usize, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
        L: FnMut(Pid) -> Liveness,
    {
        let table = table_fn()?;
        self.extend_from(table.iter().cloned());
        let mut alive = HashSet::new();
        for (_, member) in table {
            if member.pid == self.leader_pid {
                continue;
            }
            let is_active_member = self
                .members
                .get(&member.identity())
                .is_some_and(|tracked| tracked.active);
            if is_active_member {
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

#[cfg(target_os = "linux")]
pub(super) fn process_start_time(pid: Pid) -> Option<StartTime> {
    procfs::process_start_time(pid)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    let self_pid = Pid::try_from(std::process::id())
        .ok()
        .filter(|pid| *pid > 0);
    run_ps_table(Path::new("/bin/ps"), self_pid)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_start_time(pid: Pid) -> Option<StartTime> {
    run_ps_start_time(Path::new("/bin/ps"), pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn run_ps_start_time(ps_program: &Path, pid: Pid) -> Option<StartTime> {
    if pid <= 1 {
        return None;
    }
    let pid_arg = pid.to_string();
    let output = Command::new(ps_program)
        .args([
            "-p", &pid_arg, "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "lstart=",
        ])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let listing = String::from_utf8(output.stdout).ok()?;
    parse_ps_start_time(&listing, pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_ps_start_time(listing: &str, pid: Pid) -> Option<StartTime> {
    for line in listing.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_ps_line(line) {
            Ok((parsed_pid, Some((_, member)))) if parsed_pid == pid => {
                return Some(member.started);
            }
            _ => {}
        }
    }
    None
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
        Descendants, Identity, Leader, Liveness, Member, Signal, StartTime, TableError,
        parse_ps_output, parse_ps_start_time, process_row, run_ps_start_time, run_ps_table,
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

    fn active_leader(pid: i32, seed: u64) -> Leader {
        Leader {
            pid,
            started: Some(sample_start_at(seed)),
            reaped: false,
        }
    }

    #[test]
    fn parses_bsd_ps_row_with_full_lstart() {
        let row = "  420   100   100 Thu Jan  1 12:00:00 2027";
        let (parent, member) = process_row(row).unwrap();
        assert_eq!(parent, 100);
        assert_eq!(member.pid, 420);
        assert_eq!(member.group, 100);
        assert!(parse_ps_start_time(row, 420).is_some());
        assert!(parse_ps_start_time(row, 999).is_none());
        assert!(run_ps_start_time(Path::new("/nonexistent/ruvek-ps-binary"), 420).is_none());
        assert!(run_ps_start_time(Path::new("/bin/ps"), 1).is_none());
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

        let mut descendants = Descendants::new(active_leader(100, 100));
        descendants.extend_from(table);
        let pids: Vec<i32> = descendants
            .members
            .iter()
            .filter_map(|(id, tracked)| tracked.active.then_some(id.pid))
            .collect();
        assert!(pids.contains(&101));
        assert!(pids.contains(&102));
        assert!(pids.contains(&103));
        assert!(!pids.contains(&999));
        assert!(!descendants.is_uncertain());
    }

    #[test]
    fn preserves_identity_across_group_mutation_orphan_reparenting_and_protects_foreign_pids() {
        // Snapshot 1: grandchild 200 is observed under intermediate 150 in leader group 100.
        let initial = vec![
            (
                1,
                Member {
                    pid: 100,
                    group: 100,
                    started: sample_start_at(5),
                },
            ),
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
        let mut descendants =
            Descendants::capture_with(active_leader(100, 5), || Ok(initial.clone())).unwrap();
        descendants.mark_leader_reaped();

        // Snapshot 2: leader 100 was reaped, intermediate 150 exited and its PID 150 was
        // recycled to an unrelated process (`sample_start_at(40) != sample_start_at(10)`);
        // grandchild 200 changed its mutable group to 200, became orphaned (`ppid = 1`),
        // and double-forked great-grandchild 201 (`ppid = 1`, `group = 200`); unrelated
        // process 900 runs in group 900.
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

        let (pids, groups, collision) = descendants.plan_signals(&hopped);
        assert!(!collision);
        assert!(pids.is_empty());
        assert_eq!(groups, vec![200]);
        assert_eq!(
            descendants
                .members
                .get(&Identity {
                    pid: 200,
                    started: sample_start_at(20),
                })
                .map(|tracked| (tracked.group, tracked.active)),
            Some((200, true))
        );
        assert!(
            !descendants
                .members
                .keys()
                .any(|known| known.pid == 150 && known.started != sample_start_at(10))
        );

        let alive = descendants
            .alive_count_from(|| Ok(hopped.clone()), |_| Liveness::Alive)
            .unwrap();
        assert_eq!(alive, 2);
        assert!(!descendants.is_uncertain());

        // Snapshot 3: sub-group leader 200 exits while orphaned great-grandchild 201 remains
        // alive as a continuous witness in sub-group 200; sub-group 200 stays owned.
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
        let (pids, groups, collision) = descendants.plan_signals(&leader_exited);
        assert!(!collision);
        assert!(pids.is_empty());
        assert_eq!(groups, vec![200]);
        let alive_after_200 = descendants
            .alive_count_from(|| Ok(leader_exited.clone()), |_| Liveness::Alive)
            .unwrap();
        assert_eq!(alive_after_200, 1);

        // Snapshot 4: if active member 201 joins a group 900 shared with unrelated entry 900,
        // `plan_signals` targets only verified PID 201 (never `kill_group(900)`) and flags
        // collision uncertainty; uncertain liveness also flags `is_uncertain()`.
        let shared_group = vec![
            (
                1,
                Member {
                    pid: 201,
                    group: 900,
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
        let (pids, groups, collision) = descendants.plan_signals(&shared_group);
        assert!(collision);
        assert_eq!(pids, vec![201]);
        assert!(groups.is_empty());

        let alive_uncertain = descendants
            .alive_count_from(|| Ok(shared_group.clone()), |_| Liveness::Uncertain)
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
        let mut descendants =
            Descendants::capture_with(active_leader(100, 5), || Ok(initial.clone())).unwrap();
        assert!(!descendants.is_uncertain());

        let unverified_orphan = vec![(
            1,
            Member {
                pid: 301,
                group: 300,
                started: sample_start_at(25),
            },
        )];
        let (pids, groups, _) = descendants.plan_signals(&unverified_orphan);
        assert!(pids.is_empty());
        assert!(groups.is_empty());
        assert!(descendants.is_uncertain());
    }

    #[test]
    fn deterministic_pid_reuse_simulations_preserve_foreign_trees_and_flag_uncertainty() {
        // 1. Reaped leader PID reused before initial post-exit snapshot (even within the same
        // timestamp granularity) never adopts `parent == leader` or `group == leader` rows,
        // delivers zero signals, and marks `is_uncertain()`.
        {
            let reaped_leader = Leader {
                pid: 100,
                started: Some(sample_start_at(10)),
                reaped: true,
            };
            let reused_before_first_capture = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 501,
                        group: 100,
                        started: sample_start_at(11),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 502,
                        group: 502,
                        started: sample_start_at(12),
                    },
                ),
            ];
            let mut descendants =
                Descendants::capture_with(
                    reaped_leader,
                    || Ok(reused_before_first_capture.clone()),
                )
                .unwrap();
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            descendants
                .send_from(
                    Signal::Kill,
                    || Ok(reused_before_first_capture.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert!(killed_groups.is_empty());
            let alive = descendants
                .alive_count_from(
                    || Ok(reused_before_first_capture.clone()),
                    |_| Liveness::Alive,
                )
                .unwrap();
            assert_eq!(alive, 0);
            assert!(descendants.is_uncertain());
        }

        // 2. Mid-cancellation reuse of both the reaped leader PID and an intermediate parent
        // PID never adopts or signals the reused PIDs or their children, while still signaling
        // our verified surviving grandchild's sub-group and flagging continuity uncertainty.
        {
            let snap1 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 150,
                        group: 100,
                        started: sample_start_at(12),
                    },
                ),
                (
                    150,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut descendants =
                Descendants::capture_with(active_leader(100, 10), || Ok(snap1.clone())).unwrap();
            descendants.mark_leader_reaped();

            let snap2 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 601,
                        group: 100,
                        started: sample_start_at(25),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 602,
                        group: 602,
                        started: sample_start_at(25),
                    },
                ),
                (
                    1,
                    Member {
                        pid: 150,
                        group: 150,
                        started: sample_start_at(30),
                    },
                ),
                (
                    150,
                    Member {
                        pid: 603,
                        group: 150,
                        started: sample_start_at(31),
                    },
                ),
                (
                    1,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            descendants
                .send_from(
                    Signal::Kill,
                    || Ok(snap2.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert_eq!(killed_groups, vec![(200, Signal::Kill)]);
            assert!(descendants.is_uncertain());
        }

        // 3. Same-timestamp PID reuse after a tracked descendant exited in an intermediate
        // snapshot (breaking continuity) is rejected and marked uncertain.
        {
            let snap1 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 200,
                        group: 100,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut descendants =
                Descendants::capture_with(active_leader(100, 10), || Ok(snap1.clone())).unwrap();

            // Snapshot 2: descendant 200 exited cleanly while leader 100 exited and was reaped.
            descendants.mark_leader_reaped();
            descendants.extend_with(|| Ok(Vec::new())).unwrap();
            assert!(!descendants.is_uncertain());

            // Snapshot 3: PID 200 reappears with the exact same timestamp `sample_start_at(15)`
            // and a child 701; broken continuity prevents adoption or signaling.
            let snap3 = vec![
                (
                    1,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
                (
                    200,
                    Member {
                        pid: 701,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            descendants
                .send_from(
                    Signal::Kill,
                    || Ok(snap3.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert!(killed_groups.is_empty());
            assert!(descendants.is_uncertain());
        }

        // 4. Sub-group without any continuous verified witness does not adopt or group-signal
        // an unverified process in that group, while flagging uncertainty; with a continuous
        // witness, new members in that sub-group are adopted cleanly (inverse control).
        {
            let snap1 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut descendants =
                Descendants::capture_with(active_leader(100, 10), || Ok(snap1.clone())).unwrap();
            descendants.mark_leader_reaped();

            let snap2 = vec![(
                1,
                Member {
                    pid: 801,
                    group: 200,
                    started: sample_start_at(25),
                },
            )];
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            descendants
                .send_from(
                    Signal::Kill,
                    || Ok(snap2.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert!(killed_groups.is_empty());
            let alive = descendants
                .alive_count_from(|| Ok(snap2.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(alive, 0);
            assert!(descendants.is_uncertain());

            // Inverse control for sub-group 200: continuous witness 201 from `snap1` keeps
            // sub-group 200 verified after 200 exits, adopting 801 without uncertainty.
            let witness_snap1 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(15),
                    },
                ),
                (
                    200,
                    Member {
                        pid: 201,
                        group: 200,
                        started: sample_start_at(16),
                    },
                ),
            ];
            let mut witnessed =
                Descendants::capture_with(active_leader(100, 10), || Ok(witness_snap1.clone()))
                    .unwrap();
            witnessed.mark_leader_reaped();

            let witness_snap2 = vec![
                (
                    1,
                    Member {
                        pid: 201,
                        group: 200,
                        started: sample_start_at(16),
                    },
                ),
                (
                    1,
                    Member {
                        pid: 801,
                        group: 200,
                        started: sample_start_at(25),
                    },
                ),
            ];
            let mut witness_pids = Vec::new();
            let mut witness_groups = Vec::new();
            witnessed
                .send_from(
                    Signal::Kill,
                    || Ok(witness_snap2.clone()),
                    |pid, sig| {
                        witness_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        witness_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(witness_pids.is_empty());
            assert_eq!(witness_groups, vec![(200, Signal::Kill)]);
            let witness_alive = witnessed
                .alive_count_from(|| Ok(witness_snap2.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(witness_alive, 2);
            assert!(!witnessed.is_uncertain());
        }

        // 5. Original leader group 100 requires the same post-reap continuous-witness proof:
        // when leader 100 is reaped, last member 150 disappears between readings, and PID/PGID
        // 100 are reused leaving only 801 without a continuous witness, 801 is never adopted
        // or signaled and cleanup marks `is_uncertain()` (`Incomplete`); when continuous
        // witness 150 remains in group 100 (inverse control), 801 is adopted and group 100
        // is signaled without uncertainty.
        {
            let snap1 = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 150,
                        group: 100,
                        started: sample_start_at(15),
                    },
                ),
            ];
            let mut descendants =
                Descendants::capture_with(active_leader(100, 10), || Ok(snap1.clone())).unwrap();
            descendants.mark_leader_reaped();

            let snap2 = vec![(
                1,
                Member {
                    pid: 801,
                    group: 100,
                    started: sample_start_at(25),
                },
            )];
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            descendants
                .send_from(
                    Signal::Kill,
                    || Ok(snap2.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert!(killed_groups.is_empty());
            let alive = descendants
                .alive_count_from(|| Ok(snap2.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(alive, 0);
            assert!(descendants.is_uncertain());

            // Inverse control for original group 100: continuous witness 150 remains alive
            // in group 100 after leader 100 is reaped, adopting 801 and signaling group 100.
            let mut witnessed =
                Descendants::capture_with(active_leader(100, 10), || Ok(snap1.clone())).unwrap();
            witnessed.mark_leader_reaped();

            let witness_snap2 = vec![
                (
                    1,
                    Member {
                        pid: 150,
                        group: 100,
                        started: sample_start_at(15),
                    },
                ),
                (
                    1,
                    Member {
                        pid: 801,
                        group: 100,
                        started: sample_start_at(25),
                    },
                ),
            ];
            let mut witness_pids = Vec::new();
            let mut witness_groups = Vec::new();
            witnessed
                .send_from(
                    Signal::Kill,
                    || Ok(witness_snap2.clone()),
                    |pid, sig| {
                        witness_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        witness_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(witness_pids.is_empty());
            assert_eq!(witness_groups, vec![(100, Signal::Kill)]);
            let witness_alive = witnessed
                .alive_count_from(|| Ok(witness_snap2.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(witness_alive, 2);
            assert!(!witnessed.is_uncertain());
        }

        // 6. A first post-reap read (`reaped = true`) cannot establish member 801's identity
        // in `PGID 100` on its own and reuse 801 as its own continuous witness on the second
        // read: both reads emit zero signals and mark `is_uncertain()` (`Incomplete`), normal
        // post-reap exit without `PGID 100` members stays clean, and pre-reap verification of
        // 801 (inverse control) preserves continuity across subsequent post-reap reads.
        {
            let reaped_leader = Leader {
                pid: 100,
                started: Some(sample_start_at(10)),
                reaped: true,
            };
            let only_801 = vec![(
                1,
                Member {
                    pid: 801,
                    group: 100,
                    started: sample_start_at(25),
                },
            )];

            // Reading 1 after reap: cannot adopt 801 without pre-reap proof.
            let mut post_reap_only =
                Descendants::capture_with(reaped_leader.clone(), || Ok(only_801.clone())).unwrap();
            assert!(post_reap_only.members.is_empty());
            assert!(post_reap_only.is_uncertain());

            // Reading 2 after reap: 801 still in `PGID 100`, zero signals delivered.
            let mut killed_pids = Vec::new();
            let mut killed_groups = Vec::new();
            post_reap_only
                .send_from(
                    Signal::Kill,
                    || Ok(only_801.clone()),
                    |pid, sig| {
                        killed_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        killed_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(killed_pids.is_empty());
            assert!(killed_groups.is_empty());
            let alive = post_reap_only
                .alive_count_from(|| Ok(only_801.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(alive, 0);
            assert!(post_reap_only.is_uncertain());

            // Normal exit without `PGID 100` descendants remains clean even with `reaped = true`.
            let unrelated_only = vec![(
                1,
                Member {
                    pid: 900,
                    group: 900,
                    started: sample_start_at(25),
                },
            )];
            let mut clean_exit =
                Descendants::capture_with(reaped_leader, || Ok(unrelated_only.clone())).unwrap();
            let clean_alive = clean_exit
                .alive_count_from(|| Ok(unrelated_only.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(clean_alive, 0);
            assert!(!clean_exit.is_uncertain());

            // Inverse control with pre-reap proof: 801 verified before reaping remains
            // a valid witness across both post-reap reads and allows signaling `PGID 100`.
            let pre_reap_snap = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 801,
                        group: 100,
                        started: sample_start_at(25),
                    },
                ),
            ];
            let mut pre_verified =
                Descendants::capture_with(active_leader(100, 10), || Ok(pre_reap_snap.clone()))
                    .unwrap();
            pre_verified.mark_leader_reaped();
            pre_verified.extend_with(|| Ok(only_801.clone())).unwrap();
            assert!(!pre_verified.is_uncertain());

            let mut pre_pids = Vec::new();
            let mut pre_groups = Vec::new();
            pre_verified
                .send_from(
                    Signal::Kill,
                    || Ok(only_801.clone()),
                    |pid, sig| {
                        pre_pids.push((pid, sig));
                        Ok(())
                    },
                    |group, sig| {
                        pre_groups.push((group, sig));
                        Ok(())
                    },
                )
                .unwrap();
            assert!(pre_pids.is_empty());
            assert_eq!(pre_groups, vec![(100, Signal::Kill)]);
            let pre_alive = pre_verified
                .alive_count_from(|| Ok(only_801.clone()), |_| Liveness::Alive)
                .unwrap();
            assert_eq!(pre_alive, 1);
            assert!(!pre_verified.is_uncertain());
        }

        #[test]
        fn snapshot_preserves_reparented_subgroup_descendants_and_completeness() {
            let initial = vec![
                (
                    1,
                    Member {
                        pid: 100,
                        group: 100,
                        started: sample_start_at(10),
                    },
                ),
                (
                    100,
                    Member {
                        pid: 200,
                        group: 200,
                        started: sample_start_at(20),
                    },
                ),
            ];
            let reparented = vec![(
                1,
                Member {
                    pid: 200,
                    group: 200,
                    started: sample_start_at(20),
                },
            )];

            let mut tracked =
                Descendants::capture_with(active_leader(100, 10), || Ok(initial.clone())).unwrap();
            tracked.mark_leader_reaped();
            tracked.extend_with(|| Ok(reparented.clone())).unwrap();

            let complete_snap = tracked.snapshot(false);
            assert_eq!(complete_snap.descendant_pids, vec![200]);
            assert_eq!(complete_snap.subgroup_pgids, vec![200]);
            assert!(complete_snap.complete);

            let failed_snap = tracked.snapshot(true);
            assert_eq!(failed_snap.descendant_pids, vec![200]);
            assert_eq!(failed_snap.subgroup_pgids, vec![200]);
            assert!(!failed_snap.complete);
        }
    }
}
