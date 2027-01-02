//! Read-only disk availability probe for a resolved plan's target root.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::build::cargo::Plan;

use super::redact::path_label;
#[cfg(unix)]
use super::units::KIB;
use super::{Options, UnknownReason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DiskInfo {
    pub(super) free_bytes: u64,
}

/// Finds the closest existing ancestor directory of `dir` without creating
/// anything, and verifies that it is a readable directory.
pub(super) fn locate_readable_anchor(
    dir: &Path,
    redacted_label: &str,
) -> Result<PathBuf, (UnknownReason, String)> {
    for candidate in dir.ancestors() {
        match fs::metadata(candidate) {
            Ok(meta) if meta.is_dir() => {
                // On Unix, metadata() succeeds on a 0o000 directory because it
                // reads the parent entry; read_dir() verifies actual readability.
                if let Err(error) = fs::read_dir(candidate) {
                    return Err((
                        UnknownReason::UnreadableDirectory,
                        format!(
                            "target root {redacted_label} is not readable ({})",
                            error.kind()
                        ),
                    ));
                }
                return Ok(candidate.to_path_buf());
            }
            Ok(_) => {
                return Err((
                    UnknownReason::NotADirectory,
                    format!("target root {redacted_label} is blocked by a non-directory entry"),
                ));
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(error) => {
                return Err((
                    UnknownReason::UnreadableDirectory,
                    format!(
                        "cannot inspect target root {redacted_label} ({})",
                        error.kind()
                    ),
                ));
            }
        }
    }
    Err((
        UnknownReason::UnreadableDirectory,
        format!("cannot locate an existing ancestor for target root {redacted_label}"),
    ))
}

/// Free bytes from POSIX `df -Pk` output (mount point is intentionally discarded
/// to avoid exposing raw host mount paths).
#[cfg(unix)]
pub(super) fn parse_df_free_bytes(output: &str) -> Option<u64> {
    let line = output.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let available = fields.get(3)?.parse::<u64>().ok()?;
    available.checked_mul(KIB)
}

#[cfg(unix)]
pub(super) fn probe_disk(
    plan: &Plan,
    options: &Options,
) -> Result<DiskInfo, (UnknownReason, String)> {
    use std::ffi::OsStr;
    use std::process::Command;

    use super::inspect::find_program;
    use super::probe::{self, Limits, Outcome};

    let label = path_label(plan.target_directory(), plan.workspace());
    let anchor = locate_readable_anchor(plan.target_directory(), &label)?;
    let df = find_program(
        OsStr::new("df"),
        plan.directory(),
        plan.directory(),
        plan.environment(),
    )
    .or_else(|| {
        [Path::new("/bin/df"), Path::new("/usr/bin/df")]
            .into_iter()
            .find(|candidate| candidate.is_file())
            .map(Path::to_path_buf)
    })
    .ok_or_else(|| {
        (
            UnknownReason::ProbeFailed,
            format!("df is unavailable to measure free disk space for {label}"),
        )
    })?;

    let mut command = Command::new(&df);
    command.args([OsStr::new("-Pk"), OsStr::new("--"), anchor.as_os_str()]);
    let limits = Limits::stdout(options.probe_timeout(), options.max_probe_bytes());
    match probe::run(command, limits) {
        Outcome::Exited {
            code: Some(0),
            stdout,
            ..
        } => {
            let text = String::from_utf8_lossy(&stdout);
            let free_bytes = parse_df_free_bytes(&text).ok_or_else(|| {
                (
                    UnknownReason::UnparseableOutput,
                    format!("df output could not be parsed for {label}"),
                )
            })?;
            Ok(DiskInfo { free_bytes })
        }
        Outcome::Exited { code, .. } => Err((
            UnknownReason::ProbeFailed,
            match code {
                Some(code) => format!("disk probe for {label} exited with status {code}"),
                None => format!("disk probe for {label} terminated by signal"),
            },
        )),
        Outcome::TimedOut => Err((
            UnknownReason::TimedOut,
            format!(
                "disk probe for {label} timed out after {} ms",
                options.probe_timeout().as_millis()
            ),
        )),
        Outcome::Failed => Err((
            UnknownReason::ProbeFailed,
            format!("disk probe for {label} failed to start or exceeded output cap"),
        )),
    }
}

#[cfg(not(unix))]
pub(super) fn probe_disk(
    plan: &Plan,
    _options: &Options,
) -> Result<DiskInfo, (UnknownReason, String)> {
    let label = path_label(plan.target_directory(), plan.workspace());
    let _anchor = locate_readable_anchor(plan.target_directory(), &label)?;
    Err((
        UnknownReason::ProbeFailed,
        format!("disk free-space probe is unavailable on this platform for {label}"),
    ))
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;

    use super::locate_readable_anchor;
    #[cfg(unix)]
    use super::parse_df_free_bytes;
    use crate::build::doctor::UnknownReason;
    use crate::build::doctor::private::PrivateDir;

    #[cfg(unix)]
    #[test]
    fn parses_df_output_with_spaces_in_mount_point() {
        let output = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                      /dev/sda1 812506724 648217360 164272980 80% /mnt/my disk\n";
        assert_eq!(parse_df_free_bytes(output), Some(164_272_980 * 1024));
        assert_eq!(parse_df_free_bytes("header only\n"), None);
        assert_eq!(parse_df_free_bytes("h\n/dev/x 1 2 lots 4% /\n"), None);
    }

    #[test]
    fn missing_target_resolves_to_existing_ancestor_without_creating_dirs() {
        let dir = PrivateDir::create(&env::temp_dir()).unwrap();
        let nested = dir.path().join("a/b/target");
        let anchor = locate_readable_anchor(&nested, "<workspace>/a/b/target").unwrap();
        assert_eq!(anchor, dir.path());
        assert!(!dir.path().join("a").exists());
    }

    #[test]
    fn regular_file_target_reports_not_a_directory() {
        let dir = PrivateDir::create(&env::temp_dir()).unwrap();
        let file = dir.path().join("target");
        fs::write(&file, b"not a dir").unwrap();
        let err = locate_readable_anchor(&file, "<workspace>/target").unwrap_err();
        assert_eq!(err.0, UnknownReason::NotADirectory);
        assert!(!err.1.contains(&dir.path().to_string_lossy().into_owned()));
    }
}
