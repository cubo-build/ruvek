use std::ffi::{OsStr, OsString};

use super::Error;

#[derive(Clone, Copy)]
pub(super) struct CargoOptions<'a> {
    args: &'a [OsString],
}

impl<'a> CargoOptions<'a> {
    pub(super) fn new(args: &'a [OsString]) -> Self {
        let end = args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(args.len());
        Self { args: &args[..end] }
    }

    pub(super) fn inspect(self) -> Result<Selection<'a>, Error> {
        let mut selection = Selection::default();
        let mut args = self.args.iter();
        while let Some(arg) = args.next() {
            let (flag, attached) = flag(arg);
            if matches!(
                flag,
                "--release" | "--all-features" | "--no-default-features"
            ) && attached.is_none()
            {
                match flag {
                    "--release" => selection.release = true,
                    "--all-features" => selection.all_features = true,
                    _ => selection.no_default_features = true,
                }
                continue;
            }
            if matches!(flag, "--offline" | "--frozen" | "--locked") && attached.is_none() {
                selection.metadata_args.push(arg);
                continue;
            }
            let (key, attached) = if flag.starts_with('-') && !flag.starts_with("--") {
                short_option(arg, &mut selection.release)
            } else {
                (flag, attached)
            };
            if matches!(key, "-Z" | "-C") {
                return Err(Error::InvalidArgument(
                    "use stable Cargo options and set the working directory in the request".into(),
                ));
            }
            if !matches!(
                key,
                "--manifest-path" | "--config" | "--target-dir" | "--profile" | "--features" | "-F"
            ) {
                continue;
            }
            let value = attached
                .or_else(|| {
                    args.next()
                        .map(OsString::as_os_str)
                        .filter(|value| !value.as_encoded_bytes().starts_with(b"-"))
                })
                .filter(|value| !value.is_empty() || matches!(key, "--features" | "-F"))
                .ok_or_else(|| Error::InvalidArgument(format!("{key} requires a value")))?;
            match key {
                "--manifest-path" => {
                    set_once(&mut selection.manifest, value, key)?;
                    selection.metadata_args.extend([OsStr::new(key), value]);
                }
                "--config" => {
                    selection.config.push(value);
                    selection.metadata_args.extend([OsStr::new(key), value]);
                }
                "--target-dir" => selection.targets.push(value),
                "--profile" => set_once(&mut selection.profile, value, key)?,
                _ => {
                    let value = value.to_str().ok_or_else(|| {
                        Error::InvalidArgument("Cargo feature names must be UTF-8".into())
                    })?;
                    selection.features.extend(
                        value
                            .split(|ch: char| ch == ',' || ch.is_whitespace())
                            .filter(|name| !name.is_empty()),
                    );
                }
            }
        }
        if selection.release && selection.profile.is_some() {
            return Err(Error::InvalidArgument(
                "select either --release or --profile".into(),
            ));
        }
        Ok(selection)
    }
}

#[derive(Default)]
pub(super) struct Selection<'a> {
    pub(super) manifest: Option<&'a OsStr>,
    pub(super) config: Vec<&'a OsStr>,
    pub(super) targets: Vec<&'a OsStr>,
    pub(super) profile: Option<&'a OsStr>,
    pub(super) release: bool,
    pub(super) features: Vec<&'a str>,
    pub(super) all_features: bool,
    pub(super) no_default_features: bool,
    pub(super) metadata_args: Vec<&'a OsStr>,
}

fn set_once<'a>(slot: &mut Option<&'a OsStr>, value: &'a OsStr, key: &str) -> Result<(), Error> {
    if slot.replace(value).is_some() {
        return Err(Error::InvalidArgument(format!("pass {key} only once")));
    }
    Ok(())
}

fn flag(arg: &OsStr) -> (&str, Option<&OsStr>) {
    let bytes = arg.as_encoded_bytes();
    let Some(index) = bytes.iter().position(|byte| *byte == b'=') else {
        return (arg.to_str().unwrap_or_default(), None);
    };
    let name = std::str::from_utf8(&bytes[..index]).unwrap_or_default();
    (name, Some(encoded_suffix(arg, index + 1)))
}

fn short_option<'a>(arg: &'a OsStr, release: &mut bool) -> (&'static str, Option<&'a OsStr>) {
    let bytes = arg.as_encoded_bytes();
    for (index, byte) in bytes.iter().copied().enumerate().skip(1) {
        match byte {
            b'F' => {
                let start = index + 1 + usize::from(bytes.get(index + 1) == Some(&b'='));
                let value =
                    (start < bytes.len() || start != index + 1).then(|| encoded_suffix(arg, start));
                return ("-F", value);
            }
            b'Z' => return ("-Z", None),
            b'C' => return ("-C", None),
            b'r' => *release = true,
            b'v' | b'q' => {}
            _ => break,
        }
    }
    ("", None)
}

fn encoded_suffix(arg: &OsStr, start: usize) -> &OsStr {
    let bytes = arg.as_encoded_bytes();
    assert!(bytes[start - 1].is_ascii());
    // SAFETY: the slice is from this OsStr and starts after an ASCII boundary.
    unsafe { OsStr::from_encoded_bytes_unchecked(&bytes[start..]) }
}
