use std::collections::BTreeMap;
use std::path::Path;

use crate::shell_words::invocation;

#[derive(Debug)]
pub(super) enum Coverage<'a> {
    Known(CargoCommand<'a>),
    Unknown,
    Unrelated,
}

impl<'a> Coverage<'a> {
    pub(super) fn of(words: &'a [String], aliases: &'a BTreeMap<String, Vec<String>>) -> Self {
        let Some((program, args)) = invocation(words).split_first() else {
            return Self::Unrelated;
        };
        if Path::new(program)
            .file_name()
            .is_some_and(|name| name == "cargo")
        {
            return Self::cargo(args, aliases);
        }
        if !program.contains('/')
            && is_dynamic(program)
            && args.first().is_some_and(|word| is_test_command(word))
        {
            return Self::Unknown;
        }
        Self::Unrelated
    }

    fn cargo(args: &'a [String], aliases: &'a BTreeMap<String, Vec<String>>) -> Self {
        let args = args
            .split_first()
            .filter(|(word, _)| word.starts_with('+'))
            .map_or(args, |(_, rest)| rest);
        let args = match args {
            [word, rest @ ..] if word == "hack" => rest,
            _ => args,
        };
        let Some((verb, rest)) = args.split_first() else {
            return Self::Unrelated;
        };
        if let Some(alias) = aliases.get(verb) {
            return Self::classify(alias.iter().chain(rest), aliases);
        }
        Self::classify(args.iter(), aliases)
    }

    fn classify(
        args: impl Iterator<Item = &'a String> + Clone,
        aliases: &BTreeMap<String, Vec<String>>,
    ) -> Self {
        let mut args = args.map(String::as_str).peekable();
        args.next_if_eq(&"hack");
        match args.next() {
            Some(verb) if is_test_command(verb) => Self::selection(args),
            Some("nextest") if args.next().is_some_and(|word| word == "run") => {
                Self::selection(args)
            }
            Some(verb) if is_opaque_runner(verb) => Self::opaque(args),
            Some(verb) if aliases.contains_key(verb) => Self::Unknown,
            _ => Self::Unrelated,
        }
    }

    fn opaque(args: impl Iterator<Item = &'a str> + Clone) -> Self {
        if let Self::Known(command) = Self::selection(args)
            && (command.all_features || !command.features.is_empty())
        {
            Self::Known(command)
        } else {
            Self::Unknown
        }
    }

    fn selection(args: impl Iterator<Item = &'a str> + Clone) -> Self {
        let options = args.take_while(|word| *word != "--");
        if options.clone().any(is_dynamic) {
            return Self::Unknown;
        }
        Self::Known(CargoCommand::parse(options))
    }
}

fn is_dynamic(word: &str) -> bool {
    word.contains(['$', '`'])
}

fn is_test_command(verb: &str) -> bool {
    matches!(verb, "test" | "t" | "clippy")
}

fn is_opaque_runner(verb: &str) -> bool {
    matches!(
        verb,
        "xtask" | "llvm-cov" | "tarpaulin" | "miri" | "mutants"
    )
}

#[derive(Debug, Default)]
pub(super) struct CargoCommand<'a> {
    pub all_features: bool,
    pub workspace: bool,
    pub packages: Vec<&'a str>,
    pub excluded: Vec<&'a str>,
    pub features: Vec<&'a str>,
    pub manifest: Option<&'a Path>,
}

impl<'a> CargoCommand<'a> {
    fn parse(mut args: impl Iterator<Item = &'a str>) -> Self {
        let mut command = Self::default();
        while let Some(word) = args.next() {
            let (option, inline) = option_value(word);
            match option {
                "--workspace" | "--all" => command.workspace = true,
                "--all-features" | "--each-feature" | "--feature-powerset" => {
                    command.all_features = true;
                }
                "--features" | "-F" => {
                    let features = inline.or_else(|| args.next()).unwrap_or_default();
                    command
                        .features
                        .extend(features.split([',', ' ']).filter(|name| !name.is_empty()));
                }
                "--package" | "-p" => command.packages.extend(inline.or_else(|| args.next())),
                "--exclude" => command.excluded.extend(inline.or_else(|| args.next())),
                "--manifest-path" => {
                    command.manifest = inline.or_else(|| args.next()).map(Path::new);
                }
                _ => {}
            }
        }
        command
    }
}

fn option_value(word: &str) -> (&str, Option<&str>) {
    if let Some((option, value)) = word.split_once('=') {
        return (option, Some(value));
    }
    if let Some((flag, value)) = ["-p", "-F"].into_iter().find_map(|flag| {
        word.strip_prefix(flag)
            .filter(|value| !value.is_empty())
            .map(|value| (flag, value))
    }) {
        return (flag, Some(value));
    }
    (word, None)
}
