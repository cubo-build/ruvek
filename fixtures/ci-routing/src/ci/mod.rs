#[allow(dead_code)]
pub(crate) mod cargo_command;
mod shell_invocation;

/// Wrapper enum bridging `pub(super)` transferred `shell_invocation::ShellInvocation`
/// without mutating the mechanically transferred W13 module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellCall<'a> {
    Inline(&'a str),
    ScriptFile(&'a str),
    Unknown,
}

pub(crate) fn parse_shell_call(words: &[String]) -> Option<ShellCall<'_>> {
    shell_invocation::shell_invocation(words).map(|call| match call {
        shell_invocation::ShellInvocation::Inline(cmd) => ShellCall::Inline(cmd),
        shell_invocation::ShellInvocation::ScriptFile(path) => ShellCall::ScriptFile(path),
        shell_invocation::ShellInvocation::Unknown => ShellCall::Unknown,
    })
}

pub(crate) fn command_enables_noexec(words: &[String]) -> bool {
    shell_invocation::enables_noexec(words)
}
