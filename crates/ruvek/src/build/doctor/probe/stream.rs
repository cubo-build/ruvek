use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{Limits, Outcome, WaitFailure, kill, wait_until};

pub(super) fn run(mut command: Command, limits: Limits) -> Outcome {
    let deadline = Instant::now() + limits.timeout;
    let Ok((mut reader, writer)) = UnixStream::pair() else {
        return Outcome::Failed;
    };
    let stdout = Stdio::from(OwnedFd::from(writer));
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::null())
        .spawn()
    else {
        return Outcome::Failed;
    };
    drop(command);
    let stdout = match read(&mut reader, limits.max_bytes, deadline) {
        Ok(stdout) => stdout,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            kill(&mut child);
            return Outcome::TimedOut;
        }
        Err(_) => {
            kill(&mut child);
            return Outcome::Failed;
        }
    };
    match wait_until(&mut child, deadline, &[], limits) {
        Ok(status) => Outcome::Exited {
            code: status.code(),
            stdout,
            #[cfg(all(test, unix))]
            stderr: Vec::new(),
        },
        Err(WaitFailure::TimedOut) => {
            kill(&mut child);
            Outcome::TimedOut
        }
        Err(WaitFailure::Failed) => {
            kill(&mut child);
            Outcome::Failed
        }
    }
}

fn read(reader: &mut UnixStream, cap: u64, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let count = match prepare_read(reader, remaining).and_then(|()| reader.read(&mut chunk)) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return Ok(bytes);
        }
        if let Some(chunk) = chunk.get(..count) {
            bytes.extend_from_slice(chunk);
        }
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
    }
}

fn prepare_read(reader: &UnixStream, remaining: Duration) -> io::Result<()> {
    match reader.set_read_timeout(Some(remaining)) {
        Err(error) if cfg!(target_os = "macos") && error.kind() == io::ErrorKind::InvalidInput => {
            // INVARIANT: Darwin rejects rearming after peer close, but a nonblocking read can drain queued bytes.
            reader.set_nonblocking(true)
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use super::read;

    #[test]
    fn drains_stdout_after_the_peer_closes() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"disk reading\n").unwrap();
        drop(writer);

        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            read(&mut reader, 1024, deadline).unwrap(),
            b"disk reading\n"
        );
    }
}
