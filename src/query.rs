// Only for read-only queries. An approved installer must never be killed on this timer.
use std::{io, process::Command, time::Instant};

pub(crate) fn run(
    cmd: &mut Command,
    timeout: std::time::Duration,
    limit: usize,
) -> io::Result<std::process::Output> {
    use std::{io::Read, process::Stdio, sync::mpsc, time::Duration};
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let start = Instant::now();
    let result = (|| -> io::Result<_> {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("Missing query output"))?;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout.take(limit as u64 + 1).read_to_end(&mut bytes);
            let _ = tx.send(read.map(|_| bytes));
        })?;
        let timed_out = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "System lookup timed out. Try again.",
            )
        };
        let bytes = rx
            .recv_timeout(timeout.saturating_sub(start.elapsed()))
            .map_err(|err| match err {
                mpsc::RecvTimeoutError::Timeout => timed_out(),
                mpsc::RecvTimeoutError::Disconnected => {
                    io::Error::other("System lookup interrupted")
                }
            })??;
        if bytes.len() > limit {
            return Err(io::Error::other("System lookup response too large."));
        }
        loop {
            if start.elapsed() >= timeout {
                return Err(timed_out());
            }
            if let Some(status) = child.try_wait()? {
                return Ok(std::process::Output {
                    status,
                    stdout: bytes,
                    stderr: Vec::new(),
                });
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() && child.kill().is_ok() {
        let _ = child.wait();
    }
    result
}

#[cfg(all(test, unix))]
#[test]
fn bounded_native_query() -> io::Result<()> {
    use std::time::Duration;
    let timeout = Duration::from_secs(10);
    let echo = || Command::new("/bin/echo");
    let out = run(echo().arg("test"), timeout, 5)?;
    assert!(out.status.success());
    assert_eq!(out.stdout, b"test\n");
    assert!(run(echo().arg("test"), timeout, 4).is_err());
    assert_eq!(
        run(
            Command::new("/bin/sleep").arg("10"),
            Duration::from_millis(100),
            10
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
    Ok(())
}
