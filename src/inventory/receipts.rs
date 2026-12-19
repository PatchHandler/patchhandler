//! Installer history is never inventory or update authorization.
use std::io;
#[derive(serde::Serialize, Debug)]
pub struct Receipt {
    pub package: String,
    pub version: Option<String>,
    pub installed: Option<u64>,
}
fn valid(id: &str) -> bool {
    id.len() <= 255
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}
#[cfg(any(test, target_os = "macos"))]
fn parse_ids(raw: &str) -> io::Result<Vec<String>> {
    if raw.len() > 4 * 1024 * 1024 {
        return Err(io::Error::other("oversized package list"));
    }
    let mut ids: Vec<_> = raw
        .lines()
        .filter(|id| valid(id))
        .map(str::to_owned)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}
#[cfg(any(test, target_os = "macos"))]
fn parse(id: &str, raw: &str) -> io::Result<Receipt> {
    if !valid(id) || raw.len() > 65536 {
        return Err(io::Error::other("invalid receipt"));
    }
    let field = |name: &str| -> io::Result<Option<&str>> {
        let mut values = raw
            .lines()
            .filter_map(|line| line.strip_prefix(name))
            .map(str::trim);
        let value = values.next();
        if values.next().is_some()
            || value.is_some_and(|v| v.len() > 255 || v.chars().any(char::is_control))
        {
            return Err(io::Error::other("ambiguous receipt field"));
        }
        Ok(value.filter(|v| !v.is_empty()))
    };
    if field("package-id:")? != Some(id) {
        return Err(io::Error::other("receipt identity mismatch"));
    }
    Ok(Receipt {
        package: id.into(),
        version: field("version:")?.map(str::to_owned),
        installed: field("install-time:")?
            .and_then(|v| v.parse().ok())
            .filter(|t| *t > 0),
    })
}
#[cfg(target_os = "macos")]
fn query(args: &[&str], limit: u64) -> io::Result<String> {
    use std::{
        io::{Read, Seek},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let mut output = tempfile::tempfile()?;
    let mut child = Command::new("/usr/sbin/pkgutil")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None)
                if start.elapsed() < Duration::from_secs(15)
                    && output.metadata().is_ok_and(|m| m.len() <= limit) =>
            {
                std::thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other("macOS receipt query failed"));
            }
        }
    }
    output.rewind()?;
    let mut text = String::new();
    output.take(limit + 1).read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(io::Error::other("receipt response too large"));
    }
    Ok(text)
}
pub fn list() -> io::Result<Vec<String>> {
    #[cfg(target_os = "macos")]
    {
        parse_ids(&query(&["--pkgs"], 4 * 1024 * 1024)?)
    }
    #[cfg(not(target_os = "macos"))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Package receipts require macOS",
    ))
}
pub fn read(id: &str) -> io::Result<Receipt> {
    if !valid(id) {
        return Err(io::Error::other("invalid package identifier"));
    }
    #[cfg(target_os = "macos")]
    {
        parse(id, &query(&["--pkg-info", id], 65536)?)
    }
    #[cfg(not(target_os = "macos"))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Package receipts require macOS",
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conservative_receipts() {
        let ids =
            parse_ids("com.test.app\ncom.test.app\n--forget\n../../bad\nfoo bar\norg.test.dev-1\n")
                .unwrap();
        assert_eq!(ids, ["com.test.app", "org.test.dev-1"]);
        let text = "package-id: com.test.app\nversion: 2.0b\nvolume: /\nlocation: Applications\ninstall-time: 1234\n";
        let receipt = parse(&ids[0], text).unwrap();
        assert_eq!(receipt.version.as_deref(), Some("2.0b"));
        assert_eq!(receipt.installed, Some(1234));
        assert!(parse(&ids[1], text).is_err());
        assert!(parse(&ids[0], &format!("{text}version: 9.0")).is_err());
        assert!(read("--forget").is_err());
        assert!(parse("x", "package-id: x").unwrap().version.is_none());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn native_receipt() {
        let ids = list().unwrap();
        assert!(!ids.is_empty());
        let r = read(&ids[0]).unwrap();
        assert_eq!(r.package, ids[0]);
    }
}
