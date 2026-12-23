//! Open PatchHandler at sign-in. Off unless the person turns it on in Settings.
//!
//! Windows: a value named `PatchHandler` under the current user's
//! `Software\Microsoft\Windows\CurrentVersion\Run` key. macOS: a LaunchAgent at
//! `~/Library/LaunchAgents/com.patchhandler.desktop.plist` that launchd loads at the next
//! sign-in. Linux: an XDG autostart entry at `~/.config/autostart/patchhandler.desktop`. All
//! start the app with `--at-sign-in`, which opens it in the notification area or
//! menu bar instead of in front. No administrator rights, service or shell command is involved.
//! Only an entry this module wrote for this exact copy of the app counts as on; one written for
//! another copy is reported so the person can replace or remove it.
use std::io;
use std::path::Path;

/// The argument the sign-in entry passes, so the app starts in the background.
pub const AT_SIGN_IN: &str = "--at-sign-in";
#[cfg(any(target_os = "macos", test))]
const LABEL: &str = "com.patchhandler.desktop";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Off,
    /// On, for this copy of the app.
    On,
    /// An entry exists for a different path, for example an older copy.
    OtherCopy,
}

#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn checked(exe: &Path) -> io::Result<String> {
    let text = exe
        .to_str()
        .ok_or_else(|| io::Error::other("The app path is not valid text."))?;
    if !exe.is_absolute() || text.chars().any(char::is_control) {
        return Err(io::Error::other(
            "The app path must be absolute, without control characters.",
        ));
    }
    if crate::schedule::temporary_location(exe) {
        return Err(io::Error::other(crate::schedule::TEMPORARY_LOCATION));
    }
    Ok(text.to_string())
}

/// The Run value: the quoted app path and the background argument.
#[cfg(any(windows, test))]
fn windows_command(exe: &Path) -> io::Result<String> {
    let text = checked(exe)?;
    if text.contains('"') {
        return Err(io::Error::other("The app path cannot contain quotes."));
    }
    Ok(format!("\"{text}\" {AT_SIGN_IN}"))
}

#[cfg(any(target_os = "macos", test))]
fn plist_text(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The LaunchAgent: run this copy once at sign-in, in the graphical session only.
#[cfg(any(target_os = "macos", test))]
fn mac_agent(exe: &Path) -> io::Result<String> {
    let text = checked(exe)?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{}</string><string>{AT_SIGN_IN}</string></array>
<key>RunAtLoad</key><true/>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"#,
        plist_text(&text)
    ))
}

/// The XDG autostart entry. Paths needing Exec escaping are refused rather than escaped.
#[cfg(any(target_os = "linux", test))]
fn linux_entry(exe: &Path) -> io::Result<String> {
    let text = checked(exe)?;
    if !text.starts_with('/') || text.contains(['"', '`', '$', '\\', '%']) {
        return Err(io::Error::other(
            "The app path cannot contain quotes, $, `, \\ or %.",
        ));
    }
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=PatchHandler\nComment=Opens PatchHandler in the background at sign-in\nExec=\"{text}\" {AT_SIGN_IN}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    ))
}

#[cfg(any(target_os = "linux", test))]
fn linux_state(existing: Option<&str>, exe: &Path) -> State {
    match existing {
        None => State::Off,
        Some(text) if linux_entry(exe).is_ok_and(|ours| ours == text) => State::On,
        Some(_) => State::OtherCopy,
    }
}

/// Reads an existing entry: ours for this copy, ours for another copy, or anything else.
#[cfg(any(target_os = "macos", test))]
fn mac_state(existing: Option<&str>, exe: &Path) -> State {
    match existing {
        None => State::Off,
        Some(text) if mac_agent(exe).is_ok_and(|ours| ours == text) => State::On,
        Some(_) => State::OtherCopy,
    }
}

#[cfg(any(windows, test))]
fn windows_state(existing: Option<&str>, exe: &Path) -> State {
    match existing {
        None => State::Off,
        Some(text) if windows_command(exe).is_ok_and(|ours| ours == text) => State::On,
        Some(_) => State::OtherCopy,
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use winreg::{RegKey, enums::*};
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const NAME: &str = "PatchHandler";

    fn existing() -> io::Result<Option<String>> {
        let key = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN, KEY_READ) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        match key.get_value::<String, _>(NAME) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn state(exe: &Path) -> io::Result<State> {
        Ok(windows_state(existing()?.as_deref(), exe))
    }
    pub fn enable(exe: &Path) -> io::Result<()> {
        let command = windows_command(exe)?;
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN)?;
        key.set_value(NAME, &command)
    }
    pub fn disable() -> io::Result<()> {
        match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN, KEY_SET_VALUE) {
            Ok(key) => match key.delete_value(NAME) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::path::PathBuf;

    fn path() -> io::Result<PathBuf> {
        let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME missing"))?;
        Ok(PathBuf::from(home).join(format!("Library/LaunchAgents/{LABEL}.plist")))
    }
    pub fn state(exe: &Path) -> io::Result<State> {
        let path = path()?;
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::Off),
            Err(e) => Err(e),
            Ok(meta) if !meta.is_file() || meta.len() > 65536 => Ok(State::OtherCopy),
            Ok(_) => Ok(mac_state(Some(&std::fs::read_to_string(&path)?), exe)),
        }
    }
    /// Written now, loaded by launchd at the next sign-in; nothing starts immediately.
    pub fn enable(exe: &Path) -> io::Result<()> {
        let text = mac_agent(exe)?;
        let path = path()?;
        let folder = path
            .parent()
            .ok_or_else(|| io::Error::other("no LaunchAgents folder"))?;
        std::fs::create_dir_all(folder)?;
        let mut file = tempfile::Builder::new()
            .prefix(".patchhandler-")
            .tempfile_in(folder)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
        file.persist(&path).map_err(|e| e.error)?;
        Ok(())
    }
    pub fn disable() -> io::Result<()> {
        match std::fs::remove_file(path()?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
use linux_platform as platform;

#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod linux_platform {
    use super::*;
    use std::path::PathBuf;

    fn path() -> io::Result<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| io::Error::other("HOME missing"))?;
        Ok(config.join("autostart/patchhandler.desktop"))
    }
    pub fn state(exe: &Path) -> io::Result<State> {
        let path = path()?;
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::Off),
            Err(e) => Err(e),
            Ok(meta) if !meta.is_file() || meta.len() > 65536 => Ok(State::OtherCopy),
            Ok(_) => Ok(linux_state(Some(&std::fs::read_to_string(&path)?), exe)),
        }
    }
    pub fn enable(exe: &Path) -> io::Result<()> {
        let text = linux_entry(exe)?;
        let path = path()?;
        let folder = path
            .parent()
            .ok_or_else(|| io::Error::other("no autostart folder"))?;
        std::fs::create_dir_all(folder)?;
        let mut file = tempfile::Builder::new()
            .prefix(".patchhandler-")
            .tempfile_in(folder)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
        file.persist(&path).map_err(|e| e.error)?;
        Ok(())
    }
    pub fn disable() -> io::Result<()> {
        match std::fs::remove_file(path()?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use super::*;
    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Opening at sign-in is for Windows, macOS and Linux.",
        )
    }
    pub fn state(_: &Path) -> io::Result<State> {
        Ok(State::Off)
    }
    pub fn enable(_: &Path) -> io::Result<()> {
        Err(unsupported())
    }
    pub fn disable() -> io::Result<()> {
        Ok(())
    }
}

/// Whether this copy opens at sign-in.
pub fn state(exe: &Path) -> io::Result<State> {
    platform::state(exe)
}

/// Opens this copy at every sign-in, replacing an entry for another copy.
pub fn enable(exe: &Path) -> io::Result<()> {
    platform::enable(exe)
}

/// Stops opening at sign-in. Removing an entry that is not there is fine.
pub fn disable() -> io::Result<()> {
    platform::disable()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_entry_is_the_quoted_path_and_the_background_argument() {
        let exe = Path::new(r"C:\Program Files\PatchHandler\PatchHandler.exe");
        if cfg!(windows) {
            assert_eq!(
                windows_command(exe).unwrap(),
                r#""C:\Program Files\PatchHandler\PatchHandler.exe" --at-sign-in"#
            );
            assert_eq!(windows_state(None, exe), State::Off);
            assert_eq!(
                windows_state(Some(&windows_command(exe).unwrap()), exe),
                State::On
            );
            assert_eq!(
                windows_state(Some(r#""C:\Old\PatchHandler.exe" --at-sign-in"#), exe),
                State::OtherCopy
            );
            assert!(windows_command(Path::new(r#"C:\a"b\PatchHandler.exe"#)).is_err());
        }
        assert!(
            windows_command(Path::new("PatchHandler.exe")).is_err(),
            "relative"
        );
    }

    #[test]
    fn mac_agent_runs_this_copy_once_at_sign_in() {
        let exe =
            Path::new("/Applications/Patch & Handler.app/Contents/MacOS/patchhandler-desktop");
        if !exe.is_absolute() {
            return; // Windows does not treat Unix paths as absolute.
        }
        let plist = mac_agent(exe).unwrap();
        assert!(plist.contains("<string>/Applications/Patch &amp; Handler.app/Contents/MacOS/patchhandler-desktop</string><string>--at-sign-in</string>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains("<string>Aqua</string>"));
        assert!(!plist.contains("StartInterval") && !plist.contains("KeepAlive"));
        assert_eq!(mac_state(Some(&plist), exe), State::On);
        assert_eq!(
            mac_state(Some("<plist>other</plist>"), exe),
            State::OtherCopy
        );
        assert_eq!(mac_state(None, exe), State::Off);
        let moved = Path::new(
            "/private/var/folders/ab/cd/T/AppTranslocation/0A1B/d/PatchHandler.app/Contents/MacOS/patchhandler-desktop",
        );
        assert!(mac_agent(moved).is_err(), "a temporary copy disappears");
    }

    #[test]
    fn linux_autostart_runs_this_copy_in_the_background() {
        let exe = Path::new("/opt/PatchHandler/patchhandler-desktop");
        if !exe.is_absolute() {
            return; // Windows does not treat Unix paths as absolute.
        }
        let entry = linux_entry(exe).unwrap();
        assert!(entry.contains("Exec=\"/opt/PatchHandler/patchhandler-desktop\" --at-sign-in\n"));
        assert_eq!(linux_state(Some(&entry), exe), State::On);
        assert_eq!(
            linux_state(Some("[Desktop Entry]\nExec=/old/x\n"), exe),
            State::OtherCopy
        );
        for bad in [
            "/opt/$x/app",
            "/opt/a%u/app",
            "/opt/a\"b/app",
            "/opt/`id`/app",
        ] {
            assert!(linux_entry(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn control_characters_are_refused() {
        let bad = if cfg!(windows) {
            r"C:\a\x".to_string() + "\n" + "b.exe"
        } else {
            "/a/x\nb".to_string()
        };
        assert!(checked(Path::new(&bad)).is_err());
    }
}
