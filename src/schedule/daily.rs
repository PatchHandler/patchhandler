//! Settings owns only an exact daily check for the CLI next to this desktop.
#[cfg(any(windows, target_os = "macos", test))]
use super::{Calendar, Result};
#[cfg(any(windows, target_os = "macos", test))]
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub hour: u8,
    pub minute: u8,
}
impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}
impl std::str::FromStr for Time {
    type Err = String;
    fn from_str(value: &str) -> std::result::Result<Self, String> {
        let cal = super::Calendar::parse(value, "24", false).map_err(|e| e.to_string())?;
        Ok(Self {
            hour: cal.hour,
            minute: cal.minute,
        })
    }
}
#[derive(Clone, Copy)]
pub enum Action {
    Status,
    Enable(Time),
    Disable,
}

#[cfg(any(windows, target_os = "macos", test))]
fn calendar(time: Time) -> Result<Calendar> {
    Ok(Calendar::parse(&time.to_string(), "24", false)?.with_refresh(true))
}

#[cfg(any(windows, target_os = "macos", test))]
fn paired(exe: &Path) -> Result<&Path> {
    let root = exe.parent().ok_or("missing application folder")?;
    if !exe.is_absolute()
        || !exe.symlink_metadata()?.is_file()
        || !root.join("catalog/publication.json").is_file()
    {
        return Err("install the complete PatchHandler bundle first".into());
    }
    super::xml(exe.to_str().ok_or("invalid path")?)?;
    Ok(root)
}

#[cfg(windows)]
fn status(exe: &Path, root: &Path) -> Result<Option<Time>> {
    let text = task_command(exe, root, include_str!("status.ps1"))?;
    if text == "off" {
        return Ok(None);
    }
    Ok(Some(text.parse()?))
}

#[cfg(windows)]
const REMOVE_OWNED: &str = concat!(
    "$customCalendar=$true\n$result = . {\n",
    include_str!("status.ps1"),
    "\n}\nif ($result -cne 'owned' -or $folder.GetTask($name).Xml -cne $original) { exit 2 }\n",
    "$folder.DeleteTask($name,0)\n'removed'"
);

#[cfg(windows)]
pub(super) fn remove_owned(exe: &Path, root: &Path) -> Result<()> {
    // The validator returns only from its script block. Keep the same COM session
    // and compare the current registration with the one we validated.
    let script = REMOVE_OWNED;
    if task_command(exe, root, script)? != "removed" {
        return Err("no matching PatchHandler schedule".into());
    }
    Ok(())
}

#[cfg(windows)]
fn task_command(exe: &Path, root: &Path, script: &str) -> Result<String> {
    use std::os::windows::process::CommandExt;
    let shell =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing Windows folder")?)
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let out = std::process::Command::new(shell)
        .creation_flags(0x08000000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("PH_CHECK_EXE", exe)
        .env("PH_CHECK_DIR", root)
        .output()?;
    if !out.status.success() {
        return Err("cannot verify this scheduled task".into());
    }
    Ok(std::str::from_utf8(&out.stdout)?.trim().to_owned())
}

#[cfg(any(target_os = "macos", test))]
fn match_agent(text: &str, exe: &Path, root: &Path) -> Result<Time> {
    let cal = super::owned_mac_agent(
        text,
        exe.to_str().ok_or("invalid path")?,
        root.to_str().ok_or("invalid path")?,
    )?;
    if cal.frequency != 24 || cal.login || !cal.refresh {
        return Err("different LaunchAgent settings".into());
    }
    Ok(Time {
        hour: cal.hour,
        minute: cal.minute,
    })
}

#[cfg(target_os = "macos")]
fn status(exe: &Path, root: &Path) -> Result<Option<Time>> {
    use std::{fs, process::Command};
    let file = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("missing home")?)
        .join("Library/LaunchAgents/com.patchhandler.check.plist");
    let user = Command::new("/usr/bin/id").arg("-u").output()?;
    if !user.status.success() {
        return Err("cannot identify user".into());
    }
    let uid = std::str::from_utf8(&user.stdout)?.trim().parse::<u32>()?;
    if uid == 0 {
        return Err("run as a normal user".into());
    }
    let loaded = Command::new("/bin/launchctl")
        .args(["print", &format!("gui/{uid}/com.patchhandler.check")])
        .output()?
        .status
        .success();
    match file.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !loaded => Ok(None),
        Ok(m) if m.is_file() && m.len() < 65536 && loaded => {
            Ok(Some(match_agent(&fs::read_to_string(file)?, exe, root)?))
        }
        _ => Err("cannot verify active LaunchAgent".into()),
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn run(action: Action) -> Result<Option<Time>> {
    let cli = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "patchhandler.exe"
    } else {
        "patchhandler"
    });
    let root = paired(&cli)?;
    let prior = status(&cli, root)?;
    let expected = match action {
        Action::Status => return Ok(prior),
        Action::Enable(time) if prior.is_none() => {
            super::native_for(Some(&calendar(time)?), true, &cli, root)?;
            Some(time)
        }
        Action::Disable if prior.is_some() => {
            super::native_for(None, true, &cli, root)?;
            None
        }
        _ => return Err("schedule changed, refresh status".into()),
    };
    if status(&cli, root)? != expected {
        return Err("schedule verification failed".into());
    }
    Ok(expected)
}
#[cfg(any(windows, target_os = "macos"))]
pub fn apply(action: Action) -> std::result::Result<Option<Time>, String> {
    run(action).map_err(|e| e.to_string())
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn apply(_: Action) -> std::result::Result<Option<Time>, String> {
    Err("unsupported platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daily_time_preserves_exact_minutes() {
        for input in ["00:00", "09:15", "11:37", "23:59"] {
            assert_eq!(input.parse::<Time>().unwrap().to_string(), input);
        }
        for input in ["09", "9:30", "23:60", "24:00", "00:00:00"] {
            assert!(input.parse::<Time>().is_err());
        }
    }
    #[test]
    fn daily_template_binds_executable_and_refresh() -> Result<()> {
        let exe = Path::new("/Applications/PatchHandler.app/Contents/MacOS/patchhandler");
        let dir = exe.parent().unwrap();
        for (hour, minute) in [(0, 0), (9, 30), (23, 59)] {
            let h = Time { hour, minute };
            let job = calendar(h)?;
            assert_eq!(job.times().collect::<Vec<_>>(), vec![(hour, minute)]);
            let xml = job.windows(
                r"C:\Programs\PatchHandler\patchhandler.exe",
                r"C:\Programs\PatchHandler",
                "S-1-5-21-1",
            )?;
            assert!(xml.contains("<Arguments>scheduled-check --refresh</Arguments>"));
            assert!(!xml.contains("LogonTrigger"));
            let body = job.mac(exe.to_str().unwrap(), dir.to_str().unwrap())?;
            assert_eq!(match_agent(&body, exe, dir)?, h);
            for altered in [
                body.replace("scheduled-check", "check"),
                body.replace("--refresh", ""),
                body.replace("MacOS/patchhandler", "MacOS/other"),
            ] {
                assert!(match_agent(&altered, exe, dir).is_err());
            }
        }
        assert!(
            calendar(Time {
                hour: 24,
                minute: 0
            })
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn requires_sibling_and_catalog() -> Result<()> {
        let d = tempfile::tempdir()?;
        let file = d.path().join("patchhandler");
        assert!(paired(&file).is_err());
        std::fs::write(&file, b"fixture")?;
        assert!(paired(&file).is_err());
        std::fs::create_dir(d.path().join("catalog"))?;
        std::fs::write(d.path().join("catalog/publication.json"), b"fixture")?;
        assert_eq!(paired(&file)?, d.path());
        Ok(())
    }
}
#[cfg(all(test, windows))]
#[test]
fn windows_definition_without_registration() -> Result<()> {
    use std::process::Command;
    let source = include_str!("status.ps1");
    let (init, rest) = source.split_once("$folder =").unwrap();
    let (_, check) = rest.split_once("$def =").unwrap();
    let script = format!(
        r#"{init}
$def=$service.NewTask(0)
$def.XmlText=$env:PH_FIXTURE.Replace('S-1-5-21-123456',$sid)
$job=[PSCustomObject]@{{Enabled=$true;Definition=$def}}
$def ={check}"#
    );
    let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let root = r"C:\Patch Handler";
    let exe = r"C:\Patch Handler\patchhandler.exe";
    let fixture = calendar("09:37".parse()?)?.windows(exe, root, "S-1-5-21-123456")?;
    let probe = |xml: &str, custom: bool| {
        Command::new(&shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("$customCalendar=${custom}\n{script}"),
            ])
            .env("PH_CHECK_DIR", root)
            .env("PH_CHECK_EXE", exe)
            .env("PH_FIXTURE", xml)
            .output()
    };
    let ok = probe(&fixture, false)?;
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(std::str::from_utf8(&ok.stdout)?.trim(), "09:37");
    for other in [
        fixture.replace("patchhandler.exe", "other.exe"),
        fixture.replace(" --refresh", ""),
        fixture.replace("<DaysInterval>1", "<DaysInterval>2"),
    ] {
        assert_eq!(probe(&other, false)?.status.code(), Some(2));
    }
    let custom = Calendar::parse("23:13", "6", true)?.windows(exe, root, "S-1-5-21-123456")?;
    assert_eq!(probe(&custom, false)?.status.code(), Some(2));
    let accepted = probe(&custom, true)?;
    assert_eq!(std::str::from_utf8(&accepted.stdout)?.trim(), "owned");
    for invalid in [
        custom.replace("patchhandler.exe", "other.exe"),
        custom.replace("scheduled-check", "scheduled-check --extra"),
        custom.replace("05:13:00", "05:14:00"),
        custom.replace("LeastPrivilege", "HighestAvailable"),
        custom.replace("PT15M", "PT16M"),
    ] {
        assert_eq!(probe(&invalid, true)?.status.code(), Some(2));
    }
    // Substitute an in-memory folder before any registered task is queried.
    let (_, tail) = REMOVE_OWNED
        .split_once("$folder = $service.GetFolder('\\')")
        .unwrap();
    let mock = format!(
        r#"$customCalendar=$true
$result = . {{
{init}
$def=$service.NewTask(0)
$def.XmlText=$env:PH_FIXTURE.Replace('S-1-5-21-123456',$sid)
$folder=[PSCustomObject]@{{Reads=0}}
$folder | Add-Member ScriptMethod GetTask {{
    $this.Reads++
    $xml = if ($this.Reads -eq 1) {{ 'original' }} else {{ $env:PH_CURRENT }}
    [PSCustomObject]@{{Enabled=$true;Definition=$def;Xml=$xml}}
}}
$folder | Add-Member ScriptMethod DeleteTask {{ 'mock removal' }}
{tail}"#
    );
    for (current, expected) in [("original", 0), ("changed", 2)] {
        let out = Command::new(&shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &mock])
            .env("PH_CHECK_DIR", root)
            .env("PH_CHECK_EXE", exe)
            .env("PH_FIXTURE", &custom)
            .env("PH_CURRENT", current)
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).contains("mock removal"),
            expected == 0
        );
    }
    Ok(())
}
