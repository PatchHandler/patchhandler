//! Settings manages local and online checks for the CLI next to this desktop.
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
use super::{Calendar, Result};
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

#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn calendar(time: Time, options: Options) -> Result<Calendar> {
    Ok(
        Calendar::parse(&time.to_string(), &options.hours.to_string(), options.login)?
            .with_refresh(options.refresh),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub hours: u8,
    pub login: bool,
    pub refresh: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            hours: 24,
            login: false,
            refresh: true,
        }
    }
}
impl Options {
    pub fn next_interval(&mut self) {
        self.hours = match self.hours {
            24 => 12,
            12 => 8,
            8 => 6,
            6 => 4,
            _ => 24,
        };
    }
    fn slots(self, time: Time) -> Vec<String> {
        let Ok(cal) =
            super::Calendar::parse(&time.to_string(), &self.hours.to_string(), self.login)
        else {
            return Vec::new();
        };
        let mut times = cal.times().collect::<Vec<_>>();
        times.sort_unstable();
        times
            .into_iter()
            .map(|(hour, minute)| Time { hour, minute }.to_string())
            .collect()
    }
    pub fn local_times(self, time: Time) -> String {
        self.slots(time).join(", ")
    }
    pub fn label(self) -> String {
        let interval = if self.hours == 24 {
            "Daily".to_owned()
        } else {
            format!("Every {} hours", self.hours)
        };
        if self.login {
            format!("{interval} and at sign-in")
        } else {
            interval
        }
    }
}

/// Excludes executable paths, task owner and native scheduler identifiers.
#[derive(serde::Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Registration {
    Off,
    Scheduled {
        interval_hours: u8,
        local_times: Vec<String>,
        at_sign_in: bool,
        refresh: bool,
    },
}

impl From<Option<(Time, Options)>> for Registration {
    fn from(value: Option<(Time, Options)>) -> Self {
        match value {
            None => Self::Off,
            Some((time, options)) => Self::Scheduled {
                interval_hours: options.hours,
                local_times: options.slots(time),
                at_sign_in: options.login,
                refresh: options.refresh,
            },
        }
    }
}

impl std::fmt::Display for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => write!(f, "Scheduled checks are off."),
            Self::Scheduled {
                local_times,
                at_sign_in,
                refresh,
                ..
            } => write!(
                f,
                "{} at {} local time{}.",
                if *refresh {
                    "Online checks"
                } else {
                    "Local checks"
                },
                local_times.join(", "),
                if *at_sign_in { " and at sign-in" } else { "" }
            ),
        }
    }
}

/// Only inspect the current CLI's registration. Unknown definitions fail closed.
pub fn registration(work: &Path) -> std::result::Result<Registration, String> {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    {
        let cli = std::env::current_exe().map_err(|_| "Cannot identify this CLI.")?;
        status(&cli, work)
            .map(Registration::from)
            .map_err(|_| "Cannot verify the schedule for this installation.".to_owned())
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = work;
        Err("Unsupported platform.".into())
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn normalized(time: Time, options: Options) -> (Time, Options) {
    (
        Time {
            hour: time.hour % options.hours,
            minute: time.minute,
        },
        options,
    )
}

#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn paired(exe: &Path) -> Result<std::path::PathBuf> {
    let root = crate::bundled_data(exe).ok_or("missing application folder")?;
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
fn status(exe: &Path, root: &Path) -> Result<Option<(Time, Options)>> {
    let text = task_command(exe, root, include_str!("status.ps1"))?;
    if text == "off" {
        return Ok(None);
    }
    let fields: Vec<_> = text.split_ascii_whitespace().collect();
    let [time, hours, login, refresh] = fields.as_slice() else {
        return Err("invalid schedule".into());
    };
    let options = Options {
        hours: hours.parse()?,
        refresh: match *refresh {
            "0" => false,
            "1" => true,
            _ => return Err("invalid refresh option".into()),
        },
        login: match *login {
            "0" => false,
            "1" => true,
            _ => return Err("invalid login trigger".into()),
        },
    };
    let time = time.parse()?;
    calendar(time, options)?;
    Ok(Some(normalized(time, options)))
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
fn match_agent(text: &str, exe: &Path, root: &Path) -> Result<(Time, Options)> {
    let cal = super::owned_mac_agent(
        text,
        exe.to_str().ok_or("invalid path")?,
        root.to_str().ok_or("invalid path")?,
    )?;
    Ok(normalized(
        Time {
            hour: cal.hour,
            minute: cal.minute,
        },
        Options {
            hours: cal.frequency,
            login: cal.login,
            refresh: cal.refresh,
        },
    ))
}

#[cfg(target_os = "macos")]
fn status(exe: &Path, root: &Path) -> Result<Option<(Time, Options)>> {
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

#[cfg(target_os = "linux")]
fn status(exe: &Path, root: &Path) -> Result<Option<(Time, Options)>> {
    status_linux(exe, root)
}
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn status_linux(exe: &Path, root: &Path) -> Result<Option<(Time, Options)>> {
    let folder = super::unit_folder()?;
    let (service, timer) = (
        folder.join(super::LINUX_SERVICE),
        folder.join(super::LINUX_TIMER),
    );
    let enabled = std::process::Command::new("/usr/bin/systemctl")
        .args(["--user", "is-enabled", "--quiet", super::LINUX_TIMER])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?
        .success();
    let small = |p: &Path| {
        p.symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() < 65536)
    };
    match (service.symlink_metadata(), timer.symlink_metadata()) {
        (Err(a), Err(b))
            if a.kind() == std::io::ErrorKind::NotFound
                && b.kind() == std::io::ErrorKind::NotFound
                && !enabled =>
        {
            Ok(None)
        }
        _ if enabled && small(&service) && small(&timer) => {
            let cal = super::owned_systemd(
                &std::fs::read_to_string(&service)?,
                &std::fs::read_to_string(&timer)?,
                exe.to_str().ok_or("invalid path")?,
                root.to_str().ok_or("invalid path")?,
            )?;
            Ok(Some(normalized(
                Time {
                    hour: cal.hour,
                    minute: cal.minute,
                },
                Options {
                    hours: cal.frequency,
                    login: cal.login,
                    refresh: cal.refresh,
                },
            )))
        }
        _ => Err("cannot verify the systemd user timer".into()),
    }
}

/// A temporary copy may only see and turn off a schedule it already owns.
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn schedulable(
    prior: Result<Option<(Time, Options)>>,
    exe: &Path,
) -> Result<Option<(Time, Options)>> {
    match prior {
        Ok(Some(found)) => Ok(Some(found)),
        _ if super::temporary_location(exe) => Err(super::TEMPORARY_LOCATION.into()),
        other => other,
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn run(action: Action, options: Options, daily_only: bool) -> Result<Option<(Time, Options)>> {
    let cli = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "patchhandler.exe"
    } else {
        "patchhandler"
    });
    let root = paired(&cli)?;
    let root = root.as_path();
    let prior = schedulable(status(&cli, root), &cli)?;
    if daily_only && prior.is_some_and(|(_, found)| found != Options::default()) {
        return Err("different schedule settings".into());
    }
    let expected = match action {
        Action::Status => return Ok(prior),
        Action::Enable(time) if prior.is_none() => {
            super::native_for(Some(&calendar(time, options)?), true, &cli, root)?;
            Some(normalized(time, options))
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
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn apply(action: Action) -> std::result::Result<Option<Time>, String> {
    run(action, Options::default(), true)
        .map(|v| v.map(|(time, _)| time))
        .map_err(|e| e.to_string())
}
pub fn apply_options(
    action: Action,
    options: Options,
) -> std::result::Result<Option<(Time, Options)>, String> {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    return run(action, options, false).map_err(|e| e.to_string());
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (action, options);
        Err("unsupported platform".into())
    }
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn apply(_: Action) -> std::result::Result<Option<Time>, String> {
    Err("unsupported platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_report_matches_calendar_and_omits_native_details() -> Result<()> {
        assert_eq!(
            serde_json::to_value(Registration::from(None))?,
            serde_json::json!({"state":"off"})
        );
        for refresh in [false, true] {
            let options = Options {
                hours: 6,
                login: true,
                refresh,
            };
            let registration = Registration::from(Some(("23:37".parse()?, options)));
            assert_eq!(
                serde_json::to_value(&registration)?,
                serde_json::json!({
                    "state":"scheduled","interval_hours":6,"local_times":["05:37","11:37","17:37","23:37"],
                    "at_sign_in":true,"refresh":refresh
                })
            );
            assert_eq!(
                registration.to_string().starts_with("Online checks"),
                refresh
            );
            assert!(registration.to_string().ends_with("and at sign-in."));
        }
        Ok(())
    }
    #[test]
    fn online_schedule_round_trip() -> Result<()> {
        let exe = Path::new("/Applications/PH/patchhandler");
        let root = exe.parent().unwrap();
        let mut options = Options::default();
        assert!(!options.login);
        assert_eq!(
            Options {
                hours: 6,
                login: true,
                refresh: true
            }
            .local_times("23:37".parse()?),
            "05:37, 11:37, 17:37, 23:37"
        );
        let time = "23:37".parse::<Time>()?;
        for hours in [24, 12, 8, 6, 4] {
            assert_eq!(options.hours, hours);
            for login in [false, true] {
                options.login = login;
                let job = calendar(time, options)?;
                let body = job.mac(exe.to_str().unwrap(), root.to_str().unwrap())?;
                assert_eq!(match_agent(&body, exe, root)?, normalized(time, options));
                let offline = Options {
                    refresh: false,
                    ..options
                };
                let local =
                    calendar(time, offline)?.mac(exe.to_str().unwrap(), root.to_str().unwrap())?;
                assert!(!local.contains("--refresh"));
                assert_eq!(match_agent(&local, exe, root)?, normalized(time, offline));
            }
            options.next_interval();
        }
        assert_eq!(options.hours, 24);
        assert!(
            calendar(
                time,
                Options {
                    hours: 0,
                    login: false,
                    refresh: true
                }
            )
            .is_err()
        );
        Ok(())
    }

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
            let job = calendar(h, Options::default())?;
            assert_eq!(job.times().collect::<Vec<_>>(), vec![(hour, minute)]);
            let xml = job.windows(
                r"C:\Programs\PatchHandler\patchhandler.exe",
                r"C:\Programs\PatchHandler",
                "S-1-5-21-1",
            )?;
            assert!(xml.contains("<Arguments>scheduled-check --refresh</Arguments>"));
            assert!(!xml.contains("LogonTrigger"));
            let body = job.mac(exe.to_str().unwrap(), dir.to_str().unwrap())?;
            assert_eq!(match_agent(&body, exe, dir)?, (h, Options::default()));
            for altered in [
                body.replace("scheduled-check", "check"),
                body.replace("--refresh", ""),
                body.replace("MacOS/patchhandler", "MacOS/other"),
            ] {
                assert!(match_agent(&altered, exe, dir).is_err());
            }
        }
        assert!(
            calendar(
                Time {
                    hour: 24,
                    minute: 0
                },
                Options::default()
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn temporary_copy_explains_the_move_but_can_turn_off_its_schedule() -> Result<()> {
        let moved = Path::new("/Applications/PatchHandler.app/Contents/MacOS/patchhandler");
        let temporary = Path::new(
            "/private/var/folders/ab/cd/T/AppTranslocation/0A1B/d/PatchHandler.app/Contents/MacOS/patchhandler",
        );
        let owned = Some(("09:00".parse::<Time>()?, Options::default()));
        assert_eq!(schedulable(Ok(None), moved)?, None);
        assert_eq!(schedulable(Ok(owned), moved)?, owned);
        assert_eq!(
            schedulable(Err("mismatch".into()), moved)
                .unwrap_err()
                .to_string(),
            "mismatch"
        );
        assert_eq!(schedulable(Ok(owned), temporary)?, owned);
        for prior in [Ok(None), Err("mismatch".into())] {
            assert_eq!(
                schedulable(prior, temporary).unwrap_err().to_string(),
                crate::schedule::TEMPORARY_LOCATION
            );
        }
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
    let fixture =
        calendar("09:37".parse()?, Options::default())?.windows(exe, root, "S-1-5-21-123456")?;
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
    assert_eq!(std::str::from_utf8(&ok.stdout)?.trim(), "09:37 24 0 1");
    let online = Calendar::parse("23:13", "6", true)?
        .with_refresh(true)
        .windows(exe, root, "S-1-5-21-123456")?;
    let detected = probe(&online, false)?;
    assert_eq!(std::str::from_utf8(&detected.stdout)?.trim(), "05:13 6 1 1");
    for other in [
        fixture.replace("patchhandler.exe", "other.exe"),
        fixture.replace(" --refresh", " --unexpected"),
        fixture.replace("<DaysInterval>1", "<DaysInterval>2"),
    ] {
        assert_eq!(probe(&other, false)?.status.code(), Some(2));
    }
    let custom = Calendar::parse("23:13", "6", true)?.windows(exe, root, "S-1-5-21-123456")?;
    assert_eq!(
        std::str::from_utf8(&probe(&custom, false)?.stdout)?.trim(),
        "05:13 6 1 0"
    );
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
