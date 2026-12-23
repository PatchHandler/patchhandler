//! User-level calendar jobs. Fixed actions with optional signed metadata refresh.
use std::{fs, io, path::Path};
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
use std::{io::Write, process::Command};
mod additional;
pub use additional::Additional;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn guard(dir: &Path) -> io::Result<crate::ProfileLock> {
    lock(dir, "activity.lock")
}

fn lock(dir: &Path, name: &str) -> io::Result<crate::ProfileLock> {
    fs::create_dir_all(dir)?;
    let file = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(name))?;
    match file.try_lock() {
        Ok(()) => Ok(crate::ProfileLock(file)),
        Err(fs::TryLockError::WouldBlock) => {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "profile busy"))
        }
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Only a scheduled scan may wait for the profile. Hold a separate lock
/// while waiting and scanning so duplicate triggers never queue another scan.
pub fn scheduled_guard(dir: &Path) -> io::Result<(crate::ProfileLock, crate::ProfileLock)> {
    wait_for_scan(dir, std::thread::sleep)
}

fn wait_for_scan(
    dir: &Path,
    mut wait: impl FnMut(std::time::Duration),
) -> io::Result<(crate::ProfileLock, crate::ProfileLock)> {
    let scheduled = lock(dir, "scheduled.lock")?;
    for seconds in [1, 2, 4] {
        match guard(dir) {
            Ok(activity) => return Ok((activity, scheduled)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(std::time::Duration::from_secs(seconds))
            }
            Err(e) => return Err(e),
        }
    }
    Ok((guard(dir)?, scheduled))
}

/// Background refresh outcome shared by native scheduled jobs and the desktop timer.
/// Callers hold the profile activity guard through recording and notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Background {
    Offline,
    NoMatches,
    PackagesOnly,
    Deferred(power::Deferral),
    Refreshed,
    Failed,
}

impl Background {
    pub fn refresh(folder: &Path, cache: &Path, inventory: &crate::inventory::Inventory) -> Self {
        Self::refresh_for(cache, inventory, None, |ids, packages| {
            crate::publication::catalog::refresh_background(folder, cache, ids, packages)
        })
    }
    pub fn desktop_refresh(
        folder: &Path,
        cache: &Path,
        inventory: &crate::inventory::Inventory,
        run_daily: bool,
    ) -> Self {
        Self::refresh_for(cache, inventory, Some(run_daily), |ids, packages| {
            crate::publication::catalog::refresh_background(folder, cache, ids, packages)
        })
    }
    fn refresh_for(
        cache: &Path,
        inventory: &crate::inventory::Inventory,
        desktop: Option<bool>,
        refresh: impl FnOnce(&[&str], bool) -> Result<()>,
    ) -> Self {
        let ids = inventory
            .instances
            .iter()
            .filter_map(|item| item.id)
            .collect::<Vec<_>>();
        let packages = crate::preferences::Preferences::load(cache).is_ok_and(|p| match desktop {
            None => p.daily_more_apps,
            Some(run_daily) => p.more_apps || (run_daily && p.daily_more_apps),
        });
        if ids.is_empty() && !packages {
            Self::NoMatches
        } else if let Some(reason) = power::deferred(cache) {
            Self::Deferred(reason)
        } else if refresh(&ids, packages).is_err() {
            Self::Failed
        } else if ids.is_empty() {
            Self::PackagesOnly
        } else {
            Self::Refreshed
        }
    }

    pub fn finish(
        self,
        cache: &Path,
        now: u64,
        report: &crate::report::Report,
    ) -> Result<(crate::report::Event, alerts::Outcome, bool)> {
        use crate::report;
        let event = match self {
            Self::Offline => report::record(cache, "scheduled-check", now, report),
            Self::NoMatches | Self::PackagesOnly => {
                report::record(cache, "scheduled-no-matches", now, report)
            }
            Self::Deferred(reason) => report::record_deferred(cache, now, report, reason),
            Self::Refreshed => report::record(cache, "scheduled-refreshed", now, report),
            Self::Failed => report::record(cache, "scheduled-refresh-failed", now, report),
        }?;
        #[cfg(any(windows, target_os = "macos"))]
        if report.additional.packages.is_some() && report.additional.save(cache, &event).is_err() {
            eprintln!("Check saved. Scheduled suggestions unavailable.");
        }
        let notification = alerts::notify(cache, report, now).unwrap_or_else(|e| {
            eprintln!("Check saved. Notification status unavailable. {e}");
            alerts::Outcome::Unavailable
        });
        let saved = report::record_notification(cache, &event, notification).is_ok();
        Ok((event, notification, saved))
    }
}

#[test]
fn background_history_tracks_alerts_and_deferrals() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let report = crate::report::Report {
        inventory: crate::inventory::Inventory {
            instances: vec![],
            unreadable: 0,
        },
        additional: Default::default(),
        assessments: vec![],
    };
    let empty = Background::refresh(dir, dir, &report.inventory);
    assert_eq!(empty, Background::NoMatches);
    for (i, mode) in [
        empty,
        Background::Deferred(power::Deferral::Battery),
        Background::Failed,
        Background::Refreshed,
        Background::Offline,
    ]
    .into_iter()
    .enumerate()
    {
        let (event, outcome, saved) = mode.finish(dir, 100 + i as u64, &report)?;
        assert!(saved);
        assert_eq!(outcome, alerts::Outcome::Disabled);
        let events = crate::report::history(dir)?;
        assert_eq!(events.len(), i + 1);
        assert_eq!(events[i].operation, event.operation);
        assert_eq!(events[i].notification, Some(outcome));
        assert_eq!(
            events[i].refresh_deferred,
            (i == 1).then_some(power::Deferral::Battery)
        );
    }
    Ok(())
}

/// Best-effort wakeup for an existing desktop. No UI launch or inventory payload.
pub fn notify_desktop(root: &Path) -> io::Result<()> {
    let dir = root.join("desktop-activation");
    match dir.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(io::Error::other("unexpected desktop activation directory")),
    }
    let _signal = tempfile::Builder::new()
        .prefix("checked-")
        .tempfile_in(dir)?;
    Ok(())
}

#[derive(Debug)]
pub struct Calendar {
    hour: u8,
    minute: u8,
    frequency: u8,
    login: bool,
    refresh: bool,
}
impl Calendar {
    pub fn parse(time: &str, hours: &str, login: bool) -> Result<Self> {
        let (h, m) = time.split_once(':').ok_or("expected HH:MM")?;
        if h.len() != 2 || m.len() != 2 || !h.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
            return Err("expected HH:MM".into());
        }
        let hour = h.parse()?;
        let minute = m.parse()?;
        let frequency = hours.parse()?;
        if hour > 23 || minute > 59 || !matches!(frequency, 4 | 6 | 8 | 12 | 24) {
            return Err("use local HH:MM and 4, 6, 8, 12 or 24 hours".into());
        }
        Ok(Self {
            hour,
            minute,
            frequency,
            login,
            refresh: false,
        })
    }
    pub fn with_refresh(mut self, enabled: bool) -> Self {
        self.refresh = enabled;
        self
    }
    fn times(&self) -> impl Iterator<Item = (u8, u8)> + '_ {
        (0..(24 / self.frequency)).map(|n| ((self.hour + n * self.frequency) % 24, self.minute))
    }
    /// Suggest a preview only when every fixed check would be muted.
    pub fn alert_time_suggestion(
        &self,
        prefs: crate::preferences::Preferences,
    ) -> Option<daily::Time> {
        ((prefs.update_alerts || prefs.security_alerts)
            && self.times().all(|(hour, _)| prefs.quiet_at(hour)))
        .then(|| daily::Time {
            hour: prefs.quiet_hours()[1],
            minute: self.minute,
        })
    }
    /// Only fixed local times can be predicted. Login and delayed runs
    /// use the actual local hour when requesting a notification.
    pub fn quiet_warning(&self, prefs: crate::preferences::Preferences) -> Option<String> {
        if !(prefs.update_alerts || prefs.security_alerts) {
            return None;
        }
        let muted = self
            .times()
            .filter(|(hour, _)| prefs.quiet_at(*hour))
            .count();
        if muted == 0 {
            return None;
        }
        let [start, end] = prefs.quiet_hours();
        let count = self.times().count();
        let which = if count == 1 {
            "This check falls".to_owned()
        } else if count == muted {
            "All scheduled times fall".to_owned()
        } else {
            format!("{muted} of {count} scheduled times fall")
        };
        let options = if let Some(time) = self.alert_time_suggestion(prefs) {
            format!("For alerts, try {time} after quiet hours.")
        } else {
            let mut allowed = self
                .times()
                .filter(|(hour, _)| !prefs.quiet_at(*hour))
                .collect::<Vec<_>>();
            allowed.sort_unstable();
            let hours = allowed
                .into_iter()
                .map(|(h, m)| format!("{h:02}:{m:02}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("Checks outside quiet hours run at {hours}.")
        };
        Some(format!(
            "{which} in quiet hours ({start:02}:00 to {end:02}:00). Checks still run. {options}"
        ))
    }
    pub fn description(&self) -> String {
        let times = self
            .times()
            .map(|(h, m)| format!("{h:02}:{m:02}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "Local calendar times {times} | login {} | {}",
            self.login,
            if self.refresh {
                "GitHub can observe requested platform and mapped product IDs. No installed versions are sent."
            } else {
                "offline checks only"
            }
        )
    }
    #[cfg(any(windows, test))]
    fn windows(&self, exe: &str, root: &str, sid: &str) -> Result<String> {
        if !sid.starts_with("S-1-") || !sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
            return Err("invalid user identifier".into());
        }
        let exe = xml(exe)?;
        let root = xml(root)?;
        let refresh = if self.refresh { " --refresh" } else { "" };
        let mut triggers = String::new();
        if self.login {
            triggers.push_str(&format!(
                "<LogonTrigger><UserId>{sid}</UserId></LogonTrigger>"
            ))
        }
        for (h, m) in self.times() {
            triggers.push_str(&format!("<CalendarTrigger><StartBoundary>2020-01-01T{h:02}:{m:02}:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"));
        }
        Ok(format!(
            r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>PatchHandler local software check</Description></RegistrationInfo>
<Triggers>{triggers}</Triggers>
<Principals><Principal id="User"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT15M</ExecutionTimeLimit></Settings>
<Actions Context="User"><Exec><Command>{exe}</Command><Arguments>scheduled-check{refresh}</Arguments><WorkingDirectory>{root}</WorkingDirectory></Exec></Actions>
</Task>"#
        ))
    }
    #[cfg(any(target_os = "macos", test))]
    fn mac(&self, exe: &str, root: &str) -> Result<String> {
        let exe = xml(exe)?;
        let root = xml(root)?;
        let mut times = String::new();
        for (h, m) in self.times() {
            times.push_str(&format!("<dict><key>Hour</key><integer>{h}</integer><key>Minute</key><integer>{m}</integer></dict>"));
        }
        let login = self.login;
        let refresh = if self.refresh {
            "<string>--refresh</string>"
        } else {
            ""
        };
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.patchhandler.check</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>scheduled-check</string>{refresh}</array>
<key>WorkingDirectory</key><string>{root}</string>
<key>RunAtLoad</key><{login}/>
<key>StartCalendarInterval</key><array>{times}</array>
</dict></plist>"#
        ))
    }
    /// A systemd user service and timer: the same fixed check at the same local times, plus
    /// two minutes after sign-in when chosen. Missed runs catch up (`Persistent=true`).
    #[cfg(any(target_os = "linux", test))]
    fn systemd(&self, exe: &str, root: &str) -> Result<(String, String)> {
        let exe = unit_path(exe)?;
        let root = unit_path(root)?;
        let refresh = if self.refresh { " --refresh" } else { "" };
        let service = format!(
            "[Unit]\nDescription=PatchHandler local software check\n\n[Service]\nType=oneshot\nWorkingDirectory={root}\nExecStart=\"{exe}\" scheduled-check{refresh}\nTimeoutStartSec=15min\n"
        );
        let mut timer = String::from(
            "[Unit]\nDescription=PatchHandler local software check times\n\n[Timer]\n",
        );
        for (h, m) in self.times() {
            timer.push_str(&format!("OnCalendar=*-*-* {h:02}:{m:02}:00\n"));
        }
        if self.login {
            timer.push_str("OnStartupSec=2min\n");
        }
        timer.push_str("Persistent=true\n\n[Install]\nWantedBy=timers.target\n");
        Ok((service, timer))
    }
}

/// A path systemd takes literally: absolute, no specifiers, quotes, escapes or control characters.
#[cfg(any(target_os = "linux", test))]
fn unit_path(value: &str) -> Result<String> {
    if !value.starts_with('/')
        || value.trim() != value
        || value.contains(['%', '"', '\\', '$'])
        || value.chars().any(char::is_control)
    {
        return Err("unsupported scheduler path".into());
    }
    Ok(value.to_owned())
}

/// Accept only our exact generated units for this executable and directory.
#[cfg(any(target_os = "linux", test))]
fn owned_systemd(service: &str, timer: &str, exe: &str, work: &str) -> Result<Calendar> {
    if service.len() > 65536 || timer.len() > 65536 {
        return Err("unexpected unit size".into());
    }
    let times: Vec<&str> = timer
        .lines()
        .filter_map(|l| l.strip_prefix("OnCalendar=*-*-* "))
        .collect();
    let first = times.first().ok_or("missing calendar")?;
    let time = first.strip_suffix(":00").ok_or("unexpected calendar")?;
    let count = u8::try_from(times.len())?;
    if count == 0 || 24 % count != 0 {
        return Err("unexpected calendar".into());
    }
    let calendar = Calendar::parse(
        time,
        &(24 / count).to_string(),
        timer.lines().any(|l| l == "OnStartupSec=2min"),
    )?
    .with_refresh(
        service
            .lines()
            .any(|l| l.ends_with(" scheduled-check --refresh")),
    );
    if calendar.systemd(exe, work)? != (service.to_owned(), timer.to_owned()) {
        return Err("schedule was not created by this installation".into());
    }
    Ok(calendar)
}
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
fn xml(value: &str) -> Result<String> {
    if value.is_empty() || value.contains(['%', '"']) || value.chars().any(char::is_control) {
        return Err("unsupported scheduler path".into());
    }
    Ok(value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}

/// Shown when macOS runs a downloaded app from a temporary read-only copy.
pub const TEMPORARY_LOCATION: &str = "macOS is running PatchHandler from a temporary location. Quit PatchHandler, move it to Applications with Finder, then open it there to schedule checks.";

/// App Translocation paths disappear, so a job registered there would break.
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
pub(crate) fn temporary_location(exe: &Path) -> bool {
    (exe.starts_with("/private/var/folders") || exe.starts_with("/var/folders"))
        && exe
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation")
}

/// Accept only our exact generated XML for this executable and directory.
#[cfg(any(target_os = "macos", test))]
fn owned_mac_agent(text: &str, exe: &str, work: &str) -> Result<Calendar> {
    if text.len() > 65536 {
        return Err("unexpected LaunchAgent size".into());
    }
    let integer = |key: &str| -> Result<u8> {
        let prefix = format!("<key>{key}</key><integer>");
        let value = text
            .split_once(&prefix)
            .and_then(|(_, rest)| rest.split_once("</integer>"))
            .map(|(value, _)| value)
            .ok_or("missing calendar field")?;
        Ok(value.parse()?)
    };
    let count = text.matches("<key>Hour</key>").count();
    let frequency = match count {
        1 => 24,
        2 => 12,
        3 => 8,
        4 => 6,
        6 => 4,
        _ => return Err("unexpected calendar".into()),
    };
    let calendar = Calendar::parse(
        &format!("{:02}:{:02}", integer("Hour")?, integer("Minute")?),
        &frequency.to_string(),
        text.contains("<key>RunAtLoad</key><true/>"),
    )?
    .with_refresh(text.contains("<string>--refresh</string>"));
    if calendar.mac(exe, work)? != text {
        return Err("LaunchAgent does not match this PatchHandler executable and settings".into());
    }
    Ok(calendar)
}

pub mod alerts;
pub mod daily;
pub mod power;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub fn native(job: Option<&Calendar>, apply: bool, work: &Path) -> Result<String> {
    native_for(job, apply, &std::env::current_exe()?, work)
}
/// Writes a UTF-16 task definition and closes it. schtasks opens the file
/// without write sharing, so an open handle makes registration fail. The
/// returned path is removed when it drops.
#[cfg(windows)]
fn task_definition(body: &str) -> Result<tempfile::TempPath> {
    let mut file = tempfile::Builder::new().suffix(".xml").tempfile()?;
    let bytes: Vec<_> = std::iter::once(0xfeffu16)
        .chain(body.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    Ok(file.into_temp_path())
}
#[cfg(windows)]
fn native_for(job: Option<&Calendar>, apply: bool, exe: &Path, work: &Path) -> Result<String> {
    use std::os::windows::process::CommandExt;
    let system =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing Windows folder")?)
            .join("System32");
    let user = Command::new(system.join("whoami.exe"))
        .creation_flags(0x08000000)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !user.status.success() {
        return Err("cannot determine task user".into());
    }
    let line = String::from_utf8_lossy(&user.stdout);
    let sid = line
        .trim()
        .rsplit_once(',')
        .ok_or("missing SID")?
        .1
        .trim_matches('"');
    let name = format!("PatchHandler-Check-{sid}");
    let mut cmd = Command::new(system.join("schtasks.exe"));
    cmd.creation_flags(0x08000000)
        .stdin(std::process::Stdio::null());
    if let Some(calendar) = job {
        let body = calendar.windows(
            exe.to_str().ok_or("invalid executable path")?,
            work.to_str().ok_or("invalid working directory")?,
            sid,
        )?;
        if !apply {
            return Ok(body);
        }
        let file = task_definition(&body)?;
        if !cmd
            .args(["/Create", "/TN", &name, "/XML"])
            .arg(&file)
            .status()?
            .success()
        {
            return Err("task creation failed. Remove an existing PatchHandler check before changing its times.".into());
        }
        Ok("Registered current-user task".into())
    } else {
        if !apply {
            return Ok(name);
        }
        daily::remove_owned(exe, work)?;
        Ok("Removed current-user task".into())
    }
}
#[cfg(target_os = "macos")]
fn native_for(job: Option<&Calendar>, apply: bool, exe: &Path, work: &Path) -> Result<String> {
    let root = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("missing home")?)
        .join("Library/LaunchAgents");
    let path = root.join("com.patchhandler.check.plist");
    let uid = Command::new("/usr/bin/id").arg("-u").output()?;
    if !uid.status.success() {
        return Err("cannot determine user".into());
    }
    let uid = String::from_utf8(uid.stdout)?.trim().parse::<u32>()?;
    if uid == 0 {
        return Err("run as a normal user".into());
    }
    let domain = format!("gui/{uid}");
    let mut cmd = Command::new("/bin/launchctl");
    if let Some(calendar) = job {
        if temporary_location(exe) {
            return Err(TEMPORARY_LOCATION.into());
        }
        let body = calendar.mac(
            exe.to_str().ok_or("invalid executable path")?,
            work.to_str().ok_or("invalid working directory")?,
        )?;
        if !apply {
            return Ok(body);
        }
        fs::create_dir_all(&root)?;
        let mut f = tempfile::NamedTempFile::new_in(root)?;
        f.write_all(body.as_bytes())?;
        f.as_file().sync_all()?;
        f.persist_noclobber(&path)?;
        if !cmd
            .args(["bootstrap", &domain])
            .arg(&path)
            .status()?
            .success()
        {
            fs::remove_file(&path)?;
            return Err("launchd registration failed".into());
        }
        Ok("Registered user LaunchAgent".into())
    } else {
        if !apply {
            return Ok(path.display().to_string());
        }
        let metadata = path.symlink_metadata()?;
        if !metadata.is_file() || metadata.len() > 65536 {
            return Err("unexpected agent path".into());
        }
        use std::io::Read;
        let mut text = String::new();
        fs::File::open(&path)?
            .take(65537)
            .read_to_string(&mut text)?;
        owned_mac_agent(
            &text,
            exe.to_str().ok_or("invalid executable path")?,
            work.to_str().ok_or("invalid working directory")?,
        )?;
        if !cmd
            .args(["bootout", &domain])
            .arg(&path)
            .status()?
            .success()
        {
            return Err("launchd removal failed".into());
        }
        fs::remove_file(&path)?;
        Ok("Removed user LaunchAgent".into())
    }
}
/// systemd user units in `$XDG_CONFIG_HOME/systemd/user` (or `~/.config/systemd/user`).
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unit_folder() -> Result<std::path::PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .ok_or("missing home")?;
    Ok(config.join("systemd/user"))
}
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const LINUX_SERVICE: &str = "patchhandler-check.service";
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const LINUX_TIMER: &str = "patchhandler-check.timer";
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn systemctl(args: &[&str]) -> Result<bool> {
    Ok(Command::new("/usr/bin/systemctl")
        .arg("--user")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?
        .success())
}
#[cfg(target_os = "linux")]
fn native_for(job: Option<&Calendar>, apply: bool, exe: &Path, work: &Path) -> Result<String> {
    native_for_linux(job, apply, exe, work)
}
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn native_for_linux(
    job: Option<&Calendar>,
    apply: bool,
    exe: &Path,
    work: &Path,
) -> Result<String> {
    let uid = Command::new("/usr/bin/id").arg("-u").output()?;
    if !uid.status.success() || String::from_utf8(uid.stdout)?.trim() == "0" {
        return Err("run as a normal user".into());
    }
    let folder = unit_folder()?;
    let (service_path, timer_path) = (folder.join(LINUX_SERVICE), folder.join(LINUX_TIMER));
    let exe_text = exe.to_str().ok_or("invalid executable path")?;
    let work_text = work.to_str().ok_or("invalid working directory")?;
    if let Some(calendar) = job {
        let (service, timer) = calendar.systemd(exe_text, work_text)?;
        if !apply {
            return Ok(format!("{service}\n{timer}"));
        }
        fs::create_dir_all(&folder)?;
        for (path, body) in [(&service_path, &service), (&timer_path, &timer)] {
            let mut f = tempfile::NamedTempFile::new_in(&folder)?;
            f.write_all(body.as_bytes())?;
            f.as_file().sync_all()?;
            f.persist_noclobber(path)?;
        }
        if !(systemctl(&["daemon-reload"])? && systemctl(&["enable", "--now", LINUX_TIMER])?) {
            let _ = fs::remove_file(&timer_path);
            let _ = fs::remove_file(&service_path);
            let _ = systemctl(&["daemon-reload"]);
            return Err("systemd registration failed".into());
        }
        Ok("Registered systemd user timer".into())
    } else {
        if !apply {
            return Ok(timer_path.display().to_string());
        }
        let read = |path: &Path| -> Result<String> {
            let metadata = path.symlink_metadata()?;
            if !metadata.is_file() || metadata.len() > 65536 {
                return Err("unexpected unit path".into());
            }
            Ok(fs::read_to_string(path)?)
        };
        owned_systemd(
            &read(&service_path)?,
            &read(&timer_path)?,
            exe_text,
            work_text,
        )?;
        if !systemctl(&["disable", "--now", LINUX_TIMER])? {
            return Err("systemd removal failed".into());
        }
        fs::remove_file(&timer_path)?;
        fs::remove_file(&service_path)?;
        systemctl(&["daemon-reload"])?;
        Ok("Removed systemd user timer".into())
    }
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn native(_: Option<&Calendar>, _: bool, _: &Path) -> Result<String> {
    Err("unsupported platform".into())
}

#[test]
fn systemd_units_bind_the_check_and_reject_edits() -> Result<()> {
    let cal = Calendar::parse("23:45", "12", true)?.with_refresh(true);
    let (service, timer) = cal.systemd("/opt/Patch Handler/patchhandler", "/opt/Patch Handler")?;
    assert!(
        service
            .contains("ExecStart=\"/opt/Patch Handler/patchhandler\" scheduled-check --refresh\n")
    );
    assert!(service.contains("WorkingDirectory=/opt/Patch Handler\n"));
    assert!(timer.contains(
        "OnCalendar=*-*-* 23:45:00\nOnCalendar=*-*-* 11:45:00\nOnStartupSec=2min\nPersistent=true\n"
    ));
    let found = owned_systemd(
        &service,
        &timer,
        "/opt/Patch Handler/patchhandler",
        "/opt/Patch Handler",
    )?;
    assert_eq!(
        (
            found.hour,
            found.minute,
            found.frequency,
            found.login,
            found.refresh
        ),
        (23, 45, 12, true, true)
    );
    let quiet = Calendar::parse("06:00", "24", false)?;
    let (s, t) = quiet.systemd("/a/patchhandler", "/a")?;
    assert!(!t.contains("OnStartupSec") && !s.contains("--refresh"));
    assert!(owned_systemd(&s, &t, "/a/patchhandler", "/a").is_ok());
    assert!(
        owned_systemd(
            &s.replace("scheduled-check", "scheduled-check; rm"),
            &t,
            "/a/patchhandler",
            "/a"
        )
        .is_err()
    );
    assert!(
        owned_systemd(
            &s,
            &t.replace("Persistent=true", "Persistent=false"),
            "/a/patchhandler",
            "/a"
        )
        .is_err()
    );
    assert!(
        owned_systemd(&s, &t, "/b/patchhandler", "/a").is_err(),
        "another copy"
    );
    for bad in [
        "relative/patchhandler",
        "/a/%h/patchhandler",
        "/a/\"x/patchhandler",
        "/a/$HOME",
        "/a/x\ny",
    ] {
        assert!(quiet.systemd(bad, "/a").is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn native_calendars() -> Result<()> {
    let spec = Calendar::parse("23:45", "6", true)?;
    assert_eq!(
        spec.times().collect::<Vec<_>>(),
        [(23, 45), (5, 45), (11, 45), (17, 45)]
    );
    for t in ["24:00", "00:60", "7:01", "01:1", "a1:01"] {
        assert!(Calendar::parse(t, "24", false).is_err())
    }
    assert!(Calendar::parse("00:01", "3", false).is_err());
    let win = spec.windows("C:/Apps/X & Y/ph.exe", "C:/Apps", "S-1-5-21")?;
    assert_eq!(win.matches("<CalendarTrigger>").count(), 4);
    assert!(
        win.contains("<LogonTrigger>")
            && win.contains("LeastPrivilege")
            && win.contains("X &amp; Y")
    );
    assert!(!win.contains("HighestAvailable"));
    let mac = spec.mac("/Applications/X & Y/ph", "/tmp")?;
    assert_eq!(mac.matches("<key>Minute</key>").count(), 4);
    assert!(mac.contains("<true/>") && mac.contains("X &amp; Y"));
    for job in [mac, win] {
        assert_eq!(job.matches("scheduled-check").count(), 1)
    }
    let online = spec.with_refresh(true);
    assert!(
        online
            .windows("ph", "dir", "S-1-5")?
            .contains(">scheduled-check --refresh</Arguments>")
    );
    assert!(
        online
            .mac("ph", "dir")?
            .contains("scheduled-check</string><string>--refresh</string>")
    );
    let daily = Calendar::parse("09:00", "24", false)?;
    assert!(
        !daily
            .windows("ph", "dir", "S-1-5")?
            .contains("LogonTrigger")
    );
    assert!(daily.mac("ph", "dir")?.contains("<false/>"));
    assert!(daily.windows("ph", "dir", "S-1-5<").is_err());
    assert!(daily.windows("ph", "%TEMP%", "S-1-5").is_err());
    assert!(daily.mac("ph", "\ndir").is_err());
    Ok(())
}
#[test]
fn scheduled_contention_is_bounded_and_never_queues_duplicates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut active = Some(guard(root)?);
    let mut pauses = Vec::new();
    let failed = wait_for_scan(root, |delay| {
        assert!(wait_for_scan(root, |_| panic!()).is_err());
        pauses.push(delay.as_secs());
    });
    assert!(matches!(failed,Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    assert_eq!(pauses, [1, 2, 4]);
    let scan = wait_for_scan(root, |delay| {
        assert_eq!(delay.as_secs(), 1);
        drop(active.take());
    })?;
    assert!(guard(root).is_err());
    assert!(wait_for_scan(root, |_| panic!()).is_err());
    drop(scan);
    drop(wait_for_scan(root, |_| panic!())?);
    let invalid = root.join("invalid");
    fs::create_dir_all(invalid.join("activity.lock"))?;
    assert!(wait_for_scan(&invalid, |_| panic!()).is_err());
    Ok(())
}

#[test]
fn overlap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let first = guard(dir.path())?;
    assert!(guard(dir.path()).is_err());
    drop(first);
    let _next = guard(dir.path())?;
    Ok(())
}

#[test]
fn mac_agent_removal_requires_the_complete_owned_definition() -> Result<()> {
    let exe = "/Applications/PatchHandler & QA.app/Contents/MacOS/patchhandler";
    let work = "/Applications/PatchHandler & QA.app/Contents/MacOS";
    for frequency in ["4", "6", "8", "12", "24"] {
        for time in ["00:00", "09:37", "23:59"] {
            for login in [false, true] {
                for refresh in [false, true] {
                    let text = Calendar::parse(time, frequency, login)?
                        .with_refresh(refresh)
                        .mac(exe, work)?;
                    owned_mac_agent(&text, exe, work)?;
                    for changed in [
                        text.replace("scheduled-check", "other-command"),
                        text.replace("com.patchhandler.check", "com.other.check"),
                        text.replace(
                            "</dict></plist>",
                            "<key>KeepAlive</key><true/></dict></plist>",
                        ),
                        text.replace(
                            "</array>\n<key>WorkingDirectory",
                            "<string>--unexpected</string></array>\n<key>WorkingDirectory",
                        ),
                        text.replace("<integer>", "<integer>-"),
                        format!("{text}\n"),
                    ] {
                        assert!(owned_mac_agent(&changed, exe, work).is_err());
                    }
                    assert!(owned_mac_agent(&text, "/other/patchhandler", work).is_err());
                    assert!(owned_mac_agent(&text, exe, "/other").is_err());
                }
            }
        }
    }
    assert!(owned_mac_agent(&"x".repeat(65537), exe, work).is_err());
    assert!(owned_mac_agent("com.patchhandler.check scheduled-check", exe, work).is_err());
    Ok(())
}

#[test]
fn temporary_location_matches_only_app_translocation() {
    let inner = "AppTranslocation/0A1B/d/PatchHandler.app/Contents/MacOS/patchhandler";
    for root in ["/private/var/folders/ab/cd/T", "/var/folders/ab/cd/T"] {
        assert!(temporary_location(&Path::new(root).join(inner)));
    }
    for exe in [
        "/Applications/PatchHandler.app/Contents/MacOS/patchhandler",
        "/Users/qa/Applications/PatchHandler.app/Contents/MacOS/patchhandler",
        "/Users/qa/AppTranslocation/PatchHandler.app/Contents/MacOS/patchhandler",
        "/private/var/folders/ab/cd/T/build/patchhandler",
    ] {
        assert!(!temporary_location(Path::new(exe)), "{exe}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn temporary_location_refuses_preview_and_registration() -> Result<()> {
    let exe = Path::new(
        "/private/var/folders/ab/cd/T/AppTranslocation/0A1B/d/PatchHandler.app/Contents/MacOS/patchhandler",
    );
    let work = crate::bundled_data(exe).unwrap();
    let job = Calendar::parse("09:00", "24", false)?;
    // Preview only. The same check runs before anything is written on apply.
    let refused = native_for(Some(&job), false, exe, &work).unwrap_err();
    assert_eq!(refused.to_string(), TEMPORARY_LOCATION);
    assert!(native_for(None, false, exe, &work).is_ok());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn validate_launchagent_with_plutil() -> Result<()> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(
        Calendar::parse("06:45", "6", true)?
            .mac("/Applications/PatchHandler", "/Users/fixture")?
            .as_bytes(),
    )?;
    assert!(
        Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(file.path())
            .status()?
            .success()
    );
    Ok(())
}

#[test]
fn quiet_hours_calendar_preview() -> Result<()> {
    use crate::preferences::{Change, Preferences};
    let muted = Preferences::default().changed(Change::QuietNights);
    let on = muted.changed(Change::SecurityAlerts);
    let daily = Calendar::parse("22:00", "24", false)?;
    assert_eq!(daily.alert_time_suggestion(muted), None);
    assert_eq!(
        daily.alert_time_suggestion(on),
        Some(daily::Time { hour: 8, minute: 0 })
    );
    let shifted = on.changed(Change::QuietEnd);
    let early = Calendar::parse("08:45", "24", true)?;
    assert_eq!(early.alert_time_suggestion(on), None);
    assert_eq!(
        early.alert_time_suggestion(shifted),
        Some(daily::Time {
            hour: 9,
            minute: 45
        })
    );
    assert!(early.quiet_warning(shifted).unwrap().contains("09:45"));
    let mixed = Calendar::parse("17:45", "6", false)?;
    assert_eq!(mixed.alert_time_suggestion(on), None);
    assert!(mixed.quiet_warning(on).unwrap().contains("11:45, 17:45"));
    for interval in ["4", "6", "8", "12", "24"] {
        for h in 0..24 {
            let cal = Calendar::parse(&format!("{h:02}:15"), interval, false)?;
            if let Some(time) = cal.alert_time_suggestion(on) {
                assert!(!on.quiet_at(time.hour));
                assert_eq!(time.minute, 15);
                assert!(cal.times().all(|(hour, _)| on.quiet_at(hour)));
            } else {
                assert!(cal.times().any(|(hour, _)| !on.quiet_at(hour)));
            }
        }
    }
    assert!(daily.quiet_warning(muted).is_none());
    assert!(daily.quiet_warning(on).unwrap().contains("22:00 to 08:00"));
    assert!(
        Calendar::parse("07:59", "24", false)?
            .quiet_warning(on)
            .is_some()
    );
    assert!(
        Calendar::parse("08:00", "24", false)?
            .quiet_warning(on)
            .is_none()
    );
    let repeat = Calendar::parse("23:45", "6", true)?;
    assert!(
        repeat
            .quiet_warning(muted.changed(Change::UpdateAlerts))
            .unwrap()
            .starts_with("2 of 4")
    );
    assert!(
        repeat
            .quiet_warning(on.changed(Change::QuietNights))
            .is_none()
    );
    Ok(())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScheduledOperation {
    ScheduledCheck,
    ScheduledNoMatches,
    ScheduledRefreshDeferred,
    ScheduledRefreshed,
    ScheduledRefreshFailed,
}

#[derive(Default, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BackgroundCheck {
    #[default]
    Unavailable,
    Empty,
    Recorded {
        timestamp: u64,
        operation: ScheduledOperation,
        partial: bool,
    },
}
impl BackgroundCheck {
    pub fn latest(events: Option<&[crate::report::Event]>) -> Self {
        let Some(events) = events else {
            return Self::Unavailable;
        };
        for event in events.iter().rev() {
            let operation = match event.operation.as_str() {
                "scheduled-check" => ScheduledOperation::ScheduledCheck,
                "scheduled-no-matches" => ScheduledOperation::ScheduledNoMatches,
                "scheduled-refresh-deferred" => ScheduledOperation::ScheduledRefreshDeferred,
                "scheduled-refreshed" => ScheduledOperation::ScheduledRefreshed,
                "scheduled-refresh-failed" => ScheduledOperation::ScheduledRefreshFailed,
                _ => continue,
            };
            return Self::Recorded {
                timestamp: event.timestamp,
                operation,
                partial: event.unreadable > 0 || event.unavailable > 0,
            };
        }
        Self::Empty
    }

    pub fn label(&self, time: u64, hours: Option<u8>) -> String {
        match self {
            Self::Unavailable => "Scheduled check history unavailable".into(),
            Self::Empty => "No scheduled check in recent history".into(),
            Self::Recorded {
                timestamp,
                operation,
                partial,
            } => {
                let outcome = match operation {
                    ScheduledOperation::ScheduledCheck => "Local check",
                    ScheduledOperation::ScheduledNoMatches => "No primary matches",
                    ScheduledOperation::ScheduledRefreshDeferred => "Refresh deferred",
                    ScheduledOperation::ScheduledRefreshed => "Catalog refreshed",
                    ScheduledOperation::ScheduledRefreshFailed => "Refresh failed",
                };
                let Some(age) = time.checked_sub(*timestamp) else {
                    return "Scheduled check time is in the future".into();
                };
                let when = match age {
                    0..60 => "Just now".into(),
                    60..3600 => format!("{} min ago", age / 60),
                    _ => format!("{} h ago", age / 3600),
                };
                let incomplete = if *partial { " · Partial results" } else { "" };
                let stale = if hours.is_some_and(|h| age > u64::from(h) * 3600) {
                    " · Older than interval"
                } else {
                    ""
                };
                format!("Last scheduled check · {when} · {outcome}{incomplete}{stale}")
            }
        }
    }
}

#[test]
fn background_check_ignores_manual_scans_and_handles_clock_changes() {
    let events: Vec<crate::report::Event> = ["scheduled-check","scheduled-refresh-failed","scan"].into_iter().enumerate().map(|(i,operation)| serde_json::from_value(serde_json::json!({
        "schema":1,"timestamp":100+i,"operation":operation,"instances":1,"mapped":1,"unreadable":1,"unavailable":0,"affected":0
    })).unwrap()).collect();
    let check = BackgroundCheck::latest(Some(&events));
    assert_eq!(
        serde_json::to_value(&check).unwrap(),
        serde_json::json!({"state":"recorded","timestamp":101,"operation":"scheduled-refresh-failed","partial":true})
    );
    assert!(!check.label(3702, None).contains("Older than interval"));
    assert!(check.label(100, Some(1)).contains("future"));
    assert_eq!(
        check.label(3701, Some(1)),
        "Last scheduled check · 1 h ago · Refresh failed · Partial results"
    );
    assert!(check.label(3702, Some(1)).contains("Older than interval"));
    assert!(matches!(
        BackgroundCheck::latest(Some(&events[2..])),
        BackgroundCheck::Empty
    ));
    assert!(matches!(
        BackgroundCheck::latest(None),
        BackgroundCheck::Unavailable
    ));
}

#[cfg(windows)]
#[test]
fn task_definition_is_closed_for_schtasks() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = task_definition("<Task/>")?;
    // schtasks reads with read-only sharing. An open writer would refuse this.
    let mut opened = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut opened, &mut bytes)?;
    drop(opened);
    assert_eq!(&bytes[..2], &[0xff, 0xfe]);
    assert_eq!(bytes.len(), 2 + "<Task/>".len() * 2);
    let kept = path.to_path_buf();
    drop(path);
    assert!(!kept.exists());
    Ok(())
}
