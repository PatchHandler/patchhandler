//! Optional AC-only policy for unattended network refreshes.
use crate::preferences::Preferences;
use std::path::Path;

pub fn deferred(cache: &Path) -> Option<&'static str> {
    reason(Preferences::load(cache), external_power)
}

fn reason(
    prefs: std::io::Result<Preferences>,
    probe: impl FnOnce() -> Option<bool>,
) -> Option<&'static str> {
    match prefs {
        Err(_) => Some("Settings unavailable. Using saved data."),
        Ok(prefs) if prefs.plugged_in_only => match probe() {
            Some(true) => None,
            Some(false) => Some("On battery. Using saved data."),
            None => Some("Power source unknown. Using saved data."),
        },
        Ok(_) => None,
    }
}

#[cfg(windows)]
fn external_power() -> Option<bool> {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: status is writable for the full synchronous call.
    unsafe { GetSystemPowerStatus(&mut status) }.ok()?;
    match status.ACLineStatus {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn external_power() -> Option<bool> {
    let output = std::process::Command::new("/usr/bin/pmset")
        .args(["-g", "batt"])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_mac(std::str::from_utf8(&output.stdout).ok()?)
}

#[cfg(any(target_os = "macos", test))]
fn parse_mac(text: &str) -> Option<bool> {
    match text.lines().next()?.trim() {
        "Now drawing from 'AC Power'" => Some(true),
        "Now drawing from 'Battery Power'" | "Now drawing from 'UPS Power'" => Some(false),
        _ => None,
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn external_power() -> Option<bool> {
    None
}

#[test]
fn background_power_policy() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let prefs = || Preferences::load(dir.path());
    assert!(reason(prefs(), || panic!()).is_none());
    Preferences::update(dir.path(), crate::preferences::Change::PluggedInOnly)?;
    assert!(reason(prefs(), || Some(true)).is_none());
    assert!(reason(prefs(), || Some(false)).is_some());
    assert!(reason(prefs(), || None).is_some());
    assert_eq!(
        parse_mac("Now drawing from 'AC Power'\nBattery discharging"),
        Some(true)
    );
    assert_eq!(
        parse_mac("Now drawing from 'Battery Power'\nAC Power"),
        Some(false)
    );
    assert_eq!(parse_mac("Unknown"), None);
    Preferences::update(dir.path(), crate::preferences::Change::PluggedInOnly)?;
    assert!(reason(prefs(), || panic!()).is_none());
    std::fs::write(dir.path().join("preferences.json"), b"bad")?;
    assert!(reason(prefs(), || panic!()).is_some());
    Ok(())
}
