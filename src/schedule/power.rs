//! Optional power and network policies for unattended network refreshes.
use crate::preferences::Preferences;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deferral {
    Battery,
    PowerUnknown,
    NetworkLimited,
    NetworkUnknown,
    SettingsUnavailable,
}
impl Deferral {
    pub fn label(self) -> &'static str {
        match self {
            Self::Battery => "On battery. Using saved data.",
            Self::PowerUnknown => "Power source unknown. Using saved data.",
            Self::NetworkLimited => "Limited network. Using saved data.",
            Self::NetworkUnknown => "Network cost unknown. Using saved data.",
            Self::SettingsUnavailable => "Settings unavailable. Using saved data.",
        }
    }
}

pub fn deferred(cache: &Path) -> Option<Deferral> {
    policy(Preferences::load(cache), external_power, unmetered)
}

fn policy(
    prefs: std::io::Result<Preferences>,
    power: impl FnOnce() -> Option<bool>,
    network: impl FnOnce() -> Option<bool>,
) -> Option<Deferral> {
    let restricted = prefs.as_ref().is_ok_and(|p| p.unmetered_only);
    reason(prefs, power).or_else(|| {
        if restricted {
            match network() {
                Some(true) => None,
                Some(false) => Some(Deferral::NetworkLimited),
                None => Some(Deferral::NetworkUnknown),
            }
        } else {
            None
        }
    })
}

#[cfg(windows)]
fn unmetered() -> Option<bool> {
    use windows::Networking::Connectivity::{
        NetworkConnectivityLevel, NetworkCostType, NetworkInformation,
    };
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    if profile.GetNetworkConnectivityLevel().ok()? != NetworkConnectivityLevel::InternetAccess {
        return None;
    }
    let cost = profile.GetConnectionCost().ok()?;
    let kind = cost.NetworkCostType().ok()?;
    if kind == NetworkCostType::Unknown {
        return None;
    }
    Some(
        kind == NetworkCostType::Unrestricted
            && !cost.Roaming().ok()?
            && !cost.OverDataLimit().ok()?
            && !cost.ApproachingDataLimit().ok()?
            && !cost.BackgroundDataUsageRestricted().ok()?,
    )
}

#[cfg(target_os = "macos")]
fn unmetered() -> Option<bool> {
    unsafe extern "C" {
        fn ph_unmetered_path() -> std::ffi::c_int;
    }
    // SAFETY: no arguments or borrowed memory cross the boundary.
    match unsafe { ph_unmetered_path() } {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn unmetered() -> Option<bool> {
    None
}

fn reason(
    prefs: std::io::Result<Preferences>,
    probe: impl FnOnce() -> Option<bool>,
) -> Option<Deferral> {
    match prefs {
        Err(_) => Some(Deferral::SettingsUnavailable),
        Ok(prefs) if prefs.plugged_in_only => match probe() {
            Some(true) => None,
            Some(false) => Some(Deferral::Battery),
            None => Some(Deferral::PowerUnknown),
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
    assert_eq!(reason(prefs(), || Some(false)), Some(Deferral::Battery));
    assert_eq!(reason(prefs(), || None), Some(Deferral::PowerUnknown));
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
    assert_eq!(
        reason(prefs(), || panic!()),
        Some(Deferral::SettingsUnavailable)
    );
    Ok(())
}

#[test]
fn network_limits_are_opt_in() -> std::io::Result<()> {
    use crate::preferences::Change;
    let dir = tempfile::tempdir()?;
    let prefs = || Preferences::load(dir.path());
    assert!(policy(prefs(), || panic!(), || panic!()).is_none());
    Preferences::update(dir.path(), Change::UnmeteredOnly)?;
    assert!(policy(prefs(), || panic!(), || Some(true)).is_none());
    assert_eq!(
        policy(prefs(), || panic!(), || Some(false)),
        Some(Deferral::NetworkLimited)
    );
    assert_eq!(
        policy(prefs(), || panic!(), || None),
        Some(Deferral::NetworkUnknown)
    );
    Preferences::update(dir.path(), Change::PluggedInOnly)?;
    assert!(policy(prefs(), || Some(false), || panic!()).is_some());
    assert!(policy(prefs(), || Some(true), || Some(false)).is_some());
    assert!(policy(prefs(), || Some(true), || Some(true)).is_none());
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn native_cost_probe() {
    let observed = unmetered();
    eprintln!(
        "Network cost classification available: {}",
        observed.is_some()
    );
    let restricted = Preferences::default().changed(crate::preferences::Change::UnmeteredOnly);
    assert_eq!(
        policy(Ok(restricted), || panic!(), || observed).is_none(),
        observed == Some(true)
    );
}
