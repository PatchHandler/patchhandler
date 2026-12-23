//! Linux inventory: Flatpak apps and the apt or dnf packages someone installed on purpose.
//! Read-only. Output from these tools is untrusted: entries with empty, oversized or
//! control-character fields are counted as unreadable, and nothing is mapped to a catalog
//! identity, because no Linux channel is in the catalog yet.
use super::{Instance, Inventory};

fn field(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control))
        .then(|| value.to_string())
}

fn push(
    out: &mut Inventory,
    name: &str,
    version: &str,
    identity: &str,
    scope: &'static str,
    source: &'static str,
) {
    match (field(name), field(version), field(identity)) {
        (Some(name), Some(version), Some(identity)) => out.instances.push(Instance {
            name,
            publisher: None,
            version: Some(version),
            staged_version: None,
            id: None,
            scope,
            source,
            identity,
            location: None,
        }),
        _ => out.unreadable += 1,
    }
}

/// `flatpak list --app --columns=application,name,version,installation`.
pub(super) fn parse_flatpak(list: &str, out: &mut Inventory) {
    for line in list.lines().filter(|l| !l.trim().is_empty()) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [id, name, version, installation] = cells.as_slice() else {
            out.unreadable += 1;
            continue;
        };
        let scope = match installation.trim() {
            "system" => "machine",
            "user" => "user",
            _ => {
                out.unreadable += 1;
                continue;
            }
        };
        push(out, name, version, id, scope, "flatpak");
    }
}

/// `dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n'` joined with
/// `apt-mark showmanual`: fully installed packages someone asked for, not every library.
pub(super) fn parse_dpkg(installed: &str, manual: &str, out: &mut Inventory) {
    let wanted: std::collections::BTreeSet<&str> = manual.lines().map(str::trim).collect();
    let mut seen = std::collections::BTreeSet::new();
    for line in installed.lines() {
        let mut cells = line.split('\t');
        let (Some(name), Some(version), Some(status)) = (cells.next(), cells.next(), cells.next())
        else {
            continue;
        };
        if status.starts_with("ii") && wanted.contains(name.trim()) && seen.insert(name.trim()) {
            push(out, name, version, name, "machine", "dpkg");
        }
    }
}

/// `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'` joined with
/// `dnf repoquery --userinstalled`. A zero epoch is dropped, as dnf prints it.
pub(super) fn parse_rpm(installed: &str, userinstalled: &str, out: &mut Inventory) {
    let wanted: std::collections::BTreeSet<&str> = userinstalled
        .lines()
        .map(|l| l.trim().trim_end_matches("\\n"))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for line in installed.lines() {
        let Some((name, version)) = line.split_once('\t') else {
            continue;
        };
        let version = version.trim();
        let version = version.strip_prefix("0:").unwrap_or(version);
        if wanted.contains(name.trim()) && seen.insert(name.trim()) {
            push(out, name, version, name, "machine", "rpm");
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn native_apps() -> std::io::Result<Inventory> {
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;
    let read = |program: &str, args: &[&str]| -> Option<String> {
        let out = crate::query::run(
            Command::new(program).args(args).env("LC_ALL", "C"),
            Duration::from_secs(60),
            16 * 1024 * 1024,
        )
        .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let mut result = Inventory::default();
    let mut any = false;
    if Path::new("/usr/bin/flatpak").exists() {
        any = true;
        match read(
            "/usr/bin/flatpak",
            &[
                "list",
                "--app",
                "--columns=application,name,version,installation",
            ],
        ) {
            Some(list) => parse_flatpak(&list, &mut result),
            None => result.unreadable += 1,
        }
    }
    if Path::new("/usr/bin/dpkg-query").exists() {
        any = true;
        match (
            read(
                "/usr/bin/dpkg-query",
                &["-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"],
            ),
            read("/usr/bin/apt-mark", &["showmanual"]),
        ) {
            (Some(installed), Some(manual)) => parse_dpkg(&installed, &manual, &mut result),
            _ => result.unreadable += 1,
        }
    } else if Path::new("/usr/bin/rpm").exists() && Path::new("/usr/bin/dnf").exists() {
        any = true;
        match (
            read(
                "/usr/bin/rpm",
                &[
                    "-qa",
                    "--qf",
                    "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n",
                ],
            ),
            read(
                "/usr/bin/dnf",
                &[
                    "-C",
                    "-q",
                    "repoquery",
                    "--userinstalled",
                    "--queryformat",
                    "%{name}\\n",
                ],
            ),
        ) {
            (Some(installed), Some(wanted)) => parse_rpm(&installed, &wanted, &mut result),
            _ => result.unreadable += 1,
        }
    }
    if !any {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "inventory on Linux reads Flatpak, apt or dnf, and none is installed",
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatpak_apps_keep_their_installation_scope() {
        let mut out = Inventory::default();
        parse_flatpak(
            "org.mozilla.firefox\tFirefox\t146.0\tsystem\norg.videolan.VLC\tVLC\t3.0.21\tuser\norg.example.Bad\tBad\t\tsystem\nbroken line\nio.x.Y\tY\t1\tweird\n",
            &mut out,
        );
        let got: Vec<_> = out
            .instances
            .iter()
            .map(|i| {
                (
                    i.identity.as_str(),
                    i.name.as_str(),
                    i.version.as_deref(),
                    i.scope,
                    i.source,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "org.mozilla.firefox",
                    "Firefox",
                    Some("146.0"),
                    "machine",
                    "flatpak"
                ),
                ("org.videolan.VLC", "VLC", Some("3.0.21"), "user", "flatpak"),
            ]
        );
        assert_eq!(
            out.unreadable, 3,
            "no version, too few columns, unknown installation"
        );
        assert!(
            out.instances.iter().all(|i| i.id.is_none()),
            "no catalog identity is claimed"
        );
    }

    #[test]
    fn apt_and_dnf_report_only_packages_installed_on_purpose() {
        let mut out = Inventory::default();
        parse_dpkg(
            "vim\t2:9.1.0016-1ubuntu7\tii \nlibc6\t2.39-0ubuntu8\tii \nold\t1.0\trc \nvim\t2:9.1.0016-1ubuntu7\tii \n",
            "vim\nold\n",
            &mut out,
        );
        parse_rpm(
            "NetworkManager\t1:1.50.0-1.fc41\nbash\t0:5.2.32-1.fc41\nglibc\t0:2.40-9.fc41\n",
            "NetworkManager\\n\nbash\\n\n",
            &mut out,
        );
        let got: Vec<_> = out
            .instances
            .iter()
            .map(|i| (i.identity.as_str(), i.version.as_deref(), i.source))
            .collect();
        assert_eq!(
            got,
            [
                ("vim", Some("2:9.1.0016-1ubuntu7"), "dpkg"),
                ("NetworkManager", Some("1:1.50.0-1.fc41"), "rpm"),
                ("bash", Some("5.2.32-1.fc41"), "rpm"),
            ]
        );
        let mut bad = Inventory::default();
        parse_dpkg("evil\u{1b}[2J\t1.0\tii \n", "evil\u{1b}[2J\n", &mut bad);
        assert!(bad.instances.is_empty() && bad.unreadable == 1);
    }
}
