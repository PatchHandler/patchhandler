//! Extra checks for explicit Windows runtime installs. No runtime is upgraded here.
use super::{Runtime, Runtimes};
use crate::numeric;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, PartialEq)]
pub(crate) struct Preservation {
    family: &'static str,
    instances: Vec<Runtime>,
}
// Manager releases do not identify a Node runtime branch.
const NODE_MANAGERS: &[&str] = &[
    "AuthorSoftware.NVMWindows",
    "CoreyButler.NVMforWindows",
    "Nodist.Nodist",
    "Schniz.fnm",
    "Volta.Volta",
    "jasongin.nvs",
];

pub(crate) fn family(id: &str) -> Option<&'static str> {
    if NODE_MANAGERS.contains(&id) {
        return Some("nodejs");
    }
    if PYTHON_DISTRIBUTIONS.contains(&id) {
        return Some("python");
    }
    let product = id.split('.').take(2).collect::<Vec<_>>().join(".");
    Some(match product.as_str() {
        "Python.Python"
        | "Python.Launcher"
        | "Python.PythonInstallManager"
        | "Python.PythonEmbeddablePackage" => "python",
        "OpenJS.NodeJS" => "nodejs",
        "PHP.PHP" => "php",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.Runtime.") => "dotnet-runtime",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.AspNetCore.") => "aspnet-runtime",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.DesktopRuntime.") => {
            "windowsdesktop-runtime"
        }
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.HostingBundle.") => "dotnet-hosting",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.SDK.") => "dotnet-sdk",
        "Rustlang.Rust" | "Rustlang.Rustup" => "rust",
        "AdoptOpenJDK.OpenJDK"
        | "IBM.Semeru"
        | "OpenLogic.OpenJDK"
        | "SAP.SapMachine"
        | "ojdkbuild.openjdk"
        | "EclipseAdoptium.Temurin"
        | "Azul.Zulu"
        | "Azul.ZuluFX"
        | "BellSoft.LibericaJDK"
        | "BellSoft.LibericaJRE"
        | "Microsoft.OpenJDK"
        | "Oracle.JDK"
        | "Oracle.JavaRuntimeEnvironment"
        | "Amazon.Corretto" => "java",
        _ => return None,
    })
}

// These package versions do not establish the series of an installed interpreter.
const PYTHON_DISTRIBUTIONS: &[&str] = &[
    "Anaconda.Anaconda3",
    "Anaconda.Miniconda3",
    "CondaForge.Mambaforge",
    "CondaForge.Mambaforge.PyPy3",
    "CondaForge.Miniforge3",
    "CondaForge.Miniforge3.PyPy3",
    "Microsoft.IronPython.2",
    "Microsoft.IronPython.3",
    "PyPy.PyPy.2.7",
    "PyPy.PyPy.3.9",
    "PyPy.PyPy.3.11",
    "winpython.winpython",
    "winpython.winpython-dot",
    "winpython.winpython-dot-pypy",
    "winpython.winpython-pypy",
];

pub(crate) fn dotnet(kind: &str) -> bool {
    matches!(
        kind,
        "dotnet-sdk"
            | "dotnet-runtime"
            | "aspnet-runtime"
            | "windowsdesktop-runtime"
            | "dotnet-hosting"
    )
}

fn related(kind: &str, item: &Runtime) -> bool {
    item.family == kind || (dotnet(kind) && dotnet(item.family))
}

fn runtime_branch(id: &str, version: &str) -> Option<(u32, u32)> {
    let [major, minor, _, _] = super::dotnet_version(version)?;
    if version.contains('-') || major < 5 || minor != 0 {
        return None;
    }
    let mut parts = id.split('.').skip(3);
    if parts.next()? != major.to_string()
        || !matches!(parts.next(), None | Some("x86" | "x64" | "arm64"))
        || parts.next().is_some()
    {
        return None;
    }
    Some((major, minor))
}

fn java_series(version: &str) -> Option<u32> {
    let core = version.split(['+', '-']).next()?;
    let mut parts = core.split(['.', '_']);
    let first = parts.next()?;
    let major = if first == "1" { parts.next()? } else { first };
    if major.starts_with('0')
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !parts.all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    major.parse().ok().filter(|v| *v >= 2)
}

fn php_series(version: &str) -> Option<(u32, u32)> {
    let [major, minor, _, _] = numeric(version)?;
    (version.split('.').count() == 3).then_some((major, minor))
}

/// Additional update evidence must stay inside a protected runtime branch.
/// Both versions still require strict ordering and signed directory history.
pub(crate) fn same_branch(id: &str, old: &str, new: &str) -> bool {
    match family(id) {
        Some("nodejs") if NODE_MANAGERS.contains(&id) => false,
        Some("python") if PYTHON_DISTRIBUTIONS.contains(&id) => false,
        Some("python") if id.starts_with("Python.Python.") => {
            super::python_package_matches(id, old)
                && super::python_package_matches(id, new)
                && super::python_series(old) == super::python_series(new)
        }
        Some("python") if id.starts_with("Python.PythonEmbeddablePackage.") => {
            let branch = id.strip_prefix("Python.PythonEmbeddablePackage.");
            super::python_series(old).as_deref() == branch
                && super::python_series(new).as_deref() == branch
        }
        Some("dotnet-sdk") => {
            let Some((major, minor, band)) = super::sdk_band(old) else {
                return false;
            };
            let branch = if (major, minor) == (3, 1) {
                "3_1".into()
            } else {
                major.to_string()
            };
            id.strip_prefix("Microsoft.DotNet.SDK.") == Some(branch.as_str())
                && super::sdk_band(new) == Some((major, minor, band))
        }
        Some("dotnet-hosting") => false,
        Some(kind) if dotnet(kind) => {
            runtime_branch(id, old).is_some_and(|branch| runtime_branch(id, new) == Some(branch))
        }
        Some("java") => {
            let Some(major) = java_series(old) else {
                return false;
            };
            (id == "Oracle.JavaRuntimeEnvironment"
                || id.split('.').nth(2) == Some(major.to_string().as_str()))
                && java_series(new) == Some(major)
        }
        Some("php") => {
            let Some((major, minor)) = php_series(old) else {
                return false;
            };
            let branch = id
                .strip_prefix("PHP.PHP.NTS.")
                .or_else(|| id.strip_prefix("PHP.PHP."));
            branch == Some(format!("{major}.{minor}").as_str())
                && php_series(new) == Some((major, minor))
        }
        Some("nodejs" | "rust") => {
            let Some([major, ..]) = numeric(old) else {
                return false;
            };
            old.split('.').count() == 3
                && new.split('.').count() == 3
                && numeric(new).is_some_and(|v| v[0] == major)
                && (!id.starts_with("OpenJS.")
                    || matches!(id, "OpenJS.NodeJS" | "OpenJS.NodeJS.LTS")
                    || id == format!("OpenJS.NodeJS.{major}"))
        }
        _ => true,
    }
}

fn guard_series<T: PartialEq>(
    instances: &[Runtime],
    target: T,
    parse: fn(&str) -> Option<T>,
) -> Result<()> {
    for item in instances {
        let current = item.version.as_deref().and_then(parse).ok_or(
            "Cannot identify the installed runtime series. Review the existing installation.",
        )?;
        if current == target {
            return Err("This series is already installed. Keeping your existing runtime.".into());
        }
    }
    Ok(())
}

impl Preservation {
    #[cfg(windows)]
    pub(crate) fn capture(id: &str, version: &str) -> Result<Option<Self>> {
        let Some(family) = family(id) else {
            return Ok(None);
        };
        Self::check(family, id, version, super::scan()).map(Some)
    }
    fn check(family: &'static str, id: &str, version: &str, scan: Runtimes) -> Result<Self> {
        if scan.unreadable != 0 {
            return Err(
                "Runtime scan incomplete. Check your installations before continuing.".into(),
            );
        }
        let mut instances = scan
            .instances
            .into_iter()
            .filter(|i| related(family, i))
            .collect::<Vec<_>>();
        instances.sort_by(|a, b| a.location.cmp(&b.location).then(a.tag.cmp(&b.tag)));
        if id.starts_with("Python.Python.") {
            let candidate = numeric(version)
                .filter(|_| version.split('.').count() == 3)
                .ok_or("Cannot establish Python series.")?;
            let series = super::python_series(version).ok_or("Cannot establish Python series.")?;
            if !super::python_package_matches(id, version) {
                return Err("Python series does not match the selected package.".into());
            }
            for item in &instances {
                let current = item.version.as_deref().and_then(numeric).ok_or(
                    "An installed Python version is unknown. Check your interpreters first.",
                )?;
                if current[..2] == candidate[..2] {
                    return Err(format!(
                        "Python {series} is already installed. Keeping your current interpreter."
                    )
                    .into());
                }
            }
        } else if let Some(branch) = id.strip_prefix("Microsoft.DotNet.SDK.") {
            let (major, minor, band) =
                super::sdk_band(version).ok_or("Cannot establish .NET SDK feature band.")?;
            let expected = if major == 3 && minor == 1 {
                "3_1".to_owned()
            } else {
                major.to_string()
            };
            if branch != expected && !(branch == "Preview" && version.contains('-')) {
                return Err("SDK version does not match the selected package.".into());
            }
            for item in instances.iter().filter(|r| r.family != family) {
                let [a, b, _, _] = item
                    .version
                    .as_deref()
                    .and_then(super::dotnet_version)
                    .ok_or("Unknown installed .NET runtime version.")?;
                if (a, b) == (major, minor) {
                    return Err("This SDK may replace an existing shared runtime. Review the bundled frameworks manually.".into());
                }
            }
            for item in instances.iter().filter(|r| r.family == family) {
                match item.version.as_deref().and_then(super::sdk_band) {
                    None => return Err("An installed SDK feature band is unknown.".into()),
                    Some(current) if current == (major,minor,band) =>
                        return Err(format!("Keeping installed .NET SDK {major}.{minor}.{band}xx. This package could replace it.").into()),
                    _ => (),
                }
            }
        } else if family == "dotnet-hosting" {
            return Err("Hosting bundles require manual review of server components.".into());
        } else if dotnet(family) {
            let target = runtime_branch(id, version)
                .ok_or("Cannot verify a stable .NET runtime branch for this package.")?;
            for item in &instances {
                if item.family != family && item.family != "dotnet-runtime" {
                    continue;
                }
                let [major, minor, _, _] = item
                    .version
                    .as_deref()
                    .and_then(super::dotnet_version)
                    .ok_or("Unknown installed .NET runtime version.")?;
                if (major, minor) == target {
                    return Err("An existing .NET runtime in this series could be replaced. Keep it and review manually.".into());
                }
            }
        } else if family == "java" {
            let major = java_series(version).ok_or("Cannot identify the Java version.")?;
            if id != "Oracle.JavaRuntimeEnvironment"
                && id.split('.').nth(2) != Some(major.to_string().as_str())
            {
                return Err("Java version conflicts with the selected package.".into());
            }
            guard_series(&instances, major, java_series)?;
        } else if family == "php" {
            let (major, minor) = php_series(version).ok_or("Cannot identify the PHP version.")?;
            let branch = id
                .strip_prefix("PHP.PHP.NTS.")
                .or_else(|| id.strip_prefix("PHP.PHP."));
            if branch != Some(format!("{major}.{minor}").as_str()) {
                return Err("PHP version conflicts with the selected package.".into());
            }
            guard_series(&instances, (major, minor), php_series)?;
        } else if !instances.is_empty() && matches!(family, "nodejs" | "rust" | "python") {
            return Err("An existing runtime or launcher may be replaced. Use its version manager to add another copy.".into());
        } else if instances
            .iter()
            .any(|r| r.version.as_deref().is_none_or(|v| v == version))
        {
            return Err(
                "Existing or unidentified runtime detected. Check your installations first.".into(),
            );
        }
        Ok(Self { family, instances })
    }
    pub(crate) fn fingerprint(&self) -> Result<String> {
        let mut records = self
            .instances
            .iter()
            .map(serde_json::to_vec)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        records.sort();
        Ok(crate::publication::hash(&serde_json::to_vec(&records)?))
    }

    pub(crate) fn recover_runtime(
        id: &str,
        version: &str,
        expected: Option<&str>,
        scan: Runtimes,
    ) -> bool {
        let Some(expected) = expected else {
            return false;
        };
        let Some(kind) = family(id) else {
            return false;
        };
        if !(id.starts_with("Python.Python.") || dotnet(kind)) {
            return false;
        }
        // Reconstruct the reviewed set by removing exactly one requested registration.
        let mut previous = scan.instances.clone();
        let Some(i) = previous
            .iter()
            .position(|item| item.family == kind && item.version.as_deref() == Some(version))
        else {
            return false;
        };
        previous.remove(i);
        // Only exclude bundled frameworks that preflight required to be absent.
        if dotnet(kind) {
            let Some(target) = super::dotnet_version(version) else {
                return false;
            };
            previous.retain(|item| {
                let bundled = item.family != kind
                    && (item.family == "dotnet-runtime"
                        || (kind == "dotnet-sdk"
                            && matches!(item.family, "aspnet-runtime" | "windowsdesktop-runtime")));
                !(bundled
                    && item
                        .version
                        .as_deref()
                        .and_then(super::dotnet_version)
                        .is_some_and(|v| v[..2] == target[..2]))
            });
        }
        let Ok(plan) = Self::check(
            kind,
            id,
            version,
            Runtimes {
                instances: previous,
                unreadable: scan.unreadable,
            },
        ) else {
            return false;
        };
        plan.fingerprint().is_ok_and(|value| value == expected)
            && plan.verified_after(&scan, id, version, true)
    }

    pub(crate) fn unchanged(&self, scan: &Runtimes) -> bool {
        self.retained(scan)
            && scan
                .instances
                .iter()
                .filter(|item| related(self.family, item))
                .count()
                == self.instances.len()
    }

    pub(crate) fn verified_after(
        &self,
        scan: &Runtimes,
        id: &str,
        version: &str,
        success: bool,
    ) -> bool {
        if !self.retained(scan) {
            return false;
        }
        if success && dotnet(self.family) {
            let mut added = scan
                .instances
                .iter()
                .filter(|item| item.family == self.family && !self.instances.contains(item));
            let Some(item) = added.next() else {
                return false;
            };
            return added.next().is_none()
                && item.version.as_deref() == Some(version)
                && !self.instances.iter().any(|old| {
                    old.location
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&item.location.to_string_lossy())
                });
        }
        if !success || self.family != "python" || !id.starts_with("Python.Python.") {
            return true;
        }
        let Some(target) = numeric(version) else {
            return false;
        };
        // A manager exit code alone cannot show that the new interpreter has its own path.
        let mut found = false;
        for item in scan.instances.iter().filter(|r| r.family == "python") {
            let Some(actual) = item.version.as_deref().and_then(numeric) else {
                return false;
            };
            if self.instances.contains(item) {
                continue;
            }
            if found
                || actual != target
                || item.version.as_deref() != Some(version)
                || !matches!(item.source, "pep514-32" | "pep514-64")
                || self.instances.iter().any(|previous| {
                    previous
                        .location
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&item.location.to_string_lossy())
                })
            {
                return false;
            }
            found = true;
        }
        found
    }

    pub(crate) fn retained(&self, scan: &Runtimes) -> bool {
        scan.unreadable == 0
            && self
                .instances
                .iter()
                .all(|item| scan.instances.contains(item))
    }
    pub(crate) fn notice(&self) -> String {
        let mut versions = self
            .instances
            .iter()
            .filter_map(|r| r.version.as_deref())
            .filter(|v| {
                v.len() <= 64
                    && v.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
            })
            .collect::<Vec<_>>();
        versions.sort_by_key(|v| numeric(v));
        let existing = if versions.is_empty() {
            format!("{} detected", self.instances.len())
        } else {
            versions.join(", ")
        };
        let title = match self.family {
            "python" => "Python",
            "java" => "Java",
            "php" => "PHP",
            "rust" => "Rust",
            "nodejs" => "Node.js",
            kind if dotnet(kind) => ".NET SDKs and runtimes",
            other => other,
        };
        format!(
            "{title} installed: {existing}. Keep existing versions, PATH and defaults unchanged.\n\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inventory(versions: &[&str]) -> Runtimes {
        Runtimes {
            unreadable: 0,
            instances: versions
                .iter()
                .enumerate()
                .map(|(i, v)| Runtime {
                    family: "python",
                    scope: "user",
                    tag: i.to_string(),
                    architecture: None,
                    location: format!("fixture-{i}").into(),
                    source: "pep514-64",
                    policy: "preserve",
                    version: Some(v.to_string()),
                })
                .collect(),
        }
    }
    #[test]
    fn node_manager_versions_do_not_identify_runtime_branches() -> Result<()> {
        let packages: Vec<(String, String, String, u64, u64)> =
            serde_json::from_str(include_str!("../../winget/packages.json"))?;
        for &id in NODE_MANAGERS {
            assert!(packages.iter().any(|p| p.0 == id), "{id}");
            let kind = family(id).unwrap();
            assert_eq!(kind, "nodejs");
            assert!(!same_branch(id, "1.2.3", "1.2.4"));
            let mut scan = inventory(&["20.12.0", "22.1.0"]);
            for item in &mut scan.instances {
                item.family = "nodejs";
            }
            assert!(Preservation::check(kind, id, "1.2.4", scan).is_err());
            Preservation::check(kind, id, "1.2.4", inventory(&[]))?;
            assert!(family(&format!("{id}.Helper")).is_none());
        }
        assert!(same_branch("OpenJS.NodeJS", "22.1.0", "22.2.0"));
        Ok(())
    }

    #[test]
    fn distribution_versions_do_not_identify_python_series() -> Result<()> {
        let packages: Vec<(String, String, String, u64, u64)> =
            serde_json::from_str(include_str!("../../winget/packages.json"))?;
        for &id in PYTHON_DISTRIBUTIONS {
            assert!(packages.iter().any(|p| p.0 == id), "{id}");
            let kind = family(id).unwrap();
            assert_eq!(kind, "python");
            assert!(!same_branch(id, "3.11.1", "3.11.2"));
            assert!(Preservation::check(kind, id, "3.11.2", inventory(&["3.13.1"])).is_err());
            Preservation::check(kind, id, "3.11.2", inventory(&[]))?;
        }
        assert_eq!(family("Anaconda.Miniconda3.Helper"), None);
        assert_eq!(family("ActiveState.KomodoIDE"), None);
        Ok(())
    }

    #[test]
    fn add_series_preserves_every_existing_interpreter() {
        let id = "Python.Python.3.13";
        let check = |scan| Preservation::check(family(id).unwrap(), id, "3.13.2", scan);
        let versions = ["3.10.1", "3.11.2", "3.12.3", "3.14.1"];
        let p = check(inventory(&versions)).unwrap();
        assert_eq!(p.instances.len(), 4);
        for v in versions {
            assert!(p.notice().contains(v))
        }
        let mut changed = inventory(&versions);
        changed.instances[1].location = "other".into();
        assert!(p.retained(&inventory(&versions)));
        assert!(!p.retained(&changed));
        assert!(!p.retained(&inventory(&versions[..3])));
        assert_ne!(p, check(changed).unwrap());
        for v in ["3.13.0", "3.13.2", "3.13.9", "unknown"] {
            assert!(check(inventory(&[v])).is_err())
        }
        let mut broken = inventory(&versions);
        broken.unreadable = 1;
        assert!(check(broken).is_err());
        assert!(Preservation::check("python", id, "3.12.9", inventory(&[])).is_err());
    }
    #[test]
    fn side_by_side_requires_new_registered_target() {
        let id = "Python.Python.3.13";
        let before = ["3.10.1", "3.11.2", "3.12.3"];
        let p = Preservation::check("python", id, "3.13.2", inventory(&before)).unwrap();
        let verified = |scan: &Runtimes| p.verified_after(scan, id, "3.13.2", true);
        let original = inventory(&before);
        assert!(p.unchanged(&original));
        assert!(!verified(&original));
        assert!(p.verified_after(&original, id, "3.13.2", false));
        let mut after = inventory(&["3.10.1", "3.11.2", "3.12.3", "3.13.2"]);
        assert!(!p.unchanged(&after));
        assert!(verified(&after));
        after.instances[3].source = "pyenv-header";
        assert!(!verified(&after));
        assert!(
            Preservation::check(
                "python",
                id,
                "3.13.2",
                Runtimes {
                    instances: after.instances.clone(),
                    unreadable: 0
                }
            )
            .is_err()
        );
        after.instances[3].source = "pep514-64";
        after.unreadable = 1;
        assert!(!p.unchanged(&after));
        assert!(!verified(&after));
        after.unreadable = 0;
        let mut incomplete = inventory(&["3.10.1", "3.11.2", "3.12.3", "3.13"]);
        assert!(!p.verified_after(&incomplete, id, "3.13.0", true));
        incomplete.instances[3].version = Some("3.13.0".into());
        assert!(p.verified_after(&incomplete, id, "3.13.0", true));
        after.instances[3].location = "FIXTURE-1".into();
        assert!(!verified(&after));
        after.instances[3].location = "separate".into();
        after.instances[3].version = Some("3.13.1".into());
        assert!(!verified(&after));
        after.instances[3].version = Some("3.13.2".into());
        after.instances.push(after.instances[3].clone());
        assert!(!verified(&after));
        after.instances.pop();
        after.instances.remove(0);
        assert!(!verified(&after));
    }
    #[test]
    fn interrupted_python_requires_reviewed_baseline() {
        let id = "Python.Python.3.13";
        let version = "3.13.2";
        let p =
            Preservation::check("python", id, version, inventory(&["3.10.1", "3.11.2"])).unwrap();
        let hash = p.fingerprint().unwrap();
        let check = |scan| Preservation::recover_runtime(id, version, Some(&hash), scan);
        let versions = ["3.10.1", "3.11.2", version];
        assert!(check(inventory(&versions)));
        let mut reversed = inventory(&versions);
        reversed.instances.reverse();
        assert!(check(reversed));
        assert!(!check(inventory(&["3.10.1", version])));
        assert!(!check(inventory(&["3.10.1", "3.11.2"])));
        assert!(!check(inventory(&["3.10.1", "3.11.2", version, version])));
        assert!(!Preservation::recover_runtime(
            id,
            version,
            None,
            inventory(&versions)
        ));
        let mut moved = inventory(&versions);
        moved.instances[0].location = "moved".into();
        assert!(!check(moved));
    }
    #[test]
    fn shared_frameworks_guard_related_installs() {
        for id in [
            "Microsoft.DotNet.Runtime.8",
            "Microsoft.DotNet.AspNetCore.8",
            "Microsoft.DotNet.DesktopRuntime.8.x64",
            "Microsoft.DotNet.SDK.8",
        ] {
            let kind = family(id).unwrap();
            let version = if kind == "dotnet-sdk" {
                "8.0.101"
            } else {
                "8.0.1"
            };
            let mut scan = inventory(&["8.0.0"]);
            scan.instances[0].family = "dotnet-runtime";
            assert!(Preservation::check(kind, id, version, scan).is_err());
            let mut before = inventory(&["7.0.9"]);
            before.instances[0].family = "dotnet-runtime";
            let plan = Preservation::check(kind, id, version, before).unwrap();
            let mut after = inventory(&["7.0.9", version]);
            after.instances[0].family = "dotnet-runtime";
            after.instances[1].family = kind;
            assert!(!plan.unchanged(&after));
            assert!(plan.verified_after(&after, id, version, true));
            after.instances[1].location = "fixture-0".into();
            assert!(!plan.verified_after(&after, id, version, true));
            after.instances[1].location = "new".into();
            after.instances[1].version = Some("8.0.3".into());
            assert!(!plan.verified_after(&after, id, version, true));
            after.instances.pop();
            assert!(plan.unchanged(&after));
            assert!(!plan.verified_after(&after, id, version, true));
            after.instances.clear();
            assert!(!plan.verified_after(&after, id, version, false));
        }
        for id in [
            "Microsoft.DotNet.HostingBundle.8",
            "Microsoft.DotNet.Runtime.9",
            "Microsoft.DotNet.DesktopRuntime.Preview",
            "Microsoft.DotNet.AspNetCore.2_2_402",
        ] {
            assert!(Preservation::check(family(id).unwrap(), id, "8.0.1", inventory(&[])).is_err());
        }
    }
    #[test]
    fn preserve_sdk_feature_bands() {
        let check = |branch: &str, candidate: &str, installed: &str| {
            let mut scan = inventory(&[installed]);
            scan.instances[0].family = "dotnet-sdk";
            Preservation::check(
                "dotnet-sdk",
                &format!("Microsoft.DotNet.SDK.{branch}"),
                candidate,
                scan,
            )
        };
        assert!(check("8", "8.0.103", "8.0.100").is_err());
        assert!(check("8", "8.0.100", "8.0.199").is_err());
        assert!(check("8", "8.0.200", "8.0.199").is_ok());
        assert!(check("8", "9.0.100", "8.0.100").is_err());
        assert!(check("8", "8.0.200", "unidentified").is_err());
        assert!(check("Preview", "11.0.100-preview.2", "11.0.100-preview.1").is_err());
        assert!(check("3_1", "3.1.401", "8.0.401").is_ok());
    }
    #[test]
    fn protect_java_and_php_series() {
        let check = |id: &str, version: &str, installed: &str| {
            let family = family(id).unwrap();
            let mut scan = inventory(&[installed]);
            scan.instances[0].family = family;
            Preservation::check(family, id, version, scan)
        };
        for id in [
            "AdoptOpenJDK.OpenJDK.17",
            "IBM.Semeru.17.JDK",
            "OpenLogic.OpenJDK.17.JDK",
            "SAP.SapMachine.17.JRE",
            "ojdkbuild.openjdk.17.jdk",
            "Azul.Zulu.17.JDK",
            "Azul.ZuluFX.17.JRE",
            "BellSoft.LibericaJDK.17.Full",
            "BellSoft.LibericaJRE.17",
            "EclipseAdoptium.Temurin.17.JDK",
        ] {
            assert!(check(id, "17.0.13+12", "17.0.9").is_err());
            assert!(check(id, "17.0.13+12", "11.0.1").is_ok());
            assert!(check(id, "21.0.1", "11.0.1").is_err());
            assert!(check(id, "17.0.1", "unknown").is_err());
        }
        assert!(check("Amazon.Corretto.8.JDK", "1.8.0.514", "1.8.0_402").is_err());
        assert!(check("Oracle.JDK.8.x64", "8.0.401", "1.8.0_402").is_err());
        assert!(check("Microsoft.OpenJDK.21", "21.0.2.7", "21-ea").is_err());
        for id in ["PHP.PHP.8.4", "PHP.PHP.NTS.8.4"] {
            assert!(check(id, "8.4.28", "8.4.1").is_err());
            assert!(check(id, "8.4.28", "8.3.37").is_ok());
            assert!(check(id, "8.3.37", "8.2.1").is_err());
        }
        assert_eq!(family("Azul.IcedTea-Web"), None);
    }
    #[test]
    fn exact_runtime_names_and_launchers() {
        assert_eq!(family("OpenJS.NodeJS.LTS"), Some("nodejs"));
        assert_eq!(family("OpenJS.NodeJSHelper"), None);
        assert_eq!(family("Rustlang.rust-analyzer"), None);
        assert_eq!(family("Microsoft.DotNet.SDK.9"), Some("dotnet-sdk"));
        assert!(
            Preservation::check("python", "Python.Launcher", "3.14", inventory(&["3.12.1"]))
                .is_err()
        );
    }
}
