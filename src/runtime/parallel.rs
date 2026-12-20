//! Extra checks for explicit Windows runtime installs. No runtime is upgraded here.
use super::{Runtime, Runtimes};
use crate::numeric;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, PartialEq)]
pub(crate) struct Preservation {
    family: &'static str,
    instances: Vec<Runtime>,
}
fn family(id: &str) -> Option<&'static str> {
    let product = id.split('.').take(2).collect::<Vec<_>>().join(".");
    Some(match product.as_str() {
        "Python.Python"
        | "Python.Launcher"
        | "Python.PythonInstallManager"
        | "Python.PythonEmbeddablePackage" => "python",
        "OpenJS.NodeJS" => "nodejs",
        "PHP.PHP" => "php",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.SDK.") => "dotnet-sdk",
        "Rustlang.Rust" | "Rustlang.Rustup" => "rust",
        "EclipseAdoptium.Temurin"
        | "Microsoft.OpenJDK"
        | "Oracle.JDK"
        | "Oracle.JavaRuntimeEnvironment"
        | "Amazon.Corretto" => "java",
        _ => return None,
    })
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
            .filter(|i| i.family == family)
            .collect::<Vec<_>>();
        instances.sort_by(|a, b| a.location.cmp(&b.location).then(a.tag.cmp(&b.tag)));
        if let Some(branch) = id.strip_prefix("Python.Python.") {
            let candidate = numeric(version)
                .filter(|_| version.split('.').count() == 3)
                .ok_or("Cannot establish Python series.")?;
            let series = format!("{}.{}", candidate[0], candidate[1]);
            if branch != series && !(branch == "2" && candidate[0] == 2) {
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
            for item in &instances {
                match item.version.as_deref().and_then(super::sdk_band) {
                    None => return Err("An installed SDK feature band is unknown.".into()),
                    Some(current) if current == (major,minor,band) =>
                        return Err(format!("Keeping installed .NET SDK {major}.{minor}.{band}xx. This package could replace it.").into()),
                    _ => (),
                }
            }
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
            "dotnet-sdk" => ".NET SDK",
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
