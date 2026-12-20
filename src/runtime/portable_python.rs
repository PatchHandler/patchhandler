//! Selected Windows folders can contain unregistered Python interpreters.
use super::{Path, Runtime, Runtimes, python_series, windows_version};
use crate::inventory::folders::{accessible, ordinary};

pub(super) fn inspect(root: &Path, out: &mut Runtimes) {
    if !accessible(root) {
        out.unreadable += 1;
        return;
    }
    let location = root.join("python.exe");
    match location.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Ok(m) if m.is_file() && ordinary(&m) => (),
        _ => {
            out.unreadable += 1;
            return;
        }
    }
    let Some(version) = windows_version::resource(&location, "Python", "python.exe")
        .filter(|v| python_series(v).is_some())
    else {
        out.unreadable += 1;
        return;
    };
    if let Some(previous) = out
        .instances
        .iter()
        .find(|r| r.family == "python" && r.location == location)
    {
        if previous.version.as_ref() != Some(&version) {
            out.unreadable += 1;
        }
        return;
    }
    out.instances.push(Runtime {
        family: "python",
        version: Some(version),
        architecture: None,
        source: "portable-python",
        scope: "user",
        tag: "portable".into(),
        location,
        policy: "preserve",
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn portable_python_rejects_renamed_executables() -> std::io::Result<()> {
        let home = tempfile::tempdir()?;
        let mut result = Runtimes::default();
        inspect(home.path(), &mut result);
        assert_eq!(result.unreadable, 0);
        fs::copy(std::env::current_exe()?, home.path().join("python.exe"))?;
        inspect(home.path(), &mut result);
        assert_eq!(result.unreadable, 1);
        assert!(result.instances.is_empty());
        Ok(())
    }

    #[test]
    #[ignore = "Supply a local CPython executable for a metadata-only test"]
    fn portable_python_native_copies() -> std::io::Result<()> {
        let source = std::env::var_os("PH_TEST_PYTHON").unwrap();
        let home = tempfile::tempdir()?;
        let mut result = Runtimes::default();
        for name in ["first", "second"] {
            let root = home.path().join(name);
            fs::create_dir(&root)?;
            fs::copy(&source, root.join("python.exe"))?;
            inspect(&root, &mut result);
            inspect(&root, &mut result);
        }
        assert_eq!(result.unreadable, 0);
        assert_eq!(result.instances.len(), 2);
        assert!(
            result.instances.iter().all(|item| item.policy == "preserve"
                && super::super::family(item.source) == Some("python"))
        );
        for copy in &result.instances {
            let series = python_series(copy.version.as_deref().unwrap()).unwrap();
            assert_eq!(
                copy.proposal(&format!("{series}.999")),
                super::super::Decision::Keep
            );
        }
        result.instances[0].version = None;
        inspect(&home.path().join("first"), &mut result);
        assert_eq!(result.unreadable, 1);
        assert_eq!(result.instances.len(), 2);
        Ok(())
    }
}
