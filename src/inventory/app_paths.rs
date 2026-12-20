//! Bounded application-folder discovery. Never enter app bundles or follow links.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const ENTRIES: usize = 4096;
const DIRECTORIES: usize = 256;
const DEPTH: usize = 4;

pub(super) fn collect(root: &Path, unreadable: &mut usize) -> Vec<PathBuf> {
    collect_with_limits(root, unreadable, ENTRIES, DIRECTORIES, DEPTH)
}

fn collect_with_limits(
    root: &Path,
    unreadable: &mut usize,
    entries: usize,
    directories: usize,
    depth: usize,
) -> Vec<PathBuf> {
    let mut apps = Vec::new();
    let mut pending = vec![(root.to_owned(), 0)];
    let mut visited = 0;
    let mut inspected = 0;
    while let Some((folder, level)) = pending.pop() {
        if visited == directories {
            *unreadable += 1;
            break;
        }
        visited += 1;
        match folder.symlink_metadata() {
            Ok(m) if m.is_dir() && !m.is_symlink() => {}
            Err(e) if level == 0 && e.kind() == io::ErrorKind::NotFound => continue,
            _ => {
                *unreadable += 1;
                continue;
            }
        }
        let files = match fs::read_dir(&folder) {
            Ok(files) => files,
            Err(_) => {
                *unreadable += 1;
                continue;
            }
        };
        for file in files {
            if inspected == entries {
                *unreadable += 1;
                return apps;
            }
            inspected += 1;
            let Ok(file) = file else {
                *unreadable += 1;
                continue;
            };
            let kind = match file.file_type() {
                Ok(kind) => kind,
                Err(_) => {
                    *unreadable += 1;
                    continue;
                }
            };
            if !kind.is_dir() || kind.is_symlink() {
                continue;
            }
            let path = file.path();
            if path.extension().is_some_and(|e| e == "app") {
                apps.push(path);
            } else if level < depth && pending.len() < directories.saturating_sub(visited) {
                pending.push((path, level + 1));
            } else {
                *unreadable += 1;
            }
        }
    }
    apps.sort();
    apps
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_apps_are_separate_and_bundled_helpers_are_not_inventory() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let first = root.join("Code.app");
        let second = root.join("Developer Tools/Editors/Code.app");
        fs::create_dir_all(first.join("Contents/Helpers/Helper.app"))?;
        fs::create_dir_all(&second)?;
        fs::write(root.join("not-an-app.app"), b"file")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(root, root.join("cycle"))?;
        let mut unreadable = 0;
        let apps = collect(root, &mut unreadable);
        assert_eq!(apps, vec![first, second]);
        assert_eq!(unreadable, 0);
        Ok(())
    }

    #[test]
    fn truncated_or_unreadable_walk_is_never_a_complete_scan() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir_all(root.join("Tools/Editors/Code.app"))?;
        for (entries, directories, depth) in [(0, 256, 4), (4096, 1, 4), (4096, 256, 0)] {
            let mut unreadable = 0;
            assert!(
                collect_with_limits(root, &mut unreadable, entries, directories, depth).is_empty()
            );
            assert!(unreadable > 0);
        }
        let mut unreadable = 0;
        assert!(collect(&root.join("missing"), &mut unreadable).is_empty());
        assert_eq!(unreadable, 0);
        let file = root.join("not-a-folder");
        fs::write(&file, b"fixture")?;
        assert!(collect(&file, &mut unreadable).is_empty());
        assert_eq!(unreadable, 1);
        Ok(())
    }
}
