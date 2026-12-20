//! One public desktop per profile. A launch request carries no commands or data.
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::{fs, io, path::Path};

pub(crate) struct Primary {
    _watch: RecommendedWatcher,
    _lock: fs::File,
    pub(crate) checks: async_channel::Receiver<()>,
    pub(crate) requests: async_channel::Receiver<()>,
}

pub(crate) fn claim(root: &Path) -> io::Result<Option<Primary>> {
    let dir = root.join("desktop-activation");
    fs::create_dir_all(&dir)?;
    let (tx, requests) = async_channel::bounded(1);
    let (checked, checks) = async_channel::bounded(1);
    let mut watch = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if let Ok(event) = event
            && !event.kind.is_access()
        {
            for name in event.paths.iter().filter_map(|p| p.file_name()?.to_str()) {
                if name.starts_with("show-") {
                    let _ = tx.try_send(());
                } else if name.starts_with("checked-") {
                    let _ = checked.try_send(());
                }
            }
        }
    })
    .map_err(io::Error::other)?;
    watch
        .watch(&dir, RecursiveMode::NonRecursive)
        .map_err(io::Error::other)?;
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("desktop.lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(Primary {
            _watch: watch,
            _lock: lock,
            requests,
            checks,
        })),
        Err(fs::TryLockError::WouldBlock) => {
            let _signal = tempfile::Builder::new().prefix("show-").tempfile_in(dir)?;
            Ok(None)
        }
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

#[test]
fn repeated_launch_signals_owner_and_releases_lock() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let owner = claim(a.path()).unwrap().unwrap();
    let independent = claim(b.path()).unwrap().unwrap();
    assert!(claim(a.path()).unwrap().is_none());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while owner.requests.try_recv().is_err() {
        assert!(std::time::Instant::now() < deadline, "activation missing");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(independent.requests.is_empty());
    drop(owner);
    assert!(claim(a.path()).unwrap().is_some());
}

#[test]
fn scheduled_signal_is_private_and_does_not_open_window() {
    let root = tempfile::tempdir().unwrap();
    patchhandler::schedule::notify_desktop(root.path()).unwrap();
    assert!(!root.path().join("desktop-activation").exists());
    let owner = claim(root.path()).unwrap().unwrap();
    let other = tempfile::tempdir().unwrap();
    let independent = claim(other.path()).unwrap().unwrap();
    for _ in 0..3 {
        patchhandler::schedule::notify_desktop(root.path()).unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while owner.checks.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "scheduled check signal missing"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(owner.checks.len(), 1);
    assert!(owner.requests.is_empty());
    assert!(independent.checks.is_empty());
    assert_eq!(
        std::fs::read_dir(root.path().join("desktop-activation"))
            .unwrap()
            .count(),
        0
    );
}
