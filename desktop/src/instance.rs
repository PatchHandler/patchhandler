//! One public desktop per profile. A launch request carries no commands or data.
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::{fs, io, path::Path};

pub(crate) struct Primary {
    _watch: RecommendedWatcher,
    _lock: fs::File,
    pub(crate) requests: async_channel::Receiver<()>,
}

pub(crate) fn claim(root: &Path) -> io::Result<Option<Primary>> {
    let dir = root.join("desktop-activation");
    fs::create_dir_all(&dir)?;
    let (tx, requests) = async_channel::bounded(1);
    let mut watch = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if let Ok(event) = event
            && !event.kind.is_access()
            && event.paths.iter().any(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("show-"))
            })
        {
            let _ = tx.try_send(());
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
