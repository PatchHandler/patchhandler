mod mcp;
#[cfg(windows)]
mod windows_install;
use patchhandler::{
    inventory,
    report::{self, Assessment, Report},
};
use std::path::Path;
fn print_assessment(a: &Assessment) {
    println!(
        "{} | catalog {} | coverage {}{}",
        a.status,
        a.latest.as_deref().unwrap_or("unknown"),
        a.coverage,
        if a.cached { " | verified cache" } else { "" }
    );
    if !a.blocked_by.is_empty() {
        println!("  Catalog release blocked by {}", a.blocked_by.join(", "));
    }
    for f in &a.findings {
        if let Some(text) = &f.details.description {
            println!("  {}  |  {}", text.title, text.summary);
        }
        println!(
            "  {} | {} | {} | fixed in {} | {}{}",
            f.cve,
            f.status,
            f.severity,
            f.fixed.as_deref().unwrap_or("unknown"),
            f.evidence,
            if f.kev_added.is_some() {
                " | CISA KEV"
            } else {
                ""
            }
        );
        if let Some(staged) = &f.details.staged_version {
            println!("    Pending Chrome version {staged}");
        }
        println!("    {}", f.details.remediation.guidance());
    }
}
// Errors print their message, not Rust's debug form ("Package receipts require macOS", not
// Custom { kind: Unsupported, .. }). The exit code stays 1.
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            // A damaged saved file gives a bare parser message. Point at it; never repair it.
            // Parser errors also arrive wrapped in io::Error (serde_json converts with `?`).
            let wrapped = e
                .downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .is_some_and(|inner| inner.is::<serde_json::Error>());
            if wrapped || e.downcast_ref::<serde_json::Error>().is_some() {
                eprintln!(
                    "This can mean a saved PatchHandler file is damaged. Saved data is in .patchhandler under {}.",
                    if cfg!(windows) {
                        "%LOCALAPPDATA%"
                    } else {
                        "your home folder"
                    }
                );
            }
            std::process::ExitCode::FAILURE
        }
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let json = args.last().is_some_and(|a| a == "--json");
    if json {
        args.pop();
    }
    let executable = std::env::current_exe()?;
    let data = patchhandler::bundled_data(&executable).ok_or("missing executable directory")?;
    let bundled = data.join("catalog");
    let folder = if bundled.try_exists()? {
        bundled.as_path()
    } else {
        Path::new("catalog")
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or("no local profile")?;
    let cache = std::path::PathBuf::from(base).join(".patchhandler/pilot-v1");

    let schedule_work = |legacy: bool| -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        if !legacy && folder == bundled {
            Ok(data.clone())
        } else {
            Ok(std::env::current_dir()?)
        }
    };
    match args.as_slice() {
        [op] if op == "test-notification" => {
            patchhandler::schedule::alerts::test_notification()?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"notification":"requested","test":true})
                );
            } else {
                println!(
                    "Test notification requested. If it did not appear, check system notification settings."
                );
            }
        }
        [op] if op == "folders" => {
            let roots = inventory::folders::load(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&roots)?)
            } else {
                if roots.is_empty() {
                    println!(
                        "No extra folders are scanned. Add one with: patchhandler folders add PATH"
                    );
                }
                for root in roots {
                    println!("{}", root.display())
                }
            }
        }
        [op, action, path] if op == "folders" && matches!(action.as_str(), "add" | "remove") => {
            inventory::folders::change(&cache, Path::new(path), action == "add")?;
        }
        [op] if op == "manager-evidence" => {
            let evidence = patchhandler::managers::scan();
            if json {
                println!("{}", serde_json::to_string(&evidence)?);
            } else {
                println!(
                    "{} package directories | {} unreadable | possible matches only",
                    evidence.directories, evidence.unreadable
                );
                for (id, source) in evidence.matches {
                    println!("{id} | {source:?}");
                }
            }
        }
        [op] if op == "receipts" => {
            let ids = inventory::receipts::list()?;
            if json {
                println!("{}", serde_json::to_string(&ids)?);
            } else {
                for id in ids {
                    println!("{id}");
                }
            }
        }
        [op, id] if op == "receipts" => {
            let r = inventory::receipts::read(id)?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!(
                    "{} | recorded version {} | installation time (Unix) {} | current installation unknown",
                    r.package,
                    r.version.as_deref().unwrap_or("unknown"),
                    r.installed
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "unknown".into())
                );
            }
        }
        [op, cve] if op == "advisory" => {
            let details = patchhandler::publication::advisory_details(folder, &cache, cve, now)?;
            if json {
                println!("{}", serde_json::to_string(&details)?)
            } else {
                let entry = &details.advisory;
                println!(
                    "{} | {} | {} | CVSS {}",
                    entry.cve, details.id, entry.severity, entry.score
                );
                if let Some(text) = details.description {
                    println!("{}\n{}", text.title, text.summary);
                }
                println!(
                    "Fixed in {} | {}\n{}\n{}",
                    entry.fixed.as_deref().unwrap_or("unknown"),
                    entry.platforms.join(", "),
                    entry.vendor_advisory,
                    entry.evidence
                );
            }
        }
        [op] if op == "refresh-cask" => println!(
            "{}",
            patchhandler::publication::cask::Directory::refresh(folder, &cache)?.summary()
        ),
        [op] if op == "refresh-winget" => {
            let d = patchhandler::publication::winget::Directory::refresh(folder, &cache)?;
            println!("{}", d.summary());
        }
        #[cfg(target_os = "macos")]
        [op] if op == "cask-updates" => {
            let report =
                patchhandler::publication::cask::updates::available_updates(folder, &cache)?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{} | review only", report.summary());
                println!("{}", report.reasons());
                for item in report.items {
                    println!(
                        "{} | recorded {} -> {}",
                        item.token, item.recorded, item.available
                    );
                }
            }
        }
        [op] if op == "verify-cask" => println!(
            "{}",
            patchhandler::publication::cask::Directory::open(folder)?.summary()
        ),
        #[cfg(target_os = "macos")]
        [op, id] if op == "cask-local" => {
            use patchhandler::publication::cask;
            let directory = cask::Directory::current(folder, &cache)?;
            let (_, tags) = directory.casks.get(id).ok_or("unknown Mac listing")?;
            let tag = cask::updates::local_tag()?;
            let version = tags.get(&tag).and_then(Option::as_deref);
            let page = cask::listing_page(id).ok_or("invalid Mac token")?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"token":id,"platform_tag":tag,"version":version,"listing_only":true,"page":page})
                );
            } else {
                println!(
                    "{id} | {tag} | {} | {page}",
                    version.unwrap_or("No matching version listed")
                );
            }
        }
        [op, id] if op == "cask-versions" => {
            let d = patchhandler::publication::cask::Directory::current(folder, &cache)?;
            let (_, tags) = d.casks.get(id).ok_or("unknown Mac listing")?;
            if json {
                println!("{}", serde_json::to_string(tags)?)
            } else {
                for (tag, v) in tags {
                    println!("{tag} | {}", v.as_deref().unwrap_or("unknown"));
                }
            }
        }
        #[cfg(target_os = "linux")]
        [op] if op == "flatpak-updates" => {
            let report = patchhandler::flatpak::report(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!(
                    "{} Flatpak update(s) from Flathub | review only",
                    report.items.len()
                );
                for c in &report.items {
                    println!(
                        "{} | {} -> {} | {:?}",
                        c.id, c.installed, c.available, c.installation
                    );
                }
                for (id, reason) in &report.skipped {
                    println!("{id} | skipped | {reason}");
                }
            }
        }
        #[cfg(target_os = "linux")]
        [op, id] if op == "update-flatpak" && !json => {
            patchhandler::flatpak::interactive(&cache, id)?;
        }
        [op, rest @ ..] if op == "automatic-updates" => {
            use patchhandler::automatic::Policy;
            let mut policy = Policy::load(&cache)?;
            let change = match rest {
                [] | [_] if rest.first().is_none_or(|s| s == "status") => None,
                [switch, id] if switch == "on" || switch == "off" => {
                    Some((Some(id), switch == "on"))
                }
                [all, switch] if all == "all" && (switch == "on" || switch == "off") => {
                    Some((None, switch == "on"))
                }
                _ => {
                    return Err(
                        "use automatic-updates [status] | on ID | off ID | all on|off".into(),
                    );
                }
            };
            if let Some((id, on)) = change {
                #[cfg(windows)]
                let supported = patchhandler::publication::winget::handoff::update_supported;
                #[cfg(not(windows))]
                let supported = |_: &str| false;
                if on && !id.is_none_or(|id| supported(id)) {
                    return Err("That app does not support in-app updates here.".into());
                }
                if on && cfg!(not(windows)) {
                    return Err("Automatic updates are available on Windows only for now.".into());
                }
                match id {
                    Some(id) => policy.set_app(id, on)?,
                    None => policy.all = on,
                }
                policy.save(&cache)?;
            }
            if json {
                println!("{}", serde_json::to_string(&policy)?);
            } else {
                println!("{}", policy.summary());
                if !policy.is_empty() {
                    println!(
                        "Each scheduled check updates up to five of these silently, skipping apps that are open. History records every result."
                    );
                }
            }
        }
        #[cfg(all(windows, feature = "rollback-pilot"))]
        [op, id, version] if op == "rollback-winget" && !json => {
            windows_install::rollback(folder, &cache, id, version)?;
        }
        #[cfg(windows)]
        [op, ids @ ..] if op == "install-winget" || op == "update-winget" => {
            windows_install::run(folder, &cache, ids, json, op == "update-winget")?;
        }
        #[cfg(windows)]
        [op, ids @ ..] if op == "review-winget" || op == "review-winget-update" => {
            use patchhandler::publication::winget::handoff::{Batch, DeferredReview};
            let prepare = if op == "review-winget-update" {
                Batch::prepare_updates
            } else {
                Batch::prepare
            };
            match prepare(folder, &cache, ids) {
                Ok(review) if json => println!("{}", review.preview()),
                Ok(review) => println!("{}", review.summary()),
                Err(e) if json => {
                    println!(
                        "{}",
                        serde_json::json!({"schema":1,"action":op,"read_only":true,"error":e.to_string(),"retry":DeferredReview::retry_ids(e.as_ref())})
                    );
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        [op] if op == "verify-winget" => {
            let d = patchhandler::publication::winget::Directory::open(folder)?;
            d.verify_all()?;
            println!("{}", d.summary());
        }
        #[cfg(windows)]
        [op] if op == "winget-updates" => {
            let report =
                patchhandler::publication::winget::handoff::available_updates(folder, &cache)?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!(
                    "{} possible updates | {} skipped | review only",
                    report.items.len(),
                    report.skipped
                );
                if report.skipped > 0 {
                    println!("{}", report.reasons.summary());
                    for item in &report.skipped_items {
                        println!("Skipped {} | {}", item.id, item.reason.label());
                    }
                }
                for item in report.items {
                    println!("{} | {} -> {}", item.id, item.installed, item.available);
                }
            }
        }
        [op] if op == "winget-matches" => {
            let d = patchhandler::publication::winget::Directory::current(folder, &cache)?;
            let inventory = patchhandler::inventory::scan()?;
            let matches = d.local_matches(&inventory.instances)?;
            let mut rows = Vec::new();
            for (i, p) in matches {
                let item = &inventory.instances[i];
                let id = &d.packages[p].id;
                if json {
                    rows.push(serde_json::json!({"possible_id":id,"version":item.version,"source":item.source,"scope":item.scope}));
                } else {
                    println!(
                        "Possible match | {id} | {} | {} | {}",
                        item.version.as_deref().unwrap_or_default(),
                        item.source,
                        item.scope
                    );
                }
            }
            if json {
                println!("{}", serde_json::to_string(&rows)?);
            }
        }
        [op, id] if op == "winget-versions" => {
            let d = patchhandler::publication::winget::Directory::current(folder, &cache)?;
            let versions = d.versions(id)?;
            if json {
                println!("{}", serde_json::to_string(&versions)?)
            } else {
                for version in versions {
                    println!("{version}");
                }
            }
        }
        #[cfg(all(target_os = "macos", feature = "code-pilot"))]
        [op] if matches!(op.as_str(), "install-vscode" | "update-vscode") && !json => {
            patchhandler::download::code::interactive(folder, &cache, op == "update-vscode")?;
        }
        #[cfg(all(windows, target_arch = "x86_64", feature = "code-pilot"))]
        [op] if op == "update-vscode" && !json => {
            patchhandler::download::code_windows::interactive(folder, &cache)?;
        }
        [op] if op == "catalog-counts" => {
            let summary = patchhandler::publication::snapshot::directory_summary(
                folder,
                &cache,
                std::env::consts::OS,
                now,
            )?;
            if json {
                println!("{summary}");
            } else {
                println!(
                    "{} apps | {} versions | {} vulnerabilities",
                    summary["apps"], summary["versions"], summary["vulnerabilities"]
                );
            }
        }
        [op, folder] if op == "stage-release" && !json => {
            patchhandler::publication::release::interactive_stage(Path::new(folder), &cache)?;
        }
        [op, rest @ ..]
            if (op == "review-release" && rest.len() == 1)
                || (op == "verify-staged-release" && rest.is_empty()) =>
        {
            let review = if let [folder] = rest {
                patchhandler::publication::release::review(Path::new(folder), &cache)?
            } else {
                patchhandler::publication::release::verify_staged(&cache)?
            };
            if json {
                println!("{}", serde_json::to_string(&review)?);
            } else {
                println!(
                    "PatchHandler {} | {} | archive digest verified. Platform signature and approval still required.",
                    review.version, review.revision
                );
            }
        }
        [op] if op == "verify-catalog" && !json => {
            let snapshot =
                patchhandler::publication::snapshot::verify_snapshot(folder, &cache, now)?;
            println!(
                "Verified catalog {} | {} records | {} artifacts | {}",
                snapshot.revision,
                snapshot.records.len(),
                snapshot.artifacts.len(),
                snapshot.digest
            );
            println!("{}", snapshot.coverage());
        }
        [op, action] if op == "schedule" && action == "last" => {
            let events = report::history(&cache)?;
            let last = patchhandler::schedule::BackgroundCheck::latest(Some(&events));
            if json {
                println!("{}", serde_json::to_string(&last)?);
            } else {
                println!("{}", last.label(now, None));
            }
        }
        [op, action] if op == "schedule" && action == "status" => {
            let status = patchhandler::schedule::daily::registration(&schedule_work(false)?)?;
            if json {
                println!("{}", serde_json::to_string(&status)?);
            } else {
                println!("{status}");
            }
        }
        [op, rest @ ..] if op == "schedule" && !json => {
            use patchhandler::schedule::{Calendar, native};
            use std::io::IsTerminal;
            let legacy = matches!(rest,[action,flag] if action=="remove" && flag=="--legacy-cwd");
            let (job, apply) = match rest {
                _ if legacy => (None, true),
                [action] if action == "remove" => (None, true),
                [action, time, hours, flags @ ..]
                    if matches!(action.as_str(), "preview" | "enable")
                        && (flags.is_empty()
                            || flags == ["--login"]
                            || flags == ["--refresh"]
                            || flags == ["--login", "--refresh"]
                            || flags == ["--refresh", "--login"]) =>
                {
                    let cal = Calendar::parse(time, hours, flags.iter().any(|v| v == "--login"))?
                        .with_refresh(flags.iter().any(|v| v == "--refresh"));
                    eprintln!("{}", cal.description());
                    match patchhandler::preferences::Preferences::load(&cache) {
                        Ok(prefs) => {
                            if let Some(warning) = cal.quiet_warning(prefs) {
                                eprintln!("{warning}")
                            }
                        }
                        Err(_) => eprintln!("Cannot determine notification settings."),
                    }
                    (Some(cal), action == "enable")
                }
                _ => {
                    return Err(
                        "schedule status|last [--json] or schedule preview|enable HH:MM HOURS [--login] [--refresh] or schedule remove [--legacy-cwd]".into(),
                    );
                }
            };
            if job.is_some() && !folder.join("publication.json").is_file() {
                return Err("run from a directory containing the signed catalog".into());
            }
            let work = schedule_work(legacy)?;
            if job.is_none() {
                eprintln!("Expected working directory {}", work.display());
            }
            let preview = native(job.as_ref(), false, &work)?;
            eprintln!("{preview}");
            if apply {
                if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
                    return Err("interactive scheduling confirmation required".into());
                }
                let verb = if job.is_some() { "ENABLE" } else { "REMOVE" };
                eprintln!("Type {verb} to change the current user's PatchHandler schedule.");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != verb {
                    return Err("cancelled".into());
                }
                println!("{}", native(job.as_ref(), true, &work)?)
            }
        }
        [op, flags @ ..]
            if op == "scheduled-check" && (flags.is_empty() || flags == ["--refresh"]) =>
        {
            let _activity = patchhandler::schedule::scheduled_guard(&cache)?;
            let inventory = inventory::scan()?;
            let platform = std::env::consts::OS;
            use patchhandler::schedule::Background;
            let mode = if flags.is_empty() {
                Background::Offline
            } else {
                Background::refresh(folder, &cache, &inventory)
            };
            if let Background::Deferred(reason) = mode {
                eprintln!("{}", reason.label());
            }
            let checked = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let mut result = report::check(inventory, folder, &cache, platform, checked);
            result.additional = patchhandler::schedule::Additional::daily(
                mode,
                folder,
                &cache,
                &_activity.0,
                &result,
            );
            let (event, notification, saved) = mode.finish(&cache, checked, &result)?;
            if !saved {
                eprintln!("Check saved. Could not save notification status.");
            }
            if json {
                println!(
                    "{}",
                    serde_json::json!({"operation":event.operation,"refresh_deferred":event.refresh_deferred,"updates":event.updates,"affected":event.affected,"advisory_summary":event.advisory_summary,"unavailable":event.unavailable,"unreadable":event.unreadable,"notification":notification})
                )
            }
            drop(_activity);
            #[cfg(windows)]
            if !matches!(mode, Background::Failed | Background::Deferred(_)) {
                use patchhandler::publication::winget::handoff;
                match handoff::run_automatic(folder, &cache) {
                    Ok(Some(report)) => eprintln!("Automatic updates\n\n{}", report.message),
                    Ok(None) => {}
                    Err(e) => eprintln!("Automatic updates skipped: {e}"),
                }
            }
            if patchhandler::schedule::notify_desktop(&cache).is_err() {
                eprintln!("Check saved. Desktop refresh unavailable.");
            }
            if mode == Background::Failed {
                return Err("refresh failed, checked available local metadata".into());
            }
            if event.unavailable > 0 {
                return Err("scheduled check incomplete".into());
            }
        }

        #[cfg(all(
            any(all(windows, target_arch = "x86_64"), target_os = "macos"),
            feature = "firefox-pilot"
        ))]
        [op] if op == "install-firefox" && !json => {
            patchhandler::download::pilot::interactive(folder, &cache, false)?;
        }
        #[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
        [op] if op == "update-firefox" && !json => {
            patchhandler::download::pilot::interactive(folder, &cache, true)?;
        }
        #[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
        [op] if matches!(op.as_str(), "rollback-plan" | "rollback-firefox") && !json => {
            patchhandler::download::pilot::rollback(folder, &cache, op == "rollback-firefox")?;
        }
        #[cfg(all(target_os = "macos", feature = "code-pilot"))]
        [op] if op == "rollback-vscode" && !json => {
            patchhandler::download::code::rollback(folder, &cache)?;
        }
        [op, id, version] if op == "rollback-plan" => {
            let review = patchhandler::rollback::check(folder, &cache, id, version)?;
            if json {
                println!("{}", serde_json::to_string(&review)?)
            } else {
                println!("{}", review.summary())
            }
        }
        [op, ids @ ..] if op == "install-plan" && !ids.is_empty() => {
            let preview = patchhandler::updates::install_preview(folder, &cache, ids)?;
            if json {
                println!("{}", serde_json::to_string(&preview)?);
            } else {
                println!("Local installation review only. No changes made.");
                if let Some(key) = preview.review_id() {
                    println!("Local review {key}");
                }
                let (plan, states) = preview.into_parts();
                for (item, state) in plan.items().iter().zip(&states) {
                    println!(
                        "{} {} | {} | {} | {}",
                        item.name,
                        item.version,
                        state.message(),
                        item.privileges,
                        item.interaction
                    );
                    if let Some(security) = &item.security {
                        println!("  {}", security.notice().trim());
                    }
                    if let Some(a) = &item.artifact {
                        println!(
                            "{} {} | {} | SHA-256 {}",
                            a.platform, a.architecture, a.url, a.sha256
                        );
                    }
                }
            }
        }
        [op, ids @ ..] if op == "update-plan" && !ids.is_empty() => {
            let requested = if ids == ["--all"] { &[][..] } else { ids };
            let review = patchhandler::updates::prepare(folder, &cache, requested)?;
            if json {
                println!("{}", review.preview_json()?)
            } else {
                println!("{}", review.summary())
            }
        }
        [op, file, ids @ ..] if op == "export" => {
            use std::io::Write;
            let text = if ids.is_empty()
                || ids == ["--include-python"]
                || ids == ["--include-sdks"]
                || ids == ["--include-python", "--include-sdks"]
                || ids == ["--include-sdks", "--include-python"]
            {
                let _activity = patchhandler::schedule::guard(&cache)?;
                let inv = inventory::scan()?;
                patchhandler::portable::installed_with(
                    &inv,
                    ids.iter().any(|s| s == "--include-python"),
                    ids.iter().any(|s| s == "--include-sdks"),
                )?
            } else {
                patchhandler::portable::export_selected(
                    folder,
                    &cache,
                    ids.iter().map(String::as_str),
                )?
            };
            let parent = Path::new(file)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            tmp.write_all(text.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist_noclobber(file)?;
            let count = text.lines().count() - 1;
            if json {
                println!("{}", serde_json::json!({"exported":count}))
            } else {
                println!("Exported {count} entries. Python series are manual reminders only.")
            }
        }
        [op, file] if op == "import-local" => {
            use std::io::Read;
            let mut text = String::new();
            std::fs::File::open(file)?
                .take(patchhandler::portable::LIMIT as u64 + 1)
                .read_to_string(&mut text)?;
            let result = patchhandler::portable::review_local(&text, folder, &cache, now)?;
            if json {
                println!("{}", serde_json::to_string(&result)?)
            } else {
                println!("{}", result.summary())
            }
        }
        [op, file, target @ ..] if op == "import" => {
            use std::io::Read;
            let (platform, arch) = match target {
                [] => (
                    std::env::consts::OS,
                    match std::env::consts::ARCH {
                        "x86_64" => "x64",
                        "aarch64" => "arm64",
                        _ => "unsupported",
                    },
                ),
                [p, a] => (p.as_str(), a.as_str()),
                _ => return Err("import FILE [PLATFORM ARCH]".into()),
            };
            let mut text = String::new();
            std::fs::File::open(file)?
                .take(patchhandler::portable::LIMIT as u64 + 1)
                .read_to_string(&mut text)?;
            let mut review =
                patchhandler::portable::review(&text, folder, &cache, platform, arch, now)?;
            if target.is_empty() {
                review.apply_listing_exclusions(&cache)?;
            }
            if json {
                println!("{}", serde_json::to_string(&review)?)
            } else {
                println!("{platform} {arch} | {}", review.summary())
            }
        }
        [op, options @ ..]
            if op == "mcp" && !json && (options.is_empty() || options == ["--inventory"]) =>
        {
            mcp::serve(folder, &cache, !options.is_empty())?
        }
        [op] if op == "exclusion-history" => {
            let changes = patchhandler::exclusions::Policy::load(&cache)?.changes;
            if json {
                println!("{}", serde_json::to_string(&changes)?)
            } else {
                if changes.is_empty() {
                    println!("No exclusion changes recorded yet.");
                }
                for c in changes.iter().rev() {
                    println!(
                        "#{} {} {:?} | {} | {} | {}",
                        c.event,
                        c.timestamp,
                        c.source,
                        if c.removed { "Removed" } else { "Excluded" },
                        c.rule.id,
                        c.rule.description()
                    )
                }
            }
        }
        [op, rest @ ..] if matches!(op.as_str(), "exclude" | "unexclude" | "exclusions") => {
            use patchhandler::exclusions::{Policy, Rule};
            let policy =
                match rest {
                    [] if op == "exclusions" => Policy::load(&cache)?,
                    [id, kind, version @ ..] if op != "exclusions" && version.len() <= 1 => {
                        let rule = Rule::new(id, kind, version.first().map(String::as_str))?;
                        Policy::edit(&cache, rule, op == "unexclude")?
                    }
                    _ => return Err(
                        "use exclusions or exclude|unexclude ID all|major|minor|version [TARGET]"
                            .into(),
                    ),
                };
            if json {
                println!("{}", serde_json::json!({"schema":1,"rules":policy.rules}))
            } else {
                println!("{} update exclusions", policy.rules.len());
                for r in policy.rules {
                    println!("{} {:?} {}", r.id, r.kind, r.target.unwrap_or_default());
                }
            }
        }
        [op] if op == "runtimes" => {
            let _activity = patchhandler::schedule::guard(&cache)?;
            let data = patchhandler::runtime::scan();
            if json {
                println!("{}", serde_json::to_string(&data)?)
            } else {
                println!(
                    "{} runtime installations | {} unreadable registrations",
                    data.instances.len(),
                    data.unreadable
                );
                for r in data.instances {
                    println!(
                        "{} {} | {} | {} | {} | {} | preserve",
                        r.family,
                        r.version.as_deref().unwrap_or("unknown").escape_debug(),
                        r.architecture
                            .as_deref()
                            .unwrap_or("unknown")
                            .escape_debug(),
                        r.scope,
                        r.source,
                        r.location.to_string_lossy().escape_debug()
                    );
                }
            }
        }
        [op, platform, arch, workers, rate, ids @ ..]
            if matches!(op.as_str(), "verify-download" | "verify-publisher") =>
        {
            let signatures = op == "verify-publisher";
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
                return Err("interactive terminal required".into());
            }
            let limits = patchhandler::download::Limits {
                workers: workers.parse()?,
                bytes_per_second: rate.parse()?,
            };
            let plan =
                patchhandler::publication::plan::preview(folder, &cache, platform, arch, ids, now)?;
            for item in plan.items() {
                if let Some(reason) = patchhandler::download::skip_reason(item, signatures) {
                    eprintln!("Skipped {} {} | {reason}", item.name, item.version);
                }
            }
            let request = patchhandler::download::Review::batch(
                plan,
                limits,
                signatures,
                patchhandler::download::audit::Source::Cli,
            )?;
            let skipped = request.skipped().to_vec();
            let checks = if signatures && platform == "windows" {
                "SHA-256, native publisher and package identity checks"
            } else if signatures {
                "SHA-256, native publisher and app bundle checks (temporary ZIP extraction or read-only DMG mount)"
            } else {
                "SHA-256 only"
            };
            eprintln!(
                "Temporary download for {checks}. No installation. Local verification history enabled."
            );
            eprintln!(
                "Workers {} | aggregate limit {} bytes/s (0 unlimited)",
                limits.workers, limits.bytes_per_second
            );
            for item in request.items() {
                let artifact = item.artifact.as_ref().ok_or("unsupported selection")?;
                if signatures {
                    let signer = patchhandler::download::publisher::expected(artifact)
                        .map_err(|_| "no reviewed native signer for this target")?;
                    eprintln!("Expected signing identity {signer}");
                }
                eprintln!(
                    "{} {} {} {} {} {}",
                    item.name, item.version, platform, arch, artifact.url, artifact.sha256
                );
            }
            eprintln!(
                "To verify {} | Skipped {}",
                request.items().len(),
                skipped.len()
            );
            let fingerprint = request.fingerprint()?;
            eprintln!(
                "Type DOWNLOAD {} to approve these temporary downloads.",
                &fingerprint[..12]
            );
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            if input.trim() != format!("DOWNLOAD {}", &fingerprint[..12]) {
                return Err("cancelled".into());
            }
            let results = request.verify(&cache, &fingerprint)?;
            if json && signatures {
                println!(
                    "{}",
                    serde_json::json!({"checks":if platform=="windows"{vec!["sha256","publisher","package_identity"]}else{vec!["sha256","publisher","bundle_identity"]},"outcomes":results,"skipped":skipped})
                )
            } else if json && !skipped.is_empty() {
                println!(
                    "{}",
                    serde_json::json!({"outcomes":results,"skipped":skipped})
                )
            } else if json {
                println!("{}", serde_json::to_string(&results)?)
            } else {
                for item in &results {
                    match item.result {
                        Ok(n) => println!("{} | {checks} passed | {n} bytes", item.id),
                        Err(e) => println!("{} | failed | {}", item.id, e.guidance()),
                    }
                }
            }
            if !json {
                for item in &skipped {
                    println!("{} | skipped | {}", item.id, item.reason);
                }
            }
            if results.iter().any(|r| r.result.is_err()) {
                return Err("one or more checks failed".into());
            }
        }
        [op, query] if op == "search" => {
            let products = patchhandler::publication::snapshot::directory(
                folder,
                &cache,
                std::env::consts::OS,
                now,
            );
            let result = patchhandler::publication::catalog::search(
                folder,
                &cache,
                &products,
                query,
                usize::MAX,
            );
            let matches = result.combined(query);
            if json {
                println!("{}", serde_json::to_string(&matches)?)
            } else {
                for row in matches {
                    println!(
                        "{} | {}{}",
                        row["id"].as_str().unwrap(),
                        row["name"].as_str().unwrap(),
                        if row["source"] == "homebrew" {
                            " | Mac directory only"
                        } else if row["listing_only"] == true {
                            " | Windows directory only"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        [op, platform, arch, ids @ ..] if op == "plan" => {
            let plan =
                patchhandler::publication::plan::preview(folder, &cache, platform, arch, ids, now)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"plan":plan,"fingerprint":plan.fingerprint()?})
                )
            } else {
                println!("Preview only | {platform} {arch} | no changes");
                for item in plan.items() {
                    println!("{} {} | {}", item.name, item.version, item.status);
                    if let Some(security) = &item.security {
                        println!("  {}", security.notice().trim());
                    }
                    if let Some(a) = &item.artifact {
                        println!(
                            "  {} | {} | {} | {}",
                            a.format, a.architecture, item.privileges, item.interaction
                        );
                        println!("  {}\n  SHA-256 {}", a.url, a.sha256);
                    }
                }
                println!("Review fingerprint {}", plan.fingerprint()?);
            }
        }
        [op, platform, ids @ ..] if op == "refresh-many" && !ids.is_empty() => {
            let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
            let records =
                patchhandler::publication::refresh_selected(folder, &cache, platform, &ids)?;
            if json {
                println!("{}", serde_json::to_string(&records)?)
            } else {
                for r in records {
                    println!("Verified {} {} for {}", r.name, r.version, r.platform)
                }
            }
        }
        [op, platform, id] if op == "refresh" => {
            let r = patchhandler::publication::refresh_selected(folder, &cache, platform, &[id])?
                .pop()
                .ok_or("missing catalog result")?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!("Verified {} {} for {}", r.name, r.version, r.platform);
            }
        }
        [op, action] if op == "snapshots" => {
            use patchhandler::observations;
            match action.as_str() {
                "enable" | "disable" => observations::configure(&cache, action == "enable")?,
                "show" => {}
                _ => return Err("snapshots enable|disable|show".into()),
            }
            let v = observations::view(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&v)?)
            } else {
                println!(
                    "Local snapshots {} | last complete {:?} | incomplete {:?}",
                    v.enabled, v.baseline, v.incomplete
                );
                for i in v.items {
                    println!(
                        "{} {} | {} | {} | {}",
                        i.product,
                        i.version.as_deref().unwrap_or("unknown"),
                        i.scope,
                        i.source,
                        i.confidence()
                    )
                }
                for change in v.changes.iter().rev() {
                    println!("{} | {}", change.at, change.description())
                }
            }
        }
        #[cfg(windows)]
        [op, id] if op == "recheck-winget" => {
            let state = patchhandler::publication::winget::handoff::recheck(folder, &cache, id)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"id":id,"state":state,"message":state.recheck_message()})
                );
            } else {
                println!("{id} | {}", state.recheck_message());
            }
        }
        [op] if op == "manager-history" => {
            let events = patchhandler::publication::winget::results::history(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&events)?)
            } else {
                if events.is_empty() {
                    println!("No package manager results recorded yet.");
                }
                for e in events.iter().rev() {
                    println!("{} {} | {}", e.id, e.version_label(), e.description());
                }
            }
        }
        [op, id] if op == "recheck-install" => {
            let observation = patchhandler::updates::results::recheck(&cache, id)?;
            if json {
                println!("{}", serde_json::to_string(&observation)?);
            } else {
                println!(
                    "{} {} | {} | {}",
                    observation.id,
                    observation.version,
                    observation.original_state.label(),
                    observation.description()
                );
            }
        }
        [op] if op == "install-history" => {
            let rows = patchhandler::updates::results::history(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&rows)?)
            } else {
                if rows.is_empty() {
                    println!("No installs or updates recorded yet.");
                }
                for row in rows.iter().rev() {
                    println!("{}", row.description())
                }
            }
        }
        [op] if op == "verification-history" => {
            let events = patchhandler::download::audit::history(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&events)?)
            } else {
                if events.is_empty() {
                    println!("No download verifications recorded yet.");
                }
                for e in events.iter().rev() {
                    println!(
                        "#{} {} | {} {} {} {} | {} | plan {}",
                        e.event,
                        e.timestamp,
                        e.artifact.id,
                        e.artifact.version,
                        e.artifact.platform,
                        e.artifact.architecture,
                        e.summary(),
                        e.plan
                    )
                }
            }
        }
        [op] if op == "history" => {
            let events = report::history(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&events)?);
            } else {
                if events.is_empty() {
                    println!("No checks recorded yet.");
                }
                for e in events {
                    println!(
                        "{} {} | {} instances | {} mapped | {} unreadable | {} unavailable | {} affected installations{}{}{}",
                        e.timestamp,
                        e.operation,
                        e.instances,
                        e.mapped,
                        e.unreadable,
                        e.unavailable,
                        e.affected,
                        e.advisory_summary
                            .map(|s| format!(" | {}", s.label()))
                            .unwrap_or_default(),
                        e.refresh_deferred
                            .map(|r| format!(" | {}", r.label()))
                            .unwrap_or_default(),
                        e.notification
                            .map(|n| format!(" | {}", n.label()))
                            .unwrap_or_default()
                    );
                }
            }
        }
        [op] if matches!(op.as_str(), "scan" | "check" | "vulnerabilities") => {
            let _activity = patchhandler::schedule::guard(&cache)?;
            let inventory = inventory::scan()?;
            let result = if op == "scan" {
                Report {
                    inventory,
                    additional: Default::default(),
                    assessments: vec![],
                }
            } else {
                report::check(inventory, folder, &cache, std::env::consts::OS, now)
            };
            report::record(&cache, op, now, &result)?;
            if json && op == "vulnerabilities" {
                println!(
                    "{}",
                    serde_json::json!({"inventory":result.inventory,"assessments":result.assessments,"advisory_summary":result.advisory_summary()})
                );
            } else if json {
                println!("{}", serde_json::to_string(&result)?);
            } else {
                println!(
                    "{} instances | {} unreadable",
                    result.inventory.instances.len(),
                    result.inventory.unreadable
                );
                if let Some(note) = result.unchecked_note() {
                    println!("{note}");
                }
                if op == "vulnerabilities" {
                    println!("{}", result.advisory_summary().label());
                }
                for (i, item) in result.inventory.instances.iter().enumerate() {
                    if op == "vulnerabilities" && item.id.is_none() {
                        continue;
                    }
                    println!(
                        "{} {} | {} | {} | {}",
                        item.name.escape_debug(),
                        item.version.as_deref().unwrap_or("?").escape_debug(),
                        item.scope,
                        item.source,
                        item.id.unwrap_or("unmapped")
                    );
                    if let Some(a) = result.assessments.get(i) {
                        print_assessment(a);
                    }
                }
                if op != "scan" {
                    caution();
                }
            }
        }
        [platform, id, version] => {
            let a = report::assess(folder, &cache, platform, id, version, now)?;
            if json {
                println!("{}", serde_json::to_string(&a)?);
            } else {
                if let Some(t) = a.observed {
                    println!(
                        "Verified catalog | observation age {} hours",
                        (now - t) / 3600
                    );
                }
                println!("{} installed {}", id.escape_debug(), version.escape_debug());
                print_assessment(&a);
                caution();
            }
        }
        _ => {
            return Err(concat!(
                "usage: patchhandler scan|check|vulnerabilities|history|exclusion-history|verification-history|install-history|manager-history|runtimes|test-notification",
                " OR folders [add|remove PATH] OR manager-evidence OR receipts [PACKAGE_ID] OR advisory CVE-ID [--json] OR refresh-cask OR refresh-winget OR verify-cask OR cask-updates OR cask-local TOKEN [--json] OR cask-versions TOKEN OR review-winget-update ID... [--json] OR review-winget ID... [--json] OR update-winget ID... [--json] OR install-winget ID... [--json] OR recheck-install ID [--json] OR recheck-winget ID OR verify-winget OR winget-updates [--json] OR winget-matches [--json] OR winget-versions ID OR catalog-counts [--json] OR review-release FOLDER [--json] OR verify-staged-release [--json] OR stage-release FOLDER OR verify-catalog OR snapshots enable|disable|show OR schedule status|last [--json] OR schedule preview|enable HH:MM HOURS [--login] [--refresh] OR schedule remove [--legacy-cwd] OR scheduled-check OR verify-download|verify-publisher PLATFORM ARCH WORKERS RATE ID... OR flatpak-updates [--json] OR update-flatpak ID (Linux) OR automatic-updates [status] | on ID | off ID | all on|off OR rollback-plan ID VERSION OR install-plan ID... OR update-plan --all|ID... OR export FILE [[--include-python] [--include-sdks]|ID...] OR import FILE [PLATFORM ARCH] OR import-local FILE [--json] OR mcp [--inventory] OR search QUERY OR plan PLATFORM ARCH ID... OR refresh-many PLATFORM ID... OR refresh PLATFORM ID OR windows|macos ID VERSION [--json]"
            )
            .into());
        }
    }
    Ok(())
}

fn caution() {
    println!("Absence of a match does not establish safety.");
}
