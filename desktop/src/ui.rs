#[cfg(all(target_os = "macos", feature = "code-pilot"))]
use patchhandler::download::code;
#[cfg(all(windows, target_arch = "x86_64", feature = "code-pilot"))]
use patchhandler::download::code_windows as code;
#[cfg(all(
    any(target_os = "macos", all(windows, target_arch = "x86_64")),
    feature = "code-pilot"
))]
fn code_tab(tab: usize) -> bool {
    tab == 1 || (cfg!(target_os = "macos") && tab == 3)
}
use crate::model::{self, Data, TABS};
use gpui::{Context, FocusHandle, FontWeight, KeyDownEvent, Window, div, prelude::*, px, rgb};
use patchhandler::download::{Review, audit};
use patchhandler::exclusions::{Policy, Rule, Source};
use patchhandler::preferences::{Change, Preferences};
use std::collections::BTreeSet;
#[cfg(all(
    any(target_os = "macos", all(windows, target_arch = "x86_64")),
    feature = "code-pilot"
))]
fn code_review_text(summary: &str) -> String {
    #[cfg(windows)]
    {
        format!(
            "Review VS Code update\n\n{summary}\n\nChoose Update VS Code to download, verify and open setup. Escape cancels this review."
        )
    }
    #[cfg(target_os = "macos")]
    format!(
        "Review VS Code\n\n{summary}\n\nConfirm to download, verify and place the signed app. Escape cancels this review."
    )
}
#[cfg(all(
    any(target_os = "macos", all(windows, target_arch = "x86_64")),
    feature = "code-pilot"
))]
fn code_confirmation_ready(
    displayed: Option<&str>,
    summary: &str,
    elapsed: std::time::Duration,
) -> bool {
    elapsed >= std::time::Duration::from_millis(800)
        && displayed == Some(code_review_text(summary).as_str())
}
#[cfg(all(
    test,
    any(target_os = "macos", all(windows, target_arch = "x86_64")),
    feature = "code-pilot"
))]
#[test]
fn code_install_requires_current_visible_confirmation() {
    use std::time::Duration;
    let text = code_review_text("VS Code 1");
    let ready = Duration::from_secs(1);
    assert!(code_confirmation_ready(Some(&text), "VS Code 1", ready));
    assert!(!code_confirmation_ready(None, "VS Code 1", ready));
    assert!(!code_confirmation_ready(Some(&text), "VS Code 2", ready));
    assert!(!code_confirmation_ready(
        Some(&text),
        "VS Code 1",
        Duration::ZERO
    ));
    assert!(!code_confirmation_ready(
        Some("Review downloads"),
        "VS Code 1",
        ready
    ));
    assert!(!code_confirmation_ready(
        Some("Review installation\n\nVS Code 1\n\nChoose Install Firefox"),
        "VS Code 1",
        ready
    ));
}
#[cfg(all(
    feature = "firefox-pilot",
    any(target_os = "macos", all(windows, target_arch = "x86_64"))
))]
fn review_text(summary: &str, update: bool) -> String {
    if update {
        return format!(
            "Review Firefox update\n\n{summary}\n\nChoose Update Firefox to download, verify and replace the existing copy. Escape cancels this review."
        );
    }
    format!(
        "Review installation\n\n{summary}\n\nChoose Install Firefox to download, verify and install. Escape cancels this review."
    )
}
#[cfg(all(
    feature = "firefox-pilot",
    any(target_os = "macos", all(windows, target_arch = "x86_64"))
))]
fn confirmation_ready(
    displayed: Option<&str>,
    summary: &str,
    elapsed: std::time::Duration,
    update: bool,
    tab: usize,
) -> bool {
    tab == if update { 1 } else { 3 }
        && elapsed >= std::time::Duration::from_millis(800)
        && displayed == Some(review_text(summary, update).as_str())
}
#[cfg(all(
    feature = "firefox-pilot",
    any(target_os = "macos", all(windows, target_arch = "x86_64"))
))]
#[test]
fn install_requires_current_visible_confirmation() {
    use std::time::Duration;
    let text = review_text("Firefox 1", false);
    let ready = Duration::from_secs(1);
    let update = review_text("Firefox 1", true);
    let valid = |shown: &str, updating, tab| {
        confirmation_ready(Some(shown), "Firefox 1", ready, updating, tab)
    };
    assert!(valid(&update, true, 1));
    assert!(!valid(&update, true, 3));
    assert!(!valid(&text, true, 1));
    assert!(!valid(&update, false, 3));
    assert!(valid(&text, false, 3));
    assert!(!valid(&text, false, 1));
    assert!(!valid("Review downloads", false, 3));
    assert!(!confirmation_ready(None, "Firefox 1", ready, false, 3));
    assert!(!confirmation_ready(
        Some(&text),
        "Firefox 2",
        ready,
        false,
        3
    ));
    assert!(!confirmation_ready(
        Some(&text),
        "Firefox 1",
        Duration::ZERO,
        false,
        3
    ));
}

#[cfg(any(
    all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ),
    all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    )
))]
fn single_update(
    expected: &str,
    selected: usize,
    source: audit::Source,
    skipped: usize,
    ids: impl IntoIterator<Item = impl AsRef<str>>,
) -> bool {
    selected == 1
        && source == audit::Source::DesktopUpdates
        && skipped == 0
        && ids.into_iter().map(|id| id.as_ref() == expected).eq([true])
}

#[cfg(any(
    all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ),
    all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    )
))]
#[test]
fn update_requires_exact_selection() {
    use audit::Source::{Desktop, DesktopUpdates};
    for id in ["microsoft.visualstudiocode", "mozilla.firefox"] {
        assert!(single_update(id, 1, DesktopUpdates, 0, [id]));
        assert!(!single_update(id, 2, DesktopUpdates, 0, [id]));
        assert!(!single_update(id, 1, Desktop, 0, [id]));
        assert!(!single_update(id, 1, DesktopUpdates, 1, [id]));
        assert!(!single_update(id, 1, DesktopUpdates, 0, [id, id]));
        assert!(!single_update(id, 1, DesktopUpdates, 0, ["other"]));
    }
}

fn separate_update<'a>(
    pilot: Option<(&'static str, &'static str)>,
    source: audit::Source,
    ready: impl Iterator<Item = &'a str>,
    skipped: impl Iterator<Item = &'a str>,
) -> Option<(&'static str, &'static str)> {
    let (id, label) = pilot?;
    if source != audit::Source::DesktopUpdates {
        return None;
    }
    let mut matches = 0;
    let mut other = false;
    for item in ready {
        if item == id {
            matches += 1;
        } else {
            other = true;
        }
    }
    for item in skipped {
        if item == id {
            return None;
        }
        other = true;
    }
    (matches == 1 && other).then_some((id, label))
}

#[test]
fn separate_update_requires_one_ready_copy_in_a_mixed_review() {
    use audit::Source::{Desktop, DesktopUpdates};
    for id in ["mozilla.firefox", "microsoft.visualstudiocode"] {
        let pilot = Some((id, "Review only"));
        let check = |ready: &[&str], skipped: &[&str]| {
            separate_update(
                pilot,
                DesktopUpdates,
                ready.iter().copied(),
                skipped.iter().copied(),
            )
        };
        assert_eq!(check(&[id], &["google.chrome"]), pilot);
        assert_eq!(check(&["google.chrome", id], &[]), pilot);
        assert_eq!(check(&[id], &[]), None);
        assert_eq!(check(&[id, id], &["google.chrome"]), None);
        assert_eq!(check(&[id, "google.chrome"], &[id]), None);
        assert_eq!(check(&["google.chrome"], &[id]), None);
        assert_eq!(
            separate_update(
                pilot,
                Desktop,
                [id, "other"].into_iter(),
                std::iter::empty()
            ),
            None
        );
        assert_eq!(
            separate_update(
                None,
                DesktopUpdates,
                [id, "other"].into_iter(),
                std::iter::empty()
            ),
            None
        );
    }
}

type UpdateChoice = (&'static str, &'static str);

fn setup_choices<'a>(
    code: bool,
    firefox: bool,
    source: audit::Source,
    ready: impl Iterator<Item = &'a str> + Clone,
    skipped: impl Iterator<Item = &'a str> + Clone,
) -> Vec<UpdateChoice> {
    [
        code.then_some(("microsoft.visualstudiocode", "Review VS Code only")),
        firefox.then_some(("mozilla.firefox", "Review Firefox only")),
    ]
    .into_iter()
    .filter_map(|pilot| separate_update(pilot, source, ready.clone(), skipped.clone()))
    .collect()
}

#[test]
fn mixed_review_keeps_independent_setup_choices() {
    use audit::Source::DesktopUpdates;
    let code = "microsoft.visualstudiocode";
    let firefox = "mozilla.firefox";
    let choices = |enabled, skipped: Vec<&'static str>| {
        setup_choices(
            true,
            enabled,
            DesktopUpdates,
            [code, firefox].into_iter(),
            skipped.into_iter(),
        )
        .into_iter()
        .map(|p| p.0)
        .collect::<Vec<_>>()
    };
    assert_eq!(choices(true, vec![]), [code, firefox]);
    assert_eq!(choices(false, vec![]), [code]);
    assert_eq!(choices(true, vec![code]), [firefox]);
    assert!(choices(true, vec![code, firefox]).is_empty());
}

impl Pending {
    fn separate(&self) -> Vec<UpdateChoice> {
        setup_choices(
            cfg!(all(
                any(target_os = "macos", all(windows, target_arch = "x86_64")),
                feature = "code-pilot"
            )),
            cfg!(all(target_os = "macos", feature = "firefox-pilot")),
            self.request.source(),
            self.request.items().iter().map(|i| i.id.as_str()),
            self.preflight_skips
                .iter()
                .chain(self.request.skipped())
                .map(|i| i.id.as_str()),
        )
    }
    fn update_choices(&self) -> &'static str {
        if !self.separate().is_empty() {
            return "\n\nReview one app separately for setup. Other ready apps and retryable skips stay in Review deferred for this session. Download and verify only checks the ready files without installing.";
        }
        #[cfg(all(windows, target_arch = "x86_64", feature = "code-pilot"))]
        if self.code_eligible {
            return "\n\nReview VS Code update shows the setup details. You must confirm separately before setup starts.\nDownload and verify only checks a temporary file and never opens setup.";
        }
        #[cfg(all(target_os = "macos", feature = "code-pilot"))]
        if self.code_eligible && self.tab == 1 {
            return "\n\nReview VS Code update checks the signed app and backup location. Confirm separately to replace the app.";
        }
        #[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
        if self.firefox_eligible {
            return "\n\nReview Firefox update checks the current copy and backup location. You must confirm separately before the update starts.";
        }
        "\n\nDownload and verify only checks temporary files. Nothing will be installed."
    }

    fn update(
        request: Review,
        _selected: usize,
        preflight_skips: Vec<patchhandler::download::Skipped>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            tab: 1,
            installation_warnings: String::new(),
            summary: String::new(),
            #[cfg(all(
                feature = "firefox-pilot",
                any(target_os = "macos", all(windows, target_arch = "x86_64"))
            ))]
            firefox_eligible: cfg!(target_os = "macos")
                && single_update(
                    "mozilla.firefox",
                    _selected,
                    request.source(),
                    request.skipped().len() + preflight_skips.len(),
                    request.items().iter().map(|i| i.id.as_str()),
                ),
            #[cfg(all(
                any(target_os = "macos", all(windows, target_arch = "x86_64")),
                feature = "code-pilot"
            ))]
            code_eligible: single_update(
                "microsoft.visualstudiocode",
                _selected,
                request.source(),
                request.skipped().len() + preflight_skips.len(),
                request.items().iter().map(|i| i.id.as_str()),
            ),
            preflight_skips,

            fingerprint: request.fingerprint()?,
            request,
        })
    }
    fn visible(&self, tab: usize, details: Option<&str>) -> bool {
        self.tab == tab && !self.summary.is_empty() && details == Some(self.summary.as_str())
    }
}
struct Pending {
    installation_warnings: String,
    preflight_skips: Vec<patchhandler::download::Skipped>,
    tab: usize,
    summary: String,
    #[cfg(all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    ))]
    firefox_eligible: bool,
    #[cfg(all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ))]
    code_eligible: bool,
    request: Review,
    fingerprint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanMode {
    Local,
    Exclusion,
    Online { manual: bool },
    RunSchedule(model::ActiveSchedule),
    ScheduledResult,
}
impl ScanMode {
    fn sync(self, demo: bool) -> Option<bool> {
        match self {
            Self::Online { manual } if !demo => Some(manual),
            _ => None,
        }
    }
    fn record(self) -> bool {
        self != Self::ScheduledResult
    }
}
#[test]
fn scheduled_refresh_stays_offline_without_duplicate_history() {
    assert_eq!(ScanMode::ScheduledResult.sync(false), None);
    assert!(!ScanMode::ScheduledResult.record());
    assert!(ScanMode::Local.record());
    assert!(ScanMode::Exclusion.record());
    assert_eq!(ScanMode::Exclusion.sync(false), None);
    assert_eq!(ScanMode::Online { manual: true }.sync(false), Some(true));
    assert_eq!(ScanMode::Online { manual: false }.sync(true), None);
}
#[derive(Default)]
struct SessionResults {
    latest: Option<String>,
    unread: bool,
    retry: Vec<model::Retry>,
    #[cfg(windows)]
    working: bool,
}
impl SessionResults {
    #[cfg(windows)]
    fn end_work(
        &mut self,
        origin: usize,
        tab: usize,
        details: Option<&str>,
        current: &str,
    ) -> bool {
        std::mem::take(&mut self.working) && tab == origin && details == Some(current)
    }
    fn finish(&mut self, message: &str, visible: bool, retry: &[model::Retry]) {
        self.retry = retry.to_vec();
        self.latest = Some(message.to_owned());
        self.unread = !visible;
    }
    fn available(&self, tab: usize) -> bool {
        self.latest.is_some() && (self.unread || tab == 4)
    }
    fn open(&mut self) -> Option<String> {
        self.unread = false;
        self.latest.clone()
    }
}

#[test]
fn download_reports_preserve_retry_scope_across_reopens() {
    let mut reports = SessionResults::default();
    let retry = [
        model::Retry::Update("mozilla.firefox"),
        model::Retry::Skipped("google.chrome"),
    ];
    reports.finish("completed in background", false, &retry);
    assert!(reports.available(1));
    for _ in 0..2 {
        assert_eq!(reports.open().as_deref(), Some("completed in background"));
        assert!(!reports.available(1));
        assert!(reports.available(4));
        assert_eq!(reports.retry, retry);
        assert_eq!(model::retry_selection(&reports.retry).unwrap().0, 1);
    }
    reports.finish("latest visible report", true, &[]);
    assert!(reports.retry.is_empty());
    assert!(!reports.available(3));
    assert_eq!(reports.open().as_deref(), Some("latest visible report"));
}

#[cfg(windows)]
#[test]
fn windows_reports_survive_dismissal_and_stay_in_history() {
    let mut reports = SessionResults::default();
    assert!(!reports.available(4));
    for (tab, details, visible) in [
        (3, None, false),
        (3, Some("other"), false),
        (4, Some("checking"), false),
        (3, Some("checking"), true),
    ] {
        reports.working = true;
        assert_eq!(reports.end_work(3, tab, details, "checking"), visible);
        assert!(!reports.end_work(3, 3, Some("checking"), "checking"));
    }
    reports.working = true;
    assert!(!reports.end_work(1, 3, Some("checking"), "checking"));
    reports.working = true;
    assert!(reports.end_work(1, 1, Some("checking"), "checking"));
    reports.finish("background batch", false, &[]);
    assert!(reports.available(3));
    assert_eq!(reports.open().as_deref(), Some("background batch"));
    assert!(!reports.available(3));
    assert!(reports.available(4));
    assert_eq!(reports.open().as_deref(), Some("background batch"));
    reports.finish("visible batch", true, &[]);
    assert!(!reports.available(3));
    assert_eq!(reports.open().as_deref(), Some("visible batch"));
}

#[cfg(windows)]
#[derive(Default)]
struct WindowsUpdates {
    picked: BTreeSet<String>,
    retry: Vec<String>,
}

#[cfg(windows)]
impl WindowsUpdates {
    const LIMIT: usize = patchhandler::publication::winget::handoff::Batch::LIMIT;

    fn toggle(&mut self, id: &str) {
        if !self.picked.remove(id) && self.picked.len() < Self::LIMIT {
            self.picked.insert(id.to_owned());
        }
    }

    fn selection(&self, mut visible: Vec<String>) -> Vec<String> {
        if self.picked.is_empty() {
            visible.truncate(Self::LIMIT);
        } else {
            visible.retain(|id| self.picked.contains(id));
            if visible.len() != self.picked.len() {
                return vec![];
            }
        }
        visible
    }

    fn finish(&mut self, report: &patchhandler::publication::winget::handoff::BatchReport) {
        self.picked.clear();
        self.retry = report.retry.clone();
    }
}

#[cfg(windows)]
#[test]
fn windows_update_selection_and_retry_never_expand_consent() {
    use patchhandler::publication::winget::handoff::BatchReport;
    let mut selection = WindowsUpdates::default();
    let all: Vec<_> = ["Z", "X", "Y", "A", "B", "C"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(selection.selection(all.clone()), all[..5]);
    selection.toggle("Y");
    selection.toggle("Z");
    assert_eq!(selection.selection(all.clone()), ["Z", "Y"]);
    assert!(selection.selection(vec!["Z".into(), "X".into()]).is_empty());
    for id in &all {
        if !selection.picked.contains(id) {
            selection.toggle(id)
        }
    }
    assert_eq!(selection.picked.len(), 5);
    selection.toggle("Z");
    selection.toggle("C");
    assert_eq!(selection.selection(all.clone()), all[1..]);
    selection.finish(&BatchReport {
        items: vec![],
        message: String::new(),
        retry: vec!["Y".into()],
    });
    assert!(selection.picked.is_empty());
    assert_eq!(selection.retry, ["Y"]);
    selection.finish(&BatchReport {
        items: vec![],
        message: String::new(),
        retry: vec![],
    });
    assert!(selection.retry.is_empty());
}

#[cfg(windows)]
enum WindowsAction {
    RetryUpdates,
    Updates(Vec<String>),
    Selection,
    Imported(Vec<String>),
    Single(String),
    Refresh,
    Confirm,
}

pub struct Desktop {
    icons: crate::icons::Icons,
    dark_brand: std::sync::Arc<gpui::Image>,
    review_timer: Option<gpui::Task<()>>,
    pending: Option<Pending>,
    #[cfg(all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    ))]
    install: Option<(
        patchhandler::download::pilot::InstallRequest,
        String,
        std::time::Instant,
    )>,
    #[cfg(all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ))]
    code_install: Option<(code::InstallRequest, String, std::time::Instant)>,
    retry: Vec<model::Retry>,
    installing: bool,
    install_progress: Option<String>,
    progress: Option<model::VerificationProgress>,
    stop_queue: patchhandler::download::QueueStop,
    viewing_progress: bool,
    deferred: model::DeferredReviews,
    download_results: SessionResults,
    preflight: bool,
    prefs: Preferences,
    prefs_error: bool,
    tray: crate::badge::Tray,
    /// Whether this copy opens at sign-in (Settings), or why that cannot be read.
    startup: Result<patchhandler::startup::State, String>,
    /// The saved automatic-update choice (Settings, Windows), or why it cannot be read.
    #[cfg(windows)]
    automatic: Result<patchhandler::automatic::Policy, String>,
    badge_timer: Option<gpui::Task<()>>,
    resident: bool,
    focus: FocusHandle,
    data: Data,
    packages: Option<Vec<model::Row>>,
    extra: Option<model::AdditionalUpdates>,
    tab: usize,
    demo: bool,
    busy: bool,
    refresh: bool,
    daily: Option<crate::DailyControl>,
    reports: &'static [crate::ReportView],
    actions: Vec<crate::HostAction>,
    pending_action: Option<PendingAction>,
    schedule_options: patchhandler::schedule::daily::Options,
    daily_time: crate::DailyTime,
    daily_state: Option<Result<Option<crate::DailyTime>, String>>,
    daily_wait: bool,

    query: String,
    chosen_updates: BTreeSet<&'static str>,
    archive: Option<patchhandler::publication::release::ArchiveRequest>,
    imported: Option<model::ImportedList>,
    queue: BTreeSet<&'static str>,
    portable_listings: BTreeSet<String>,
    #[cfg(windows)]
    manager_results: SessionResults,
    #[cfg(windows)]
    update_queue: WindowsUpdates,
    #[cfg(windows)]
    manager_retry: Vec<String>,
    #[cfg(windows)]
    manager_ids: Vec<String>,
    #[cfg(windows)]
    windows_groups: Option<model::WindowsGroups>,
    #[cfg(windows)]
    manager_timer: Option<gpui::Task<()>>,
    #[cfg(windows)]
    manager_review: Option<(patchhandler::publication::winget::handoff::Batch, bool)>,
    details: Option<String>,
    evidence: Option<(model::AdvisoryDetails, bool)>,
    detail_target: Option<(String, String)>,
    cursor: Option<usize>,
    details_scroll: gpui::ScrollHandle,
    settings_scroll: gpui::ScrollHandle,
    settings_controls: std::cell::RefCell<crate::controls::Registry>,
    scroll: gpui::ScrollHandle,
    offset: usize,
}
#[cfg(windows)]
fn native_window(window: &Window) -> Option<windows_sys::Win32::Foundation::HWND> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let RawWindowHandle::Win32(handle) = HasWindowHandle::window_handle(window).ok()?.as_raw()
    else {
        return None;
    };
    Some(handle.hwnd.get() as _)
}
fn restore(window: &Window) {
    #[cfg(windows)]
    if let Some(hwnd) = native_window(window) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IsIconic, SW_RESTORE, SW_SHOW, ShowWindowAsync,
        };
        // SAFETY: GPUI owns this live window for the duration of this callback.
        unsafe {
            ShowWindowAsync(
                hwnd,
                if IsIconic(hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
        }
    }
    window.activate_window();
}
#[cfg(windows)]
fn quit_shortcut(key: &str, modifiers: gpui::Modifiers, held: bool) -> bool {
    key == "q" && modifiers == gpui::Modifiers::control() && !held
}
#[cfg(all(test, windows))]
#[test]
fn quit_requires_a_deliberate_shortcut() {
    let ctrl = gpui::Modifiers::control();
    assert!(quit_shortcut("q", ctrl, false));
    assert!(!quit_shortcut("q", ctrl, true));
    assert!(!quit_shortcut("q", Default::default(), false));
    assert!(!quit_shortcut(
        "q",
        gpui::Modifiers {
            shift: true,
            ..ctrl
        },
        false
    ));
    assert!(!quit_shortcut(
        "q",
        gpui::Modifiers { alt: true, ..ctrl },
        false
    ));
    assert!(!quit_shortcut("w", ctrl, false));
}
/// What Portable apps says without a folder list: still loading, or the saved list is unreadable.
fn missing_folders_note(busy: bool) -> &'static str {
    if busy {
        "Loading..."
    } else {
        "Folder list unavailable. The saved list could not be read, so no extra folders are scanned."
    }
}
#[cfg(test)]
#[test]
fn an_unreadable_folder_list_is_said_not_hidden() {
    assert_eq!(missing_folders_note(true), "Loading...");
    assert!(missing_folders_note(false).starts_with("Folder list unavailable."));
}
/// Only the resident copy, started by the sign-in entry, goes straight to the tray.
fn starts_hidden(resident: bool, mut args: impl Iterator<Item = String>) -> bool {
    resident && args.any(|a| a == patchhandler::startup::AT_SIGN_IN)
}
/// Hiding needs a tray icon to come back from; without one the window stays open.
fn can_hide(resident: bool, tray_ready: bool) -> bool {
    resident && tray_ready
}
#[cfg(test)]
#[test]
fn sign_in_start_hides_only_the_resident_copy_with_a_tray() {
    let args = |a: &[&str]| {
        a.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    };
    let flag = patchhandler::startup::AT_SIGN_IN;
    assert!(starts_hidden(true, args(&["patchhandler-desktop", flag])));
    assert!(!starts_hidden(true, args(&["patchhandler-desktop"])));
    // A second copy started at sign-in only signals the first; it must not hide anything.
    assert!(!starts_hidden(false, args(&["patchhandler-desktop", flag])));
    assert!(!starts_hidden(
        true,
        args(&["patchhandler-desktop", "--at-sign-in=1"])
    ));
    assert!(can_hide(true, true));
    assert!(!can_hide(true, false));
    assert!(!can_hide(false, true));
}
#[derive(Clone, Copy)]
enum ListExtras {
    None,
    Python,
    Sdk,
    Both,
}
impl ListExtras {
    fn export(self, rows: &[model::Row]) -> Result<String, String> {
        patchhandler::portable::export(rows.iter().flat_map(|row| {
            let python = matches!(self, Self::Python | Self::Both);
            let sdk = matches!(self, Self::Sdk | Self::Both);
            [
                row.id,
                row.python_id.as_deref().filter(|_| python),
                row.sdk_id.as_deref().filter(|_| sdk),
            ]
            .into_iter()
            .flatten()
        }))
        .map_err(|e| e.to_string())
    }
}

#[test]
fn combined_runtime_export_keeps_parallel_series_private() {
    let mut app = model::Row::new(
        "private-name",
        "private-path".into(),
        "",
        "private-details".into(),
    );
    app.id = Some("mozilla.firefox");
    let mut rows = vec![app];
    for series in ["3.11", "3.14", "3.11"] {
        let mut row = model::Row::new("private-name", String::new(), "", String::new());
        row.python_id = Some(format!("python.series.{series}"));
        rows.push(row);
    }
    let mut sdk = model::Row::new("private-name", String::new(), "", String::new());
    sdk.sdk_id = Some("dotnet.sdk.8.0.1xx".into());
    rows.push(sdk);
    let combined = ListExtras::Both.export(&rows).unwrap();
    assert_eq!(
        combined.lines().skip(1).collect::<Vec<_>>(),
        [
            "dotnet.sdk.8.0.1xx",
            "mozilla.firefox",
            "python.series.3.11",
            "python.series.3.14"
        ]
    );
    assert!(!combined.contains("private"));
    assert_eq!(ListExtras::None.export(&rows).unwrap().lines().count(), 2);
    assert!(!ListExtras::Sdk.export(&rows).unwrap().contains("python."));
    assert!(
        !ListExtras::Python
            .export(&rows)
            .unwrap()
            .contains("dotnet.")
    );
}

fn schedule_summary(
    options: patchhandler::schedule::daily::Options,
    time: crate::DailyTime,
    active: bool,
) -> String {
    let state = if active { "Scheduled" } else { "Off - preview" };
    let mode = if options.refresh {
        ""
    } else {
        "  |  Local only"
    };
    format!(
        "{state}{mode}  |  {}  |  {} local time",
        options.label(),
        options.local_times(time)
    )
}

#[test]
fn schedule_summary_distinguishes_preview_from_active_checks() {
    let time = crate::DailyTime { hour: 9, minute: 0 };
    assert_eq!(
        schedule_summary(Default::default(), time, false),
        "Off - preview  |  Daily  |  09:00 local time"
    );
    let local = patchhandler::schedule::daily::Options {
        refresh: false,
        ..Default::default()
    };
    assert_eq!(
        schedule_summary(local, time, true),
        "Scheduled  |  Local only  |  Daily  |  09:00 local time"
    );
    let options = patchhandler::schedule::daily::Options {
        hours: 12,
        login: true,
        refresh: true,
    };
    assert_eq!(
        schedule_summary(options, time, true),
        "Scheduled  |  Every 12 hours and at sign-in  |  09:00, 21:00 local time"
    );
}

struct PendingAction {
    shown: std::time::Instant,
    index: usize,
    identity: std::sync::Arc<()>,
    review: crate::PreparedAction,
}
fn confirm_action(
    pending: &mut Option<PendingAction>,
    token: &std::sync::Arc<()>,
    displayed: Option<&str>,
) -> Option<crate::PreparedAction> {
    let current = pending.as_ref()?;
    if current.shown.elapsed().as_secs() == 0
        || !std::sync::Arc::ptr_eq(&current.identity, token)
        || displayed != Some(current.review.prompt.as_str())
    {
        return None;
    }
    pending.take().map(|p| p.review)
}

#[test]
fn host_confirmation_requires_matching_action_and_visible_prompt_once() {
    let token = std::sync::Arc::new(());
    let mut pending = Some(PendingAction {
        shown: std::time::Instant::now() - std::time::Duration::from_secs(2),
        index: 1,
        identity: token.clone(),
        review: crate::PreparedAction {
            prompt: "check".into(),
            execute: Box::new(|| Ok("confirmed".into())),
        },
    });
    assert!(confirm_action(&mut pending, &std::sync::Arc::new(()), Some("check")).is_none());
    assert!(confirm_action(&mut pending, &token, Some("other")).is_none());
    let action = confirm_action(&mut pending, &token, Some("check")).unwrap();
    assert_eq!((action.execute)().unwrap(), "confirmed");
    assert!(confirm_action(&mut pending, &token, Some("check")).is_none());
}

fn take_visible_result(
    active: &mut bool,
    expected_tab: usize,
    tab: usize,
    details: Option<&str>,
    message: &str,
) -> bool {
    std::mem::take(active) && tab == expected_tab && details == Some(message)
}

#[test]
fn list_results_require_the_original_visible_review_once() {
    let message = "Checking selected apps...";
    for (mut active, tab, details, expected) in [
        (false, 3, None, false),
        (false, 3, Some(message), false),
        (true, 3, None, false),
        (true, 3, Some("Other review"), false),
        (true, 0, Some(message), false),
        (true, 3, Some(message), true),
    ] {
        assert_eq!(
            take_visible_result(&mut active, 3, tab, details, message),
            expected
        );
        assert!(!take_visible_result(
            &mut active,
            3,
            3,
            Some(message),
            message
        ));
    }
}

#[test]
fn archive_review_cannot_return_after_hide_or_tab_change() {
    let message = "Checking the release signature and archive...";
    for (mut active, tab, expected) in [(false, 5, false), (true, 3, false), (true, 5, true)] {
        assert_eq!(
            take_visible_result(&mut active, 5, tab, Some(message), message),
            expected
        );
        assert!(!take_visible_result(
            &mut active,
            5,
            5,
            Some(message),
            message
        ));
    }
}

impl Desktop {
    pub(crate) fn can_quit(&self) -> bool {
        !self.busy && !self.daily_wait && !self.installing && self.progress.is_none()
    }
    fn quit_if_idle(&self, cx: &mut Context<Self>) {
        if self.can_quit() {
            cx.quit();
        }
    }
    pub(crate) fn dismiss_for_hide(&mut self) {
        let checking = self.preflight || self.viewing_progress;
        self.viewing_progress = false;
        self.retry.clear();
        self.detail_target = None;
        self.pending = None;
        self.clear_install_reviews();
        self.preflight = false;
        #[cfg(windows)]
        {
            self.manager_review = None;
            self.manager_timer = None;
        }
        #[cfg(windows)]
        let checking = checking || self.manager_results.working;
        if checking || !self.busy {
            self.details = None;
        }
    }
    /// Turns opening at sign-in on for this copy, or off. Only from the resident app.
    fn toggle_startup(&mut self, cx: &mut Context<Self>) {
        if !self.resident || self.demo {
            return;
        }
        let result = match self.startup {
            Ok(patchhandler::startup::State::On) => patchhandler::startup::disable(),
            _ => std::env::current_exe().and_then(|exe| patchhandler::startup::enable(&exe)),
        };
        self.startup = result
            .map_err(|e| e.to_string())
            .and_then(|()| startup_state());
        cx.notify();
    }
    /// Automatic updates for every supported app, on or off. Per-app choices stay as saved.
    #[cfg(windows)]
    fn toggle_automatic(&mut self, cx: &mut Context<Self>) {
        if self.demo {
            return;
        }
        self.automatic = model::cache().and_then(|dir| {
            let mut policy =
                patchhandler::automatic::Policy::load(&dir).map_err(|e| e.to_string())?;
            policy.all = !policy.all;
            policy.save(&dir).map_err(|e| e.to_string())?;
            patchhandler::automatic::Policy::load(&dir).map_err(|e| e.to_string())
        });
        cx.notify();
    }
    fn hide_to_tray(&mut self, _window: &Window, _cx: &mut Context<Self>) -> bool {
        if !can_hide(self.resident, self.tray.ready()) {
            return false;
        }
        self.dismiss_for_hide();
        _cx.notify();
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, ShowWindowAsync};
            // SAFETY: handle belongs to the GPUI window currently processing close.
            native_window(_window)
                .is_some_and(|hwnd| unsafe { ShowWindowAsync(hwnd, SW_HIDE) != 0 })
        }
        #[cfg(target_os = "macos")]
        {
            _cx.hide();
            true
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            false
        }
    }

    pub fn open(
        window: &mut Window,
        cx: &mut Context<Self>,
        daily: Option<crate::DailyControl>,
        reports: &'static [crate::ReportView],
        actions: Vec<crate::HostAction>,
        primary: Option<crate::instance::Primary>,
    ) -> Self {
        let resident = primary.is_some();
        if resident {
            let weak = cx.weak_entity();
            window.on_window_should_close(cx, move |window, cx| {
                weak.update(cx, |view, cx| !view.hide_to_tray(window, cx))
                    .unwrap_or(true)
            });
            // Opened at sign-in: go straight to the notification area or menu bar. Without a
            // tray icon the window simply stays open.
            if starts_hidden(resident, std::env::args()) {
                cx.on_next_frame(window, |this, window, cx| {
                    this.hide_to_tray(window, cx);
                });
            }
        }
        if let Some(owner) = primary {
            let checks = owner.checks.clone();
            cx.spawn(async move |this, cx| {
                while checks.recv().await.is_ok() {
                    // Merge create/remove notifications. Leave active reviews undisturbed.
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(500))
                        .await;
                    while checks.try_recv().is_ok() {}
                    loop {
                        let Ok(done) = this.update(cx, |view, cx| {
                            if view.busy || view.details.is_some() {
                                return false;
                            }
                            view.scan_mode(ScanMode::ScheduledResult, cx);
                            true
                        }) else {
                            return;
                        };
                        if done {
                            break;
                        }
                        cx.background_executor()
                            .timer(std::time::Duration::from_secs(10))
                            .await;
                    }
                    cx.background_executor()
                        .timer(std::time::Duration::from_secs(60))
                        .await;
                }
            })
            .detach();
            cx.spawn_in(window, async move |this, cx| {
                while owner.requests.recv().await.is_ok() {
                    if this
                        .update_in(cx, |_, window, cx| {
                            cx.activate(true);
                            restore(window);
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                drop(owner);
            })
            .detach();
        }
        let focus = cx.focus_handle().tab_index(0).tab_stop(true);
        focus.focus(window, cx);
        cx.on_focus_lost(window, |this, window, cx| {
            this.focus.focus(window, cx);
        })
        .detach();
        let demo = std::env::args().any(|s| s == "--demo");
        if !demo && daily.is_none() {
            cx.spawn(async move |this, cx| {
                let mut delay = 14400;
                loop {
                    cx.background_executor()
                        .timer(std::time::Duration::from_secs(delay))
                        .await;
                    let Ok(next) = this.update(cx, |view, cx| {
                        if !view.refresh {
                            return 14400;
                        }
                        if view.busy || view.details.is_some() {
                            return 900;
                        }
                        view.rescan(false, cx);
                        14400
                    }) else {
                        break;
                    };
                    delay = next;
                }
            })
            .detach();
        }
        let (mut tray, rx) = crate::badge::Tray::new(demo);
        tray.show(crate::badge::Badge::Unknown);
        cx.spawn_in(window, async move |this, cx| {
            while let Ok(action) = rx.recv().await {
                if this
                    .update_in(cx, |view, window, cx| {
                        if action == crate::badge::Action::Quit {
                            view.quit_if_idle(cx);
                            return;
                        }
                        if !view.busy && view.details.is_none() {
                            view.select(view.data.tray_badge().tab());
                        }
                        cx.activate(true);
                        restore(window);
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        let prefs = if demo {
            Ok(Preferences::default())
        } else {
            model::cache().and_then(|dir| Preferences::load(&dir).map_err(|e| e.to_string()))
        };
        let mut result = Self {
            icons: crate::icons::Icons::new(),
            dark_brand: std::sync::Arc::new(gpui::Image::from_bytes(
                gpui::ImageFormat::Svg,
                dark_mark().into_bytes(),
            )),
            review_timer: None,
            pending: None,
            #[cfg(all(
                feature = "firefox-pilot",
                any(target_os = "macos", all(windows, target_arch = "x86_64"))
            ))]
            install: None,
            #[cfg(all(
                any(target_os = "macos", all(windows, target_arch = "x86_64")),
                feature = "code-pilot"
            ))]
            code_install: None,
            retry: Vec::new(),
            installing: false,
            install_progress: None,
            progress: None,
            stop_queue: Default::default(),
            viewing_progress: false,
            deferred: Default::default(),
            download_results: SessionResults::default(),
            preflight: false,
            prefs_error: prefs.is_err(),
            prefs: prefs.unwrap_or_default(),
            tray,
            startup: startup_state(),
            #[cfg(windows)]
            automatic: if demo {
                Ok(Default::default())
            } else {
                model::cache().and_then(|dir| {
                    patchhandler::automatic::Policy::load(&dir).map_err(|e| e.to_string())
                })
            },
            badge_timer: None,
            resident,
            focus,
            data: Data::default(),
            packages: None,
            extra: None,
            tab: 1,
            demo,
            busy: false,
            refresh: false,
            daily: if demo { None } else { daily },
            reports,
            actions,
            pending_action: None,
            schedule_options: Default::default(),
            daily_time: crate::DailyTime { hour: 9, minute: 0 },
            daily_state: None,
            daily_wait: false,

            query: String::new(),
            chosen_updates: BTreeSet::new(),
            archive: None,
            imported: None,
            queue: BTreeSet::new(),
            portable_listings: BTreeSet::new(),
            #[cfg(windows)]
            manager_results: SessionResults::default(),
            #[cfg(windows)]
            update_queue: WindowsUpdates::default(),
            #[cfg(windows)]
            manager_retry: Vec::new(),
            #[cfg(windows)]
            manager_ids: Vec::new(),
            #[cfg(windows)]
            windows_groups: None,
            #[cfg(windows)]
            manager_timer: None,
            #[cfg(windows)]
            manager_review: None,
            details: None,
            evidence: None,
            detail_target: None,
            cursor: None,
            details_scroll: gpui::ScrollHandle::new(),
            settings_scroll: gpui::ScrollHandle::new(),
            settings_controls: Default::default(),
            scroll: gpui::ScrollHandle::new(),
            offset: 0,
        };
        result.reload(cx);
        result
    }
    fn release_archive(&mut self, folder: Option<std::path::PathBuf>, cx: &mut Context<Self>) {
        use patchhandler::publication::release::{ArchiveRequest, configured};
        if !configured()
            || !self.reports.is_empty()
            || self.demo
            || self.tab != 5
            || self.busy
            || self.daily_wait
        {
            return;
        }
        let (message, request) = if folder.is_some() {
            if self.details.is_some() {
                return;
            }
            ("Checking the release signature and archive...", None)
        } else {
            let Some(request) = self.archive.take() else {
                return;
            };
            let Some(displayed) = self
                .details
                .clone()
                .filter(|text| *text == request.summary())
            else {
                return;
            };
            ("Saving the verified archive...", Some((request, displayed)))
        };
        self.clear_install_reviews();
        // A pending offer can be dismissed. An approved save continues independently.
        let preparing = folder.is_some();
        self.preflight = preparing;
        self.busy = true;
        self.details_scroll.set_offset(Default::default());
        self.details = Some(message.into());
        let work = cx.background_executor().spawn(async move {
            match (folder, request) {
                (Some(path), None) => ArchiveRequest::prepare(path, model::cache()?)
                    .map(Some)
                    .map_err(|e| e.to_string()),
                (None, Some((offer, displayed))) => offer
                    .save(&displayed)
                    .map(|_| None)
                    .map_err(|e| e.to_string()),
                _ => Err("Release selection changed.".to_string()),
            }
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                let visible = if preparing {
                    take_visible_result(
                        &mut view.preflight,
                        5,
                        view.tab,
                        view.details.as_deref(),
                        message,
                    )
                } else {
                    view.tab == 5 && view.details.as_deref() == Some(message)
                };
                if visible {
                    view.details = Some(match result {
                        Ok(Some(offer)) => {
                            let summary = offer.summary();
                            view.archive = Some(offer);
                            summary
                        }
                        Ok(None) => concat!(
                            "Verified archive saved. PatchHandler is still running ",
                            "the current version."
                        )
                        .into(),
                        Err(e) => format!("Release unavailable. {e}"),
                    });
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn check_saved_update(&mut self, cx: &mut Context<Self>) {
        use patchhandler::publication::release;
        if !release::configured()
            || !self.reports.is_empty()
            || self.demo
            || self.tab != 5
            || self.busy
            || self.daily_wait
            || self.details.is_some()
        {
            return;
        }
        self.clear_install_reviews();
        self.details_scroll.set_offset(Default::default());
        self.host_task(
            "Saved PatchHandler update",
            "Checking the signature and saved archive...",
            Self::saved_update_report,
            cx,
        );
    }

    fn saved_update_report() -> Result<String, String> {
        use patchhandler::publication::release;
        match release::verify_staged(&model::cache()?) {
            Ok(review) => review.staged_summary().ok_or_else(|| "Verification incomplete.".into()),
            Err(err) if err.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {
                Ok("No saved archive for the latest offer. Choose Review PatchHandler update to select a release folder.".into())
            }
            Err(_) => Ok("The saved update could not be verified. Try again or review a fresh release folder. Nothing was installed.".into()),
        }
    }

    fn open_report(&mut self, report: crate::ReportView, cx: &mut Context<Self>) {
        self.host_task(report.title, "Reading report...", report.read, cx)
    }
    fn prepare_host_action(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.tab != 5 || self.busy || self.demo || self.daily_wait || self.details.is_some() {
            return;
        }
        let Some(action) = self.actions.get(index).copied() else {
            return;
        };
        self.clear_install_reviews();
        self.details_scroll.set_offset(Default::default());
        self.busy = true;
        self.preflight = true;
        let message = "Preparing review...";
        self.details = Some(message.into());
        let job = cx
            .background_executor()
            .spawn(async move { action.prepare() });
        cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if take_visible_result(
                    &mut view.preflight,
                    5,
                    view.tab,
                    view.details.as_deref(),
                    message,
                ) {
                    match result {
                        Ok(review) if !review.prompt.trim().is_empty() => {
                            view.details = Some(review.prompt.clone());
                            view.pending_action = Some(PendingAction {
                                shown: std::time::Instant::now(),
                                index,
                                identity: std::sync::Arc::new(()),
                                review,
                            });
                        }
                        Ok(_) => view.details = Some("Empty review. No action taken.".into()),
                        Err(e) => view.details = Some(e),
                    }
                }
                cx.notify();
            });
            cx.background_executor()
                .timer(std::time::Duration::from_secs(1))
                .await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
        cx.notify();
    }
    fn host_task(
        &mut self,
        title: &'static str,
        progress: &'static str,
        task: impl FnOnce() -> Result<String, String> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        if self.busy || self.demo || self.tab != 5 || self.daily_wait {
            return;
        }
        self.busy = true;
        self.details = Some(format!("{title}\n\n{progress}"));
        let work = cx.background_executor().spawn(async move { task() });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.tab == 5 && view.details.is_some() {
                    let body = result.unwrap_or_else(|e| format!("Report unavailable. {e}"));
                    view.details = Some(format!("{title}\n\n{body}"));
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn daily_action(&mut self, action: crate::DailyAction, cx: &mut Context<Self>) {
        let Some(control) = self.daily else { return };
        if self.daily_wait || self.demo {
            return;
        }
        self.daily_wait = true;
        let options = self.schedule_options;
        let public = self.resident;
        let work = cx.background_executor().spawn(async move {
            if public {
                patchhandler::schedule::daily::apply_options(action, options)
            } else {
                (control.apply)(action).map(|value| value.map(|time| (time, Default::default())))
            }
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.daily_wait = false;
                if let Ok(Some((hour, options))) = &result {
                    view.daily_time = *hour;
                    view.schedule_options = *options;
                }
                view.daily_state = Some(result.map(|v| v.map(|(time, _)| time)));
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn review_seconds(&self) -> Option<u64> {
        let now = model::now();
        if let Some(pending) = &self.pending
            && pending.visible(self.tab, self.details.as_deref())
        {
            return Some(pending.request.review_seconds(now));
        }
        #[cfg(all(
            feature = "firefox-pilot",
            any(target_os = "macos", all(windows, target_arch = "x86_64"))
        ))]
        if let Some((request, _, _)) = &self.install
            && self.details.as_deref()
                == Some(review_text(request.summary(), request.is_update()).as_str())
        {
            return Some(request.review_seconds(now));
        }
        #[cfg(all(
            feature = "code-pilot",
            any(target_os = "macos", all(windows, target_arch = "x86_64"))
        ))]
        if let Some((request, _, _)) = &self.code_install
            && self.details.as_deref() == Some(code_review_text(request.summary()).as_str())
        {
            return Some(request.review_seconds(now));
        }
        None
    }
    fn expire_review(&mut self, cx: &mut Context<Self>) -> bool {
        if self.review_seconds() != Some(0) {
            return false;
        }
        self.pending = None;
        self.clear_install_reviews();
        self.details_scroll.set_offset(Default::default());
        self.details=Some("Review expired. Return to the list and review your selection again. Nothing was downloaded or installed.".into());
        cx.notify();
        true
    }
    fn watch_review(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        let Some(seconds) = self.review_seconds() else {
            return;
        };
        self.review_timer = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_secs(seconds))
                .await;
            let _ = this.update(cx, |view, cx| {
                view.watch_review(cx);
            });
        }));
    }
    fn clear_install_reviews(&mut self) {
        self.pending_action = None;
        self.review_timer = None;
        self.evidence = None;
        self.archive = None;
        self.imported = None;
        #[cfg(all(
            feature = "firefox-pilot",
            any(target_os = "macos", all(windows, target_arch = "x86_64"))
        ))]
        {
            self.install = None;
        }
        #[cfg(all(
            any(target_os = "macos", all(windows, target_arch = "x86_64")),
            feature = "code-pilot"
        ))]
        {
            self.code_install = None;
        }
    }
    fn preference(&mut self, change: Change, cx: &mut Context<Self>) {
        self.pending = None;
        self.clear_install_reviews();
        self.retry.clear();
        if self.demo {
            self.prefs = self.prefs.changed(change);
        } else {
            match model::cache()
                .and_then(|dir| Preferences::update(&dir, change).map_err(|e| e.to_string()))
            {
                Ok(prefs) => {
                    self.prefs = prefs;
                    self.prefs_error = false;
                    if !prefs.daily_more_apps && self.data.clear_restored_suggestions() {
                        self.clear_update_selection();
                        self.reset_list();
                        self.tray.show(self.data.tray_badge());
                    }
                }
                Err(_) => self.prefs_error = true,
            }
        }
        cx.notify();
    }
    fn settings_button(
        &self,
        id: impl Into<gpui::ElementId>,
        label: impl Into<gpui::SharedString>,
        c: Palette,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let id = id.into();
        let control = self.settings_controls.borrow_mut().bind(id.clone(), cx);
        button_with_control(id, label, c, Some((control, self.settings_scroll.clone())))
    }
    fn retry_preferences(&mut self, cx: &mut Context<Self>) {
        if self.demo || self.busy {
            return;
        }
        self.pending = None;
        self.preflight = false;
        self.retry.clear();
        self.clear_install_reviews();
        #[cfg(windows)]
        {
            self.manager_review = None;
        }
        match model::cache().and_then(|dir| Preferences::load(&dir).map_err(|e| e.to_string())) {
            Ok(prefs) => {
                self.prefs = prefs;
                self.prefs_error = false;
                self.details = None;
                self.data.summary =
                    "Settings reloaded. Review downloads again before proceeding.".into();
            }
            Err(_) => {
                self.prefs_error = true;
                self.data.summary = "Settings still unavailable. Downloads remain paused.".into();
            }
        }
        cx.notify();
    }
    fn edit_folder(&mut self, path: std::path::PathBuf, add: bool, cx: &mut Context<Self>) {
        if self.busy || self.demo || self.tab != 5 {
            return;
        }
        let Ok(cache) = model::cache() else { return };
        self.busy = true;
        let work = cx.background_executor().spawn(async move {
            patchhandler::inventory::folders::change(&cache, &path, add).map_err(|e| e.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                match result {
                    Ok(()) => view.reload(cx),
                    Err(e) => {
                        view.data.summary = format!("Folder unchanged. {e}");
                        cx.notify()
                    }
                }
            });
        })
        .detach();
        cx.notify();
    }
    fn reload(&mut self, cx: &mut Context<Self>) {
        self.scan_mode(ScanMode::Local, cx);
    }
    fn rescan(&mut self, manual: bool, cx: &mut Context<Self>) {
        self.scan_mode(ScanMode::Online { manual }, cx)
    }
    fn scan_mode(&mut self, mode: ScanMode, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.packages = None;
        if mode != ScanMode::Exclusion {
            self.extra = None;
        }
        self.clear_update_selection();
        self.badge_timer = None;
        self.data.badge = crate::badge::Badge::Unknown;
        self.tray.show(self.data.badge);
        self.busy = true;
        self.reset_list();
        self.pending = None;
        self.clear_install_reviews();
        self.retry.clear();
        #[cfg(windows)]
        {
            self.manager_review = None;
        }
        self.details = None;
        self.detail_target = None;
        let demo = self.demo;
        let sync = mode.sync(demo);
        let schedule = match mode {
            ScanMode::RunSchedule(schedule) => Some(schedule),
            _ => None,
        };
        if sync.is_some() || schedule.is_some() {
            self.data.summary = "Checking for updates...".into();
        }
        let work = cx
            .background_executor()
            .spawn(async move { model::scan(demo, mode.record(), sync, schedule) });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                match result {
                    Ok(data) => {
                        for row in &data.sections[3] {
                            if row.installed
                                && let Some(id) = row.id
                            {
                                view.queue.remove(id);
                            }
                        }
                        view.data = data;
                        #[cfg(any(windows, target_os = "macos"))]
                        if mode == ScanMode::Exclusion
                            && let Some(list) = &view.extra
                        {
                            list.sync_review_rows(&mut view.data.sections[1]);
                        }
                    }
                    Err(e) if schedule.is_some() => {
                        view.data.summary = format!("Scheduled check unavailable. {e}");
                        if view.tab == 5 {
                            view.daily_action(crate::DailyAction::Status, cx);
                        }
                    }
                    Err(e) => {
                        view.data = Data {
                            summary: e,
                            ..Default::default()
                        }
                    }
                };
                if let Some(mut delay) = view.data.check_badge_time(model::now()) {
                    view.badge_timer = Some(cx.spawn(async move |this, cx| {
                        loop {
                            cx.background_executor()
                                .timer(std::time::Duration::from_secs(delay))
                                .await;
                            let Ok(Some(next)) = this.update(cx, |view, cx| {
                                let restored = view.data.restored_window;
                                let next = view.data.check_badge_time(model::now());
                                let expired =
                                    restored.is_some() && view.data.restored_window.is_none();
                                if expired {
                                    view.clear_update_selection();
                                    view.reset_list();
                                }
                                if next.is_none() || expired {
                                    if !view.tray.show(view.data.tray_badge()) {
                                        view.data.summary.push_str(" | Tray unavailable");
                                    }
                                    cx.notify();
                                }
                                next
                            }) else {
                                break;
                            };
                            delay = next;
                        }
                    }));
                }
                if !view.tray.show(view.data.tray_badge()) {
                    view.data.summary.push_str(" | Tray unavailable");
                }
                cx.notify()
            });
        })
        .detach();
        cx.notify();
    }
    fn change_rule(&mut self, rule: Rule, remove: bool, cx: &mut Context<Self>) {
        if self.demo || self.busy {
            return;
        }
        match model::cache().and_then(|cache| {
            Policy::change(&cache, rule, remove, Source::Desktop).map_err(|e| e.to_string())
        }) {
            Ok(policy) => {
                if let Some(list) = &mut self.extra {
                    list.apply_exclusions(&policy, &mut self.query);
                }
                self.scan_mode(ScanMode::Exclusion, cx);
            }
            Err(e) => {
                self.detail_target = None;
                self.details = Some(format!("Cannot save exclusion. {e}"));
                cx.notify();
            }
        }
    }
    fn describe_checks(&self, text: &mut String, pending: &Pending) {
        let bandwidth = if self.prefs.limits().bytes_per_second == 0 {
            "Unlimited".to_string()
        } else {
            format!("{} MiB/s", self.prefs.limits().bytes_per_second / 1048576)
        };
        text.push_str(&format!("\n\nDownload speed limit   {bandwidth}"));
        text.push_str(&format!(
            "\nTo verify   {}     Skipped   {}",
            pending.request.items().len(),
            pending.request.skipped().len() + pending.preflight_skips.len()
        ));
        if pending.request.items().len() > 1 {
            text.push_str(&format!(
                "\nSimultaneous downloads   {}",
                self.prefs.limits().workers
            ));
        }
        text.push_str("\nPatchHandler checks the file hash, publisher and package details. Results stay on this device. Your system may contact a certificate service.");
        if pending
            .request
            .items()
            .iter()
            .any(|i| i.artifact.as_ref().is_some_and(|a| a.format == "dmg"))
        {
            text.push_str("\nDisk images will be mounted read-only for inspection.")
        }
        if pending
            .request
            .items()
            .iter()
            .any(|i| i.artifact.as_ref().is_some_and(|a| a.format == "zip"))
        {
            text.push_str("\nZIP files will be extracted temporarily for app verification.");
        }
        text.push_str(&format!(
            "\nReview reference {}",
            &pending.fingerprint[..12]
        ));
    }
    fn review_retry(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.demo || self.prefs_error {
            return;
        }
        let Some((tab, ids)) = model::retry_selection(&self.retry) else {
            return;
        };
        self.select(tab);
        if tab == 1 {
            self.chosen_updates = ids;
            if model::review_ids(&self.data.sections[1], "", &self.chosen_updates).len()
                != self.chosen_updates.len()
            {
                self.deferred
                    .retain_available(&self.data.sections[1], &self.chosen_updates);
                self.clear_update_selection();
                self.details = Some(
                    "The available updates changed. Any remaining matches are in Review deferred."
                        .into(),
                );
            } else {
                self.review_updates(cx);
            }
        } else {
            self.review_ids(ids.into_iter().map(String::from).collect(), cx);
        }
    }
    #[cfg(any(windows, target_os = "macos"))]
    fn check_more(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.demo || self.tab != 1 || self.details.is_some() {
            return;
        }
        self.clear_update_selection();
        if self.extra.is_some() {
            self.extra = None;
            self.query.clear();
            self.reset_list();
            cx.notify();
            return;
        }
        self.busy = true;
        self.preflight = true;
        self.details = Some("Checking more apps…".into());
        let job = cx
            .background_executor()
            .spawn(async { model::additional_updates() });
        cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if std::mem::take(&mut view.preflight) && view.tab == 1 {
                    match result {
                        Ok(mut extra) => {
                            extra.remove_primary_updates(&view.data.sections[1]);
                            view.data.restored_window = None;
                            extra.sync_review_rows(&mut view.data.sections[1]);
                            if !view.tray.show(view.data.tray_badge()) {
                                view.data.summary.push_str(" | Tray unavailable");
                            }
                            view.extra = Some(extra);
                            view.details = None;
                            view.query.clear();
                            view.reset_list();
                        }
                        Err(e) => {
                            view.data.badge=view.data.badge.incomplete_refresh();
                            view.tray.show(view.data.tray_badge());
                            view.details = Some(format!("Could not check additional apps. Previous suggestions may be out of date. {e}"))
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn review_separate_update(&mut self, id: &'static str, cx: &mut Context<Self>) {
        if self.busy || self.demo || self.prefs_error || self.tab != 1 || self.expire_review(cx) {
            return;
        }
        let Some(pending) = self
            .pending
            .as_ref()
            .filter(|p| p.visible(self.tab, self.details.as_deref()))
            .filter(|p| p.separate().iter().any(|choice| choice.0 == id))
        else {
            return;
        };
        let selected = BTreeSet::from([id]);
        if model::review_ids(&self.data.sections[1], &self.query, &selected) != [id] {
            return;
        }
        self.deferred.save_remaining(
            id,
            pending.request.items().iter().map(|item| item.id.as_str()),
            &self.retry,
        );
        self.select(1);
        self.chosen_updates = selected;
        self.review_updates(cx);
    }
    #[cfg(windows)]
    fn update_packages(&self) -> Vec<String> {
        let rows = self
            .extra
            .as_ref()
            .map_or(self.data.sections[1].as_slice(), |e| e.rows.as_slice());
        model::review_packages(rows, &self.query)
    }
    #[cfg(windows)]
    fn review_packages(&mut self, cx: &mut Context<Self>) {
        let ids = self.update_queue.selection(self.update_packages());
        self.manager_action(WindowsAction::Updates(ids), cx);
    }
    fn clear_update_selection(&mut self) {
        self.chosen_updates.clear();
        #[cfg(windows)]
        self.update_queue.picked.clear();
    }
    fn review_updates(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.demo {
            return;
        }
        let ids = model::review_ids(&self.data.sections[1], &self.query, &self.chosen_updates);
        #[cfg(windows)]
        if !self.update_queue.picked.is_empty()
            || self.extra.is_some()
            || (ids.is_empty() && self.chosen_updates.is_empty())
        {
            self.review_packages(cx);
            return;
        }
        if ids.is_empty() || self.tab != 1 || self.extra.is_some() {
            return;
        }
        self.pending = None;
        self.retry.clear();
        let reviewed = ids.clone();
        self.preflight = true;
        self.details = Some("Checking updates for review...".into());
        self.busy = true;
        let work = cx.background_executor().spawn(async move {
            model::cache().and_then(|cache| {
                patchhandler::updates::prepare(&model::catalog(), &cache, &ids)
                    .map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if std::mem::take(&mut view.preflight)
                    && view.tab == 1
                    && reviewed
                        == model::review_ids(
                            &view.data.sections[1],
                            &view.query,
                            &view.chosen_updates,
                        )
                {
                    view.details = Some(match result {
                        Err(e) => format!("Update review unavailable. {e}"),
                        Ok(review) => {
                            view.retry = review
                                .retryable_skips()
                                .into_iter()
                                .map(model::Retry::Skipped)
                                .collect();
                            let preflight_skips = review.preflight_skips();
                            let mut text = review.desktop_summary();
                            let pending =
                                review
                                    .verification(view.prefs.limits())
                                    .and_then(|request| {
                                        request
                                            .map(|request| {
                                                Pending::update(
                                                    request,
                                                    reviewed.len(),
                                                    preflight_skips,
                                                )
                                            })
                                            .transpose()
                                    });
                            match pending {
                                Ok(Some(mut pending)) => {
                                    text.push_str(pending.update_choices());
                                    if !pending.preflight_skips.is_empty()
                                        || !pending.request.skipped().is_empty()
                                    {
                                        text.push_str("\n\nFiles to verify");
                                        for item in pending.request.items() {
                                            text.push_str(&format!(
                                                "\n{} {}",
                                                item.name, item.version
                                            ));
                                        }
                                    }
                                    for item in pending.request.skipped() {
                                        text.push_str(&format!(
                                            "\n{} skipped. {}",
                                            item.name, item.reason
                                        ));
                                    }
                                    view.describe_checks(&mut text, &pending);
                                    pending.summary = text.clone();
                                    view.pending = Some(pending);
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    text.push_str(&format!("\n\nVerification unavailable. {e}"))
                                }
                            }
                            text
                        }
                    });
                    view.watch_review(cx);
                }
                cx.notify()
            });
        })
        .detach();
        cx.notify();
    }
    #[cfg(windows)]
    fn watch_confirmation(&mut self, cx: &mut Context<Self>) {
        let mut next = self
            .manager_review
            .as_ref()
            .and_then(|(r, _)| r.confirmation().1);
        self.manager_timer = Some(cx.spawn(async move |this, cx| {
            while let Some(delay) = next {
                cx.background_executor().timer(delay).await;
                next = this
                    .update(cx, |view, cx| {
                        let (review, _) = view.manager_review.as_ref()?;
                        cx.notify();
                        review.confirmation().1
                    })
                    .ok()
                    .flatten();
            }
        }));
    }
    #[cfg(windows)]
    fn manager_action(&mut self, action: WindowsAction, cx: &mut Context<Self>) {
        let origin = self.tab;
        let updating = match &action {
            WindowsAction::RetryUpdates => true,
            WindowsAction::Updates(ids) => {
                let visible = self.update_packages();
                if !ids.iter().all(|id| visible.contains(id)) {
                    return;
                }
                true
            }
            WindowsAction::Confirm | WindowsAction::Refresh => self
                .manager_review
                .as_ref()
                .is_some_and(|(batch, _)| batch.is_update()),
            _ => false,
        };
        if origin != (if updating { 1 } else { 3 }) || self.busy || self.demo || self.prefs_error {
            return;
        }
        let Ok(cache) = model::cache() else { return };
        let folder = model::catalog();
        use patchhandler::publication::winget::handoff::Confirmation;
        let (offer, approval, from_selection) = match action {
            WindowsAction::Confirm | WindowsAction::Refresh => {
                let Some((review, from_selection)) = self.manager_review.as_ref() else {
                    return;
                };
                if self.details.as_deref() != Some(review.summary()) {
                    return;
                }
                match (action, review.confirmation().0) {
                    (WindowsAction::Refresh, Confirmation::Expired) => {
                        (Some(review.selected_ids().to_vec()), None, *from_selection)
                    }
                    (WindowsAction::Confirm, Confirmation::Ready) => {
                        let (review, from_selection) = self.manager_review.take().unwrap();
                        (
                            None,
                            Some((review, self.details.clone().unwrap())),
                            from_selection,
                        )
                    }
                    _ => {
                        cx.notify();
                        return;
                    }
                }
            }
            _ if self.details.is_some() => return,
            WindowsAction::RetryUpdates => (Some(self.update_queue.retry.clone()), None, false),
            WindowsAction::Selection => (Some(self.manager_ids.clone()), None, true),
            WindowsAction::Updates(ids) | WindowsAction::Imported(ids) => (Some(ids), None, false),
            WindowsAction::Single(id) => (Some(vec![id]), None, false),
        };
        if offer.as_ref().is_some_and(|ids| {
            ids.is_empty() || ids.len() > patchhandler::publication::winget::handoff::Batch::LIMIT
        }) {
            return;
        }
        let title = if approval.is_some() {
            "Waiting for Windows installer…"
        } else {
            "Checking installer…"
        };
        self.busy = true;
        if updating {
            self.manager_review = None;
            self.detail_target = None;
        } else {
            self.select(3);
        }
        self.details = Some(title.into());
        enum Outcome {
            Deferred(String, Vec<String>),
            Review(Box<patchhandler::publication::winget::handoff::Batch>),
            Finished(patchhandler::publication::winget::handoff::BatchReport),
        }
        let approval_was_given = approval.is_some();
        self.manager_results.working = true;
        self.details_scroll.set_offset(Default::default());
        let (tx, rx) =
            async_channel::bounded(patchhandler::publication::winget::handoff::Batch::LIMIT);
        let job = cx.background_executor().spawn(async move {
            if let Some(ids) = offer {
                use patchhandler::publication::winget::handoff::{Batch, DeferredReview};
                let prepare = if updating { Batch::prepare_updates } else { Batch::prepare };
                match prepare(&folder, &cache, &ids) {
                    Ok(r) => Ok(Outcome::Review(Box::new(r))),
                    Err(e) => {
                        let retry = DeferredReview::retry_ids(e.as_ref());
                        if updating && !retry.is_empty() {
                            Ok(Outcome::Deferred(e.to_string(), retry.to_vec()))
                        } else {
                            Err(e.to_string())
                        }
                    }
                }
            } else if let Some((review, text)) = approval {
                review
                    .install(&folder, &cache, &text, |index,total,id|{
                        let _=tx.try_send(format!("Processing {index} of {total} · {id}\n\nWindows may ask for confirmation. Closing this view does not stop the batch."));
                    })
                    .map(Outcome::Finished)
                    .map_err(|e| e.to_string())
            } else {
                Err("Review unavailable".into())
            }
        });
        cx.spawn(async move |this, cx| {
            let mut current = title.to_owned();
            while let Ok(message) = rx.recv().await {
                let _ = this.update(cx, |view, cx| {
                    if view.tab == origin && view.details.as_deref() == Some(current.as_str()) {
                        view.details = Some(message.clone());
                        cx.notify();
                    }
                });
                current = message;
            }
            let result = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                let active = view.manager_results.end_work(
                    origin,
                    view.tab,
                    view.details.as_deref(),
                    &current,
                );
                if approval_was_given && (active || view.details.is_none()) {
                    view.scan_mode(ScanMode::Local, cx);
                }
                let message = match result {
                    Ok(Outcome::Review(mut review)) if active => {
                        review.displayed();
                        let summary = review.summary().to_owned();
                        view.manager_review = Some((*review, from_selection));
                        view.watch_confirmation(cx);
                        summary
                    }
                    Ok(Outcome::Deferred(message, ids)) if active => {
                        view.update_queue.retry = ids;
                        view.update_queue.picked.clear();
                        format!("{message}\n\nNo updates started. Return to Updates and clear the filter to review again.")
                    }
                    Ok(Outcome::Review(_) | Outcome::Deferred(..)) => "Review cancelled".into(),
                    Ok(Outcome::Finished(report)) if updating => {
                        view.update_queue.finish(&report);
                        view.extra = None;
                        view.data.sections[1].retain(|row| row.additional_id.is_none());
                        if !view.busy {
                            view.tray.show(view.data.tray_badge());
                        }
                        if report.retry.is_empty() {
                            report.message
                        } else {
                            format!(
                                "{}\n\nChoose Review again in Updates to recheck skipped or failed apps.",
                                report.message
                            )
                        }
                    }
                    Ok(Outcome::Finished(report)) => {
                        if from_selection {
                            view.manager_ids.clear();
                        }
                        view.manager_retry = report.retry;
                        if view.manager_retry.is_empty() {
                            report.message
                        } else {
                            format!(
                                "{}\n\nIn Discover, choose Review again for {} apps.",
                                report.message,
                                view.manager_retry.len()
                            )
                        }
                    }
                    Err(e) => e,
                };
                if approval_was_given {
                    view.manager_results.finish(&message, active, &[]);
                }
                if active {
                    view.details_scroll.set_offset(Default::default());
                    view.details = Some(message);
                }
                cx.notify()
            });
        })
        .detach();
        cx.notify();
    }
    fn recheck_direct(
        &mut self,
        receipt: std::sync::Arc<patchhandler::updates::results::Receipt>,
        cx: &mut Context<Self>,
    ) {
        if self.tab != 4 || self.busy || self.demo || self.details.is_some() {
            return;
        }
        let title = format!(
            "Checking {} {}…",
            receipt.artifact.id, receipt.artifact.version
        );
        self.busy = true;
        self.details = Some(title.clone());
        let job = cx.background_executor().spawn(async move {
            match model::cache()
                .and_then(|dir| receipt.recheck_latest(&dir).map_err(|e| e.to_string()))
            {
                Ok(observation) => format!(
                    "{} {}\n\n{}\n\nOriginal result · {}\nNo installer was run.",
                    observation.id,
                    observation.version,
                    observation.description(),
                    observation.original_state.label()
                ),
                Err(err) => format!("Recheck unavailable. {err}"),
            }
        });
        cx.spawn(async move |this, cx| {
            let message = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.tab == 4 && view.details.as_deref() == Some(&title) {
                    view.details = Some(message);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    #[cfg(windows)]
    fn recheck_manager(&mut self, id: String, receipt: String, cx: &mut Context<Self>) {
        if self.tab != 4 || self.busy || self.demo || self.details.is_some() {
            return;
        }
        let Ok(cache) = model::cache() else { return };
        self.busy = true;
        let title = format!("Checking {id}…");
        self.details = Some(title.clone());
        let job = cx.background_executor().spawn(async move {
            patchhandler::publication::winget::handoff::recheck_selected(
                &model::catalog(),
                &cache,
                &id,
                &receipt,
            )
            .map(|state| {
                format!(
                    "{id}\n{}\n\nNo installer was run. The original result is preserved.",
                    state.recheck_message()
                )
            })
            .unwrap_or_else(|error| error.to_string())
        });
        cx.spawn(async move |this, cx| {
            let message = job.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.tab == 4 && view.details.as_deref() == Some(&title) {
                    view.scan_mode(ScanMode::Local, cx);
                    view.details = Some(message);
                } else {
                    view.data.summary = message;
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn reset_list(&mut self) {
        self.offset = 0;
        self.cursor = None;
        self.scroll.scroll_to_item(0);
    }

    fn list_key(&mut self, key: &str, cx: &mut Context<Self>) {
        let rows = self.data.visible_rows(
            self.tab,
            self.packages
                .as_deref()
                .or_else(|| self.extra.as_ref().map(|extra| extra.rows.as_slice())),
            &self.query,
        );
        if matches!(key, "enter" | "space") {
            let Some(row) = self.cursor.and_then(|i| rows.get(i)) else {
                return;
            };
            if key == "space" {
                #[cfg(windows)]
                if self.tab == 1
                    && !self.demo
                    && !self.busy
                    && !self.prefs_error
                    && let Some(key) = &row.update_package
                {
                    self.chosen_updates.clear();
                    self.update_queue.toggle(key);
                    return;
                }
                let Some(id) = row.id else { return };
                let set = match self.tab {
                    1 if row.available && !self.demo => &mut self.chosen_updates,
                    3 if !row.installed => &mut self.queue,
                    _ => return,
                };
                #[cfg(windows)]
                self.update_queue.picked.clear();
                if !set.remove(id) {
                    set.insert(id);
                }
            } else if self.packages.is_some() {
                self.package_history(Some(row.name.clone()), cx);
            } else {
                self.evidence = row.evidence.clone().map(|text| (text, false));
                self.retry = row.retry.into_iter().collect();
                self.detail_target = row.detail_target();
                self.details = Some(self.data.listing_details(
                    format!("{}\n{}\n\n{}", row.name, row.meta, row.detail),
                    row.winget_index,
                ));
            }
        } else if let Some(ix) = move_cursor(self.cursor, self.offset, rows.len(), key) {
            self.cursor = Some(ix);
            self.offset = ix / 30 * 30;
            self.scroll.scroll_to_item(ix - self.offset);
        }
    }

    fn select(&mut self, tab: usize) {
        if tab != self.tab {
            self.settings_scroll.set_offset(Default::default());
        }
        self.viewing_progress = false;
        self.packages = None;
        self.extra = None;
        self.preflight = false;
        self.tab = tab;
        self.query.clear();
        self.reset_list();
        self.clear_update_selection();
        self.pending = None;
        self.clear_install_reviews();
        self.retry.clear();
        #[cfg(windows)]
        {
            self.manager_review = None;
        }
        self.details = None;
        self.detail_target = None;
    }
    fn rollback_review(&mut self, cx: &mut Context<Self>) {
        if self.busy
            || self.demo
            || self.tab != 4
            || self.details.is_none()
            || self.packages.is_some()
        {
            return;
        }
        let Some((id, version)) = self.detail_target.take() else {
            return;
        };
        let pending = format!("Checking rollback to {version}...");
        self.details = Some(pending.clone());
        self.busy = true;
        let work=cx.background_executor().spawn(async move{
            let cache=model::cache()?;
            patchhandler::rollback::check(&model::catalog(),&cache,&id,&version)
                .map(|review|review.summary())
                .map_err(|_|"Could not check rollback. Wait for other checks to finish and try again. No changes made.".to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.tab == 4 && view.details.as_ref() == Some(&pending) {
                    view.details = Some(result.unwrap_or_else(|message| message));
                    view.details_scroll.set_offset(Default::default());
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn package_history(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        if self.busy || self.demo || self.tab != 4 || !cfg!(target_os = "macos") {
            return;
        }
        if id.is_none() && self.packages.take().is_some() {
            self.select(4);
            cx.notify();
            return;
        }
        self.busy = true;
        let work=cx.background_executor().spawn(async move {
            use patchhandler::inventory::receipts;
            if let Some(id)=id{
                let record=receipts::read(&id)?;
                let age=record.installed.filter(|t|*t<=model::now()).map(|t|match model::now().saturating_sub(t)/86400{0=>"less than a day ago".into(),1=>"one day ago".into(),d=>format!("{d} days ago")}).unwrap_or_else(||"unknown".into());
                Ok::<_,std::io::Error>((None,Some(format!("{}\n\nRecorded version {}\nInstalled {}\n\nThis receipt can remain after removal. It does not confirm the app is still installed.",id,record.version.as_deref().unwrap_or("unknown"),age))))
            }else{
                let rows=receipts::list()?.into_iter().map(|id|model::Row::new(&id,"Installer receipt".into(),"Details",String::new())).collect();
                Ok((Some(rows),None))
            }
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.tab == 4 && view.details.is_none() {
                    match result {
                        Ok((Some(rows), _)) => {
                            view.select(4);
                            view.packages = Some(rows);
                        }
                        Ok((None, details)) if view.packages.is_some() => view.details = details,
                        Err(_) => {
                            view.details = Some("Could not read macOS installer history.".into())
                        }
                        _ => {}
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn selected_list(&self) -> BTreeSet<String> {
        let ids = self
            .queue
            .iter()
            .map(|id| id.to_string())
            .chain(self.portable_listings.iter().cloned());
        #[cfg(windows)]
        let ids = ids.chain(self.manager_ids.iter().map(|id| format!("windows:{id}")));
        ids.collect()
    }
    fn list_task<T: Send + 'static>(
        &mut self,
        message: &'static str,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
        finish: impl FnOnce(&mut Self, Result<T, String>, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        self.clear_install_reviews();
        self.pending = None;
        self.retry.clear();
        self.details_scroll.set_offset(Default::default());
        self.busy = true;
        self.preflight = true;
        self.details = Some(message.into());
        let task = cx.background_executor().spawn(async move { work() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                // Dismissed reviews must never reopen or write to the clipboard.
                if take_visible_result(
                    &mut view.preflight,
                    3,
                    view.tab,
                    view.details.as_deref(),
                    message,
                ) {
                    finish(view, result, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn copy_list(&mut self, extras: ListExtras, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.tab == 0 {
            let list = extras.export(&self.data.sections[0]);
            self.finish_copy(list, extras, cx);
        } else if self.tab == 3 {
            let selected = self.selected_list();
            self.list_task(
                "Checking selected apps...",
                move || {
                    patchhandler::portable::export_selected(
                        &model::catalog(),
                        &model::cache()?,
                        selected.iter().map(String::as_str),
                    )
                    .map_err(|e| e.to_string())
                },
                |view, result, cx| view.finish_copy(result, ListExtras::None, cx),
                cx,
            );
        }
    }
    fn finish_copy(
        &mut self,
        list: Result<String, String>,
        extras: ListExtras,
        cx: &mut Context<Self>,
    ) {
        self.details = Some(match list {
            Ok(text) => {
                cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()));
                if matches!(extras, ListExtras::Both) {
                    format!(
                        "Copied apps, Python series and .NET SDK bands. Set up runtimes manually.\n\n{text}"
                    )
                } else if matches!(extras, ListExtras::Sdk) {
                    format!("Copied apps and stable .NET SDK bands for manual setup.\n\n{text}")
                } else if matches!(extras, ListExtras::Python) {
                    format!(
                        "Copied apps and Python series. Python requires manual setup.\n\n{text}"
                    )
                } else {
                    format!("Copied app list. Review entries before sharing.\n\n{text}")
                }
            }
            Err(e) => e,
        });
        cx.notify();
    }
    fn paste_list(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.tab != 3 {
            return;
        }
        let clipboard = cx.read_from_clipboard().and_then(|item| item.text());
        self.list_task(
            "Checking app list...",
            move || {
                let text = clipboard.ok_or_else(|| "Copy a package list first.".to_string())?;
                let arch = match std::env::consts::ARCH {
                    "x86_64" => "x64",
                    "aarch64" => "arm64",
                    _ => "unsupported",
                };
                let cache = model::cache()?;
                patchhandler::portable::review(
                    &text,
                    &model::catalog(),
                    &cache,
                    std::env::consts::OS,
                    arch,
                    model::now(),
                )
                .and_then(|mut review| {
                    review.apply_listing_exclusions(&cache)?;
                    Ok(review)
                })
                .map_err(|e| e.to_string())
            },
            Self::finish_import,
            cx,
        );
    }
    fn finish_import(
        &mut self,
        result: Result<patchhandler::portable::Review, String>,
        cx: &mut Context<Self>,
    ) {
        self.details = Some(match result {
            Ok(review) => {
                let preview = model::ImportedList::preview(
                    &review,
                    &self.data.sections[0],
                    &self.data.sections[3],
                );
                let text = preview.text.clone();
                #[cfg(windows)]
                {
                    self.windows_groups = model::WindowsGroups::new(preview.windows.clone())
                        .filter(|groups| groups.count() > 1);
                }
                self.imported = Some(preview);
                text
            }
            Err(e) => format!("Cannot import list. {e}"),
        });
        cx.notify();
    }
    #[cfg(all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    ))]
    fn review_firefox(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        if self.busy
            || self.prefs_error
            || self.demo
            || !(self.tab == 3 || cfg!(target_os = "macos") && self.tab == 1)
            || !self
                .pending
                .as_ref()
                .is_some_and(|p| p.firefox_eligible && p.visible(self.tab, self.details.as_deref()))
        {
            return;
        }
        let tab = self.tab;
        self.clear_install_reviews();
        self.pending = None;
        self.busy = true;
        self.preflight = true;
        self.details = Some("Checking Firefox and its installation location...".into());
        let work = cx.background_executor().spawn(async move {
            let cache = model::cache()?;
            patchhandler::download::pilot::InstallRequest::prepare_action(
                &model::catalog(),
                &cache,
                tab == 1,
            )
            .map_err(|e| e.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.preflight && view.tab == tab {
                    view.preflight = false;
                    view.details = Some(match result {
                        Ok(request) => {
                            let text = review_text(request.summary(), request.is_update());
                            let token = request.token().to_owned();
                            view.install = Some((request, token, std::time::Instant::now()));
                            text
                        }
                        Err(e) => format!("Installation unavailable. {e}"),
                    });
                    view.watch_review(cx);
                }
                cx.notify();
            });
            cx.background_executor()
                .timer(std::time::Duration::from_millis(810))
                .await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
        cx.notify();
    }
    #[cfg(all(
        feature = "firefox-pilot",
        any(target_os = "macos", all(windows, target_arch = "x86_64"))
    ))]
    fn install_firefox(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        if self.busy || self.prefs_error || self.demo || self.pending.is_some() {
            return;
        }
        let Some((request, token, shown)) = self.install.as_ref() else {
            return;
        };
        if !confirmation_ready(
            self.details.as_deref(),
            request.summary(),
            shown.elapsed(),
            request.is_update(),
            self.tab,
        ) || token != request.token()
        {
            return;
        }
        let Some((request, token, _)) = self.install.take() else {
            return;
        };
        self.run_installation(
            patchhandler::download::pilot::InstallStage::CheckingReview.text(),
            move |tx| request.install_with_progress(&token, |stage| {
                let _ = tx.try_send(stage.text());
            }).map_err(|e| format!("Firefox installation could not be confirmed. {e} Check installed apps before retrying.")),
            cx,
        );
    }
    #[cfg(all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ))]
    fn review_code(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        if self.busy
            || self.prefs_error
            || self.demo
            || !code_tab(self.tab)
            || !self
                .pending
                .as_ref()
                .is_some_and(|p| p.code_eligible && p.visible(self.tab, self.details.as_deref()))
        {
            return;
        }
        self.clear_install_reviews();
        self.pending = None;
        self.busy = true;
        self.preflight = true;
        let origin = self.tab;
        self.details = Some("Checking VS Code and the current user account…".into());
        let work = cx.background_executor().spawn(async move {
            let cache = model::cache()?;
            #[cfg(target_os = "macos")]
            if origin == 1 {
                return code::InstallRequest::prepare_update(&model::catalog(), &cache)
                    .map_err(|e| e.to_string());
            }
            code::InstallRequest::prepare(&model::catalog(), &cache).map_err(|e| e.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.preflight && view.tab == origin {
                    view.preflight = false;
                    view.details = Some(match result {
                        Ok(request) => {
                            let text = code_review_text(request.summary());
                            let token = request.token().to_owned();
                            view.code_install = Some((request, token, std::time::Instant::now()));
                            text
                        }
                        Err(e) => format!("VS Code installation unavailable. {e}"),
                    });
                    view.watch_review(cx);
                }
                cx.notify();
            });
            cx.background_executor()
                .timer(std::time::Duration::from_millis(810))
                .await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
        cx.notify();
    }
    #[cfg(all(
        any(target_os = "macos", all(windows, target_arch = "x86_64")),
        feature = "code-pilot"
    ))]
    fn install_code(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        if self.busy
            || self.prefs_error
            || self.demo
            || !code_tab(self.tab)
            || self.pending.is_some()
        {
            return;
        }
        let Some((request, token, shown)) = self.code_install.as_ref() else {
            return;
        };
        #[cfg(target_os = "macos")]
        if request.updating() != (self.tab == 1) {
            return;
        }
        if !code_confirmation_ready(self.details.as_deref(), request.summary(), shown.elapsed())
            || token != request.token()
        {
            return;
        }
        let Some((request, token, _)) = self.code_install.take() else {
            return;
        };
        self.run_installation(
            code::InstallStage::CheckingReview.text(),
            move |tx| request.install_with_progress(&token, |stage| {
                let _ = tx.try_send(stage.text());
            }).map_err(|e| format!("VS Code installation could not be confirmed. {e} Check installed apps before retrying.")),
            cx,
        );
    }
    #[cfg(any(
        all(
            feature = "firefox-pilot",
            any(target_os = "macos", all(windows, target_arch = "x86_64"))
        ),
        all(
            any(target_os = "macos", all(windows, target_arch = "x86_64")),
            feature = "code-pilot"
        )
    ))]
    fn run_installation(
        &mut self,
        initial: String,
        run: impl FnOnce(async_channel::Sender<String>) -> Result<String, String> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.clear_install_reviews();
        self.busy = true;
        self.installing = true;
        self.viewing_progress = true;
        self.install_progress = Some(initial.clone());
        self.details = Some(initial);
        // At most eight named stages; no paths or package bytes cross the UI channel.
        let (tx, rx) = async_channel::bounded(8);
        let work = cx.background_executor().spawn(async move { run(tx) });
        cx.spawn(async move |this, cx| {
            while let Ok(text) = rx.recv().await {
                let _ = this.update(cx, |view, cx| {
                    view.install_progress = Some(text.clone());
                    if view.viewing_progress {
                        view.details = Some(text);
                    }
                    cx.notify();
                });
            }
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                view.installing = false;
                view.install_progress = None;
                let message = result.unwrap_or_else(|e| e);
                view.finish_download(message, Vec::new());
                model::refresh_receipts(&mut view.data, model::now());
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn finish_download(&mut self, text: String, retry: Vec<model::Retry>) {
        let visible = std::mem::take(&mut self.viewing_progress);
        self.download_results.finish(&text, visible, &retry);
        if visible {
            self.details_scroll.set_offset(Default::default());
            self.retry = retry;
            self.details = Some(text);
        }
    }
    fn show_downloads(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.install_progress.clone() {
            self.select(3);
            self.viewing_progress = true;
            self.details = Some(text);
        } else if let Some(progress) = &self.progress {
            let text = progress.text();
            self.select(3);
            self.viewing_progress = true;
            self.details = Some(text);
        } else if !self.busy
            && self.details.is_none()
            && let Some(text) = self.download_results.open()
        {
            self.select(4);
            self.details_scroll.set_offset(Default::default());
            self.details = Some(text);
            self.retry = self.download_results.retry.clone();
        }
        cx.notify();
    }
    fn verify(&mut self, cx: &mut Context<Self>) {
        if self.expire_review(cx) {
            return;
        }
        if self.prefs_error || self.demo || self.busy || !matches!(self.tab, 1 | 3) {
            return;
        }
        let Some(pending) = self
            .pending
            .take()
            .filter(|p| p.visible(self.tab, self.details.as_deref()))
        else {
            return;
        };
        self.busy = true;
        let retryable_skips = if pending.tab == 1 {
            std::mem::take(&mut self.retry)
        } else {
            Vec::new()
        };
        let progress = model::VerificationProgress::new(
            pending
                .request
                .items()
                .iter()
                .map(|i| format!("{} {}", i.name, i.version)),
            pending.request.skipped().len() + pending.preflight_skips.len(),
        );
        self.details = Some(progress.text());
        self.viewing_progress = true;
        self.progress = Some(progress);
        self.stop_queue = Default::default();
        let stop = self.stop_queue.clone();
        // Four transitions per approved item, no byte payloads or blocking UI callbacks.
        let (tx, rx) = async_channel::bounded(pending.request.items().len() * 4);
        let installation_warnings = pending.installation_warnings;
        let mut skipped = pending.preflight_skips;
        skipped.extend_from_slice(pending.request.skipped());
        let work = cx.background_executor().spawn(async move {
            let path = model::cache()?;
            let source = pending.request.source();
            let results = pending
                .request
                .verify_with_stop(&path, &pending.fingerprint, &stop, |index, stage| {
                    let _ = tx.try_send((index, stage));
                })
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((
                model::verification_summary(&results),
                model::retry_ids(&results)
                    .into_iter()
                    .map(|id| model::Retry::new(id, source))
                    .collect(),
            ))
        });
        cx.spawn(async move |this, cx| {
            while let Ok((index, stage)) = rx.recv().await {
                let _ = this.update(cx, |view, cx| {
                    if let Some(progress) = &mut view.progress {
                        progress.update(index, stage);
                        if view.viewing_progress {
                            view.details = Some(progress.text());
                        }
                        cx.notify();
                    }
                });
            }
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.progress = None;
                view.busy = false;
                let (mut text, mut retry) = result
                    .unwrap_or_else(|e| (format!("Verification incomplete. {e}"), Vec::new()));
                model::append_skipped(&mut text, &skipped);
                text.push_str(&installation_warnings);
                retry.extend(retryable_skips);
                view.finish_download(text, retry);
                model::refresh_receipts(&mut view.data, model::now());
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn review(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.review_ids(self.queue.iter().map(|s| s.to_string()).collect(), cx);
    }
    fn review_ids(&mut self, ids: Vec<String>, cx: &mut Context<Self>) {
        if ids.is_empty() || self.busy {
            return;
        }
        self.pending = None;
        self.clear_install_reviews();
        self.retry.clear();
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "x64",
            _ => "unsupported",
        };
        let demo = self.demo;
        self.preflight = true;
        self.busy = true;
        self.details = Some("Checking your selection...".into());
        let work = cx.background_executor().spawn(async move {
            let cache = model::cache()?;
            if demo {
                patchhandler::publication::plan::preview(
                    &model::catalog(),
                    &cache,
                    std::env::consts::OS,
                    arch,
                    &ids,
                    model::now(),
                )
                .map(patchhandler::updates::InstallPreview::demo)
                .map_err(|e| e.to_string())
            } else {
                patchhandler::updates::install_preview(&model::catalog(), &cache, &ids)
                    .map_err(|e| e.to_string())
            }
        });
        cx.spawn(async move |this, cx| {
            let result = work.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if view.preflight && view.tab == 3 {
                    view.preflight = false;
                    view.show_preview(arch, result);
                    view.watch_review(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn show_preview(
        &mut self,
        arch: &str,
        result: Result<patchhandler::updates::InstallPreview, String>,
    ) {
        self.details = Some(match result {
            Ok(preview) => {
                let installation_warnings = preview.installation_warnings();
                let (plan, states) = preview.into_parts();
                let mut text = "Download review\nPatchHandler can check the files and remove them afterward. This check installs nothing.".to_string();
                for (index, item) in plan.items().iter().enumerate() {
                    text.push_str(&format!("\n\n{} {}   /   {arch}", item.name, item.version));
                    if let Some(security) = &item.security {
                        text.push_str(&format!("\n{}", security.notice().trim()));
                    }
                    if item.status == "verify_only" {
                        text.push_str(&format!("\n{}   /   {}", item.privileges, item.interaction));
                    }
                    let skip = patchhandler::download::desktop_skip_reason(item);
                    if let Some(state) = states.get(index)
                        && Some(state.message()) != skip
                    {
                        text.push('\n');
                        text.push_str(state.message());
                    }
                    if let Some(reason) = skip {
                        text.push_str(&format!("\nSkipped. {reason}"));
                        continue;
                    }
                    if let Some(a) = &item.artifact {
                        text.push_str(&format!("\n{}\nSHA-256  {}", a.url, a.sha256));
                        if let Ok(signer) = patchhandler::download::publisher::expected(a) {
                            text.push_str(&format!("\nExpected signer   {signer}"))
                        }
                    }
                }
                if !self.demo {
                    #[cfg(all(
                        feature = "firefox-pilot",
                        any(target_os = "macos", all(windows, target_arch = "x86_64"))
                    ))]
                    let firefox_eligible = states
                        == [patchhandler::updates::InstallState::NoCopyDetected]
                        && plan.items().len() == 1
                        && plan.items()[0].id == "mozilla.firefox";
                    #[cfg(all(
                        any(target_os = "macos", all(windows, target_arch = "x86_64")),
                        feature = "code-pilot"
                    ))]
                    let code_eligible = cfg!(target_os = "macos")
                        && states == [patchhandler::updates::InstallState::NoCopyDetected]
                        && plan.items().len() == 1
                        && plan.items()[0].id == "microsoft.visualstudiocode";
                    let request =
                        Review::batch(plan, self.prefs.limits(), true, audit::Source::Desktop);
                    let pending = request.and_then(|request| {
                        let fingerprint = request.fingerprint()?;
                        Ok(Pending {
                            tab: 3,
                            preflight_skips: vec![],
                            installation_warnings,
                            summary: String::new(),
                            #[cfg(all(
                                feature = "firefox-pilot",
                                any(target_os = "macos", all(windows, target_arch = "x86_64"))
                            ))]
                            firefox_eligible,
                            #[cfg(all(
                                any(target_os = "macos", all(windows, target_arch = "x86_64")),
                                feature = "code-pilot"
                            ))]
                            code_eligible,
                            fingerprint,
                            request,
                        })
                    });
                    match pending {
                        Ok(mut pending) => {
                            self.describe_checks(&mut text, &pending);
                            pending.summary = text.clone();
                            self.pending = Some(pending);
                        }
                        Err(e) => {
                            text.push_str(&format!("\n\nVerification unavailable. {e}"));
                        }
                    }
                }
                text
            }
            Err(e) => format!("Cannot preview: {e}"),
        });
    }
}
#[derive(Clone, Copy)]
struct Palette {
    bg: u32,
    panel: u32,
    text: u32,
    muted: u32,
    line: u32,
    accent: u32,
    chosen: u32,
    warn: u32,
}
fn colors() -> Palette {
    Palette {
        bg: 0x0c121c,
        panel: 0x111c2a,
        text: 0xf2f5f8,
        muted: 0xa9b8c9,
        line: 0x263546,
        accent: 0x52dfc7,
        chosen: 0x183935,
        warn: 0xffbc72,
    }
}

#[test]
fn dark_theme_text_and_keyboard_focus_have_sufficient_contrast() {
    fn luminance(color: u32) -> f64 {
        let channel = |shift: u32| {
            let value = f64::from((color >> shift) & 255u32) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
    }
    let contrast = |a, b| {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    };
    assert_eq!(contrast(0, 0), 1.0);
    assert_eq!(contrast(0, 0xffffff), 21.0);
    let c = colors();
    for (foreground, ink) in [
        ("text", c.text),
        ("muted", c.muted),
        ("accent", c.accent),
        ("warning", c.warn),
    ] {
        for (background, paper) in [
            ("page", c.bg),
            ("panel", c.panel),
            ("selected", c.chosen),
            ("hover", c.line),
        ] {
            assert!(contrast(ink, paper) >= 4.5, "{foreground} on {background}");
        }
    }
    for surface in [c.bg, c.panel, c.chosen, c.line] {
        assert!(contrast(c.accent, surface) >= 3.0, "focus border");
    }
}
fn button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<gpui::SharedString>,
    c: Palette,
) -> gpui::Stateful<gpui::Div> {
    button_with_control(id, label, c, None)
}
fn button_with_control(
    id: impl Into<gpui::ElementId>,
    label: impl Into<gpui::SharedString>,
    c: Palette,
    control: Option<(crate::controls::Control, gpui::ScrollHandle)>,
) -> gpui::Stateful<gpui::Div> {
    let label = label.into();
    let focus = control.as_ref().map(|(control, _)| control.focus.clone());
    let base = if let Some((control, scroll)) = control {
        div().on_children_prepainted(move |bounds, window, _| {
            control.reveal(&bounds, &scroll, window)
        })
    } else {
        div()
    };
    base.id(id)
        .when_some(focus, |button, focus| button.track_focus(&focus))
        .role(gpui::Role::Button)
        .aria_label(label.clone())
        .border_2()
        .border_color(rgb(c.chosen))
        .tab_index(0)
        .cursor_pointer()
        .px_3()
        .py_2()
        .rounded_md()
        .bg(rgb(c.chosen))
        .text_color(rgb(c.accent))
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .hover(move |s| s.bg(rgb(c.line)))
        .focus_visible(move |s| s.border_color(rgb(c.accent)))
        .child(label)
}
impl Render for Desktop {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.settings_controls.borrow_mut().begin_frame();
        if self.details.is_none() {
            self.details_scroll.set_offset(Default::default());
        }
        self.tray.set_busy(!self.can_quit());
        let c = colors();
        let compact = _window.viewport_size().height < px(580.);
        let mut nav = div()
            .id("sections")
            .role(gpui::Role::TabList)
            .aria_label("Sections")
            .w(px(222.))
            .flex_shrink_0()
            .h_full()
            .p_4()
            .bg(rgb(c.panel))
            .border_r_1()
            .border_color(rgb(c.line))
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .flex()
                    .gap_2()
                    .items_center()
                    .mb(if compact { px(0.) } else { px(20.) })
                    .child(
                        gpui::img(self.dark_brand.clone())
                            .size(px(36.))
                            .flex_shrink_0(),
                    )
                    .child("PatchHandler"),
            );
        for (i, &name) in TABS.iter().enumerate() {
            let active = self.tab == i;
            let count = match i {
                0 | 3 => self.data.sections[i].len().to_string(),
                1 => self.data.update_count().to_string(),
                2 => advisory_count(self.data.advisories),
                _ => String::new(),
            };
            nav = nav.child(
                div()
                    .id(("tab", i))
                    .role(gpui::Role::Tab)
                    .aria_label(name)
                    .aria_selected(active)
                    .border_2()
                    .border_color(rgb(if active { c.chosen } else { c.panel }))
                    .tab_index(0)
                    .focus_visible(move |s| s.border_color(rgb(c.accent)))
                    .flex()
                    .flex_wrap()
                    .gap_x_2()
                    .justify_between()
                    .items_center()
                    .py(if compact { px(2.) } else { px(8.) })
                    .px_3()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(if active { c.chosen } else { c.panel }))
                    .text_color(rgb(if active { c.accent } else { c.text }))
                    .hover(move |s| s.bg(rgb(c.line)))
                    .child(div().flex_shrink_0().child(name))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(rgb(c.muted))
                            .child(count),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select(i);
                        this.focus.focus(window, cx);
                        if i == 5 {
                            this.daily_action(crate::DailyAction::Status, cx);
                        }
                        cx.notify()
                    })),
            );
        }
        let mut catalog = div()
            .id("catalog-totals")
            .flex_none()
            .flex()
            .flex_col()
            .gap_1()
            .px_3()
            .py_2()
            .rounded_md()
            .bg(rgb(c.bg))
            .text_sm();
        if let Some(counts) = self.data.coverage {
            catalog = catalog.role(gpui::Role::Status).aria_label(format!(
                "Catalog version {}. {} apps, {} versions, {} vulnerabilities.",
                counts.revision,
                grouped(counts.apps),
                grouped(counts.versions),
                grouped(counts.vulnerabilities)
            ));
            for (name, value) in [
                ("Apps", counts.apps),
                ("Versions", counts.versions),
                ("Vulnerabilities", counts.vulnerabilities),
            ] {
                catalog = catalog.child(
                    div().flex().justify_between().child(name).child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(c.accent))
                            .child(grouped(value)),
                    ),
                );
            }
        } else {
            catalog = catalog.child(if self.busy {
                "Checking…"
            } else {
                "Totals unavailable"
            });
        }
        nav = nav
            .child(div().flex_1())
            .child(catalog)
            .when(self.demo, |nav| nav.child("Demo inventory"));
        let mut content = div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .p_6()
            .gap_3()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .id("section-heading")
                            .role(gpui::Role::Heading)
                            .aria_level(1)
                            .aria_label(TABS[self.tab])
                            .text_2xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(TABS[self.tab]),
                    )
                    .child(
                        button(
                            "scan",
                            if self.installing {
                                "Installation in progress".to_string()
                            } else if let Some(progress) = &self.progress {
                                progress.label()
                            } else if self.busy {
                                "Scanning…".to_string()
                            } else {
                                "Check for updates".to_string()
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.progress.is_some() || this.installing {
                                this.show_downloads(cx);
                            } else {
                                this.rescan(true, cx)
                            }
                        })),
                    ),
            )
            .child(
                div()
                    .id("scan-summary")
                    .role(gpui::Role::Status)
                    .aria_label(self.data.summary.clone())
                    .text_sm()
                    .text_color(rgb(c.muted))
                    .child(self.data.summary.clone()),
            );
        if self.data.scan_problems > 0 {
            content = content.child(
                div()
                    .id("partial-scan")
                    .role(gpui::Role::Status)
                    .aria_label("Partial scan. Some locations could not be checked. Results may omit apps. See Scan coverage in Installed.")
                    .text_sm()
                    .child("Partial scan · Some locations could not be checked. Results may omit apps. See Scan coverage in Installed."),
            );
        }
        #[cfg(windows)]
        if !self.busy && self.manager_results.available(self.tab) && self.details.is_none() {
            content = content.child(
                button("install-results", "View installation results", c).on_click(cx.listener(
                    |this, _, _, cx| {
                        if this.busy
                            || this.details.is_some()
                            || !this.manager_results.available(this.tab)
                        {
                            return;
                        }
                        this.select(4);
                        this.details_scroll.set_offset(Default::default());
                        this.details = this.manager_results.open();
                        cx.notify();
                    },
                )),
            );
        }
        #[cfg(windows)]
        if self.tab == 1
            && !self.busy
            && !self.demo
            && self.details.is_none()
            && !self.prefs_error
            && self.query.is_empty()
            && self.extra.is_none()
            && self.chosen_updates.is_empty()
            && self.update_queue.picked.is_empty()
            && !self.update_queue.retry.is_empty()
        {
            content = content.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        button(
                            "retry-updates",
                            format!("Review again ({})", self.update_queue.retry.len()),
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.manager_action(WindowsAction::RetryUpdates, cx)
                        })),
                    )
                    .child(
                        button("defer-updates", "Dismiss retry", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.update_queue.retry.clear();
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        #[cfg(windows)]
        if self.tab == 3
            && !self.busy
            && !self.manager_retry.is_empty()
            && self.details.is_none()
            && !self.prefs_error
        {
            content = content.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        button(
                            "manager-retry",
                            format!("Review again ({})", self.manager_retry.len()),
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.manager_action(
                                WindowsAction::Imported(this.manager_retry.clone()),
                                cx,
                            );
                        })),
                    )
                    .child(
                        button("manager-defer", "Dismiss retry", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.manager_retry.clear();
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        #[cfg(windows)]
        if self.tab == 3 && !self.busy && self.details.is_none() && self.windows_groups.is_some() {
            content = content.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        button("resume-groups", "Imported Windows groups", c).on_click(
                            cx.listener(|this, _, _, cx| {
                                if !this.busy && this.tab == 3 && this.details.is_none() {
                                    this.select(3);
                                    this.details = this
                                        .windows_groups
                                        .as_ref()
                                        .map(model::WindowsGroups::text);
                                    cx.notify();
                                }
                            }),
                        ),
                    )
                    .child(
                        button("clear-groups", "Clear import", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.windows_groups = None;
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        let later = self.deferred.count(self.tab);
        if later > 0 && self.details.is_none() && !self.busy && !self.demo && !self.prefs_error {
            content = content.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        button("resume-review", format!("Review deferred ({later})"), c).on_click(
                            cx.listener(|this, _, _, cx| {
                                if !this.busy
                                    && !this.demo
                                    && !this.prefs_error
                                    && this.details.is_none()
                                {
                                    this.retry = this.deferred.take(this.tab);
                                    this.review_retry(cx);
                                    cx.notify();
                                }
                            }),
                        ),
                    )
                    .child(
                        button("forget-deferred", "Dismiss", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.deferred.take(this.tab);
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        if !self.busy && self.download_results.available(self.tab) && self.details.is_none() {
            content = content.child(
                button("download-results", "View download results", c)
                    .on_click(cx.listener(|this, _, _, cx| this.show_downloads(cx))),
            );
        }
        if self.prefs_error {
            content = content.child(
                div()
                    .id("settings-error")
                    .role(gpui::Role::Alert)
                    .aria_label("Could not read or save your settings. Downloads are paused. Repair your local preferences file, then choose Retry settings.")
                    .text_sm()
                    .child("Could not read or save your settings. Downloads are paused. Repair your local preferences file, then choose Retry settings.")
                    .when(!self.busy, |panel| panel.child(
                        button("retry-settings", "Retry settings", c)
                            .on_click(cx.listener(|this, _, _, cx| this.retry_preferences(cx)))
                    )),
            );
        }
        if let Some(details) = &self.details {
            let evidence = self.evidence.as_ref().filter(|_| self.tab == 2);
            let visible = match evidence {
                Some((extra, true)) => format!("{details}\n\n{}", extra.text),
                _ => details.clone(),
            };
            content = content
                .child(
                    button("back", "Back to list   ·   Esc", c).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.detail_target = None;
                            this.pending = None;
                            this.clear_install_reviews();
                            this.preflight = false;
                            this.retry.clear();
                            #[cfg(windows)]
                            {
                                this.manager_review = None;
                            }
                            this.details = None;
                            this.viewing_progress = false;
                            cx.notify()
                        },
                    )),
                )
                .child(
                    div()
                        .id("details")
                        .role(gpui::Role::Document)
                        .aria_label(visible.clone())
                        .track_scroll(&self.details_scroll)
                        .flex_1()
                        .overflow_y_scroll()
                        .p_4()
                        .bg(rgb(c.panel))
                        .rounded_md()
                        .child(visible),
                );
            if let Some((source, expanded)) = evidence {
                let mut controls = div().flex().flex_wrap().gap_2().child(
                    button(
                        "advisory-evidence",
                        if *expanded {
                            "Hide technical details"
                        } else {
                            "Show technical details"
                        },
                        c,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some((_, expanded)) = &mut this.evidence {
                            *expanded = !*expanded;
                            this.details_scroll.set_offset(Default::default());
                            cx.notify();
                        }
                    })),
                );
                if *expanded && let Some(links) = &source.links {
                    for (id, label, url) in [
                        (
                            "advisory-publisher",
                            "Open publisher advisory",
                            links.publisher(),
                        ),
                        ("advisory-cve", "Open CVE record", links.record()),
                    ] {
                        let target = url.to_owned();
                        controls = controls.child(button(id, label, c).on_click(cx.listener(
                            move |this, _, _, cx| {
                                if this.tab == 2
                                    && this.details.is_some()
                                    && let Some((current, true)) = &this.evidence
                                    && let Some(refs) = &current.links
                                    && (refs.publisher() == target || refs.record() == target)
                                {
                                    cx.open_url(&target);
                                }
                            },
                        )));
                    }
                }
                content = content.child(controls);
            }
            if self.tab == 5
                && !self.busy
                && let Some(request) = self.archive.as_ref().filter(|r| r.summary() == *details)
            {
                content =
                    content
                        .child(button("save-release", request.save_label(), c).on_click(
                            cx.listener(|this, _, _, cx| this.release_archive(None, cx)),
                        ));
            }
            #[cfg(windows)]
            if self.tab == 3 && !self.busy && !self.demo && !self.prefs_error {
                if let Some(groups) = &self.windows_groups
                    && groups.text() == *details
                {
                    let mut buttons = div().flex().flex_wrap().gap_2();
                    for (forward, key, label) in [
                        (false, "group-prev", "Previous group"),
                        (true, "group-next", "Next group"),
                    ] {
                        if groups.can_move(forward) {
                            buttons = buttons.child(button(key, label, c).on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if !this.busy
                                        && let Some(groups) = &mut this.windows_groups
                                        && let Some(visible) = this.details.as_deref()
                                        && let Some(next) = groups.move_page(forward, visible)
                                    {
                                        this.details = Some(next);
                                        this.details_scroll.set_offset(Default::default());
                                        cx.notify();
                                    }
                                },
                            )));
                        }
                    }
                    content = content.child(
                        buttons.child(
                            button(
                                "review-group",
                                format!("Review Windows installs ({})", groups.current().len()),
                                c,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.tab == 3
                                    && !this.busy
                                    && !this.demo
                                    && !this.prefs_error
                                    && let Some(groups) = &this.windows_groups
                                    && let Some(visible) = this.details.as_deref()
                                    && let Some(ids) = groups.selection(visible)
                                {
                                    this.details = None;
                                    this.manager_action(WindowsAction::Imported(ids), cx);
                                }
                            })),
                        ),
                    );
                } else if let Some(list) = &self.imported
                    && list.text == *details
                    && !list.windows.is_empty()
                {
                    let label = if self.windows_groups.is_some() {
                        "Choose Windows group".to_owned()
                    } else {
                        format!("Review Windows installs ({})", list.windows.len())
                    };
                    content = content.child(button("review-import-windows", label, c).on_click(
                        cx.listener(|this, _, _, cx| {
                            if !this.busy
                                && this.tab == 3
                                && !this.demo
                                && !this.prefs_error
                                && let Some(list) = this.imported.take()
                                && this.details.as_ref() == Some(&list.text)
                                && !list.windows.is_empty()
                            {
                                this.details_scroll.set_offset(Default::default());
                                if let Some(groups) = &this.windows_groups {
                                    this.details = Some(groups.text());
                                    cx.notify();
                                } else {
                                    this.details = None;
                                    this.manager_action(WindowsAction::Imported(list.windows), cx);
                                }
                            }
                        }),
                    ));
                }
            }
            if let Some(list) = &self.imported
                && self.tab == 3
                && !self.busy
                && !self.prefs_error
                && list.text == *details
                && !list.ids.is_empty()
            {
                content = content.child(
                    div().flex().justify_end().child(
                        button(
                            "review-import",
                            format!("Review imported apps ({})", list.ids.len()),
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.busy
                                && this.tab == 3
                                && !this.prefs_error
                                && let Some(list) = this.imported.take()
                                && this.details.as_ref() == Some(&list.text)
                            {
                                this.details_scroll.set_offset(Default::default());
                                this.review_ids(list.ids, cx);
                                cx.notify();
                            }
                        })),
                    ),
                );
            }
            #[cfg(windows)]
            if matches!(self.tab, 1 | 3)
                && !self.busy
                && !self.demo
                && !self.prefs_error
                && let Some((review, _)) = &self.manager_review
                && review.is_update() == (self.tab == 1)
                && review.summary() == details
            {
                use patchhandler::publication::winget::handoff::Confirmation;
                let controls = div().flex().justify_end();
                content = content.child(match review.confirmation().0 {
                    Confirmation::Waiting => controls.child("Review the installation details"),
                    Confirmation::Ready => controls.child(
                        button(
                            "manager-install",
                            if review.is_update() {
                                "Confirm update"
                            } else {
                                "Confirm installation"
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.manager_action(WindowsAction::Confirm, cx)
                        })),
                    ),
                    Confirmation::Expired => controls.child(
                        button("manager-refresh", "Review expired · Check again", c).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.manager_action(WindowsAction::Refresh, cx)
                            }),
                        ),
                    ),
                });
            }
            if let Some(pending) = self.pending_action.as_ref()
                && pending.shown.elapsed().as_secs() > 0
                && let Some(action) = self.actions.get(pending.index)
                && self.tab == 5
                && !self.busy
                && !self.daily_wait
                && !self.demo
                && details == &pending.review.prompt
            {
                let (title, confirm) = action.labels();
                let token = pending.identity.clone();
                content = content.child(div().flex().justify_end().child(
                    button(("host-confirm", pending.index), confirm, c).on_click(cx.listener(
                        move |this, _, _, cx| {
                            if let Some(review) = confirm_action(
                                &mut this.pending_action,
                                &token,
                                this.details.as_deref(),
                            ) {
                                this.host_task(
                                    title,
                                    "Working... Closing this view does not cancel the operation.",
                                    review.execute,
                                    cx,
                                );
                            }
                        },
                    )),
                ));
            }
            if self.viewing_progress && self.progress.as_ref().is_some_and(|p| p.can_stop()) {
                if self.stop_queue.requested() {
                    content = content.child("Stopping downloads. Publisher checks will finish.");
                } else {
                    let stop = self.stop_queue.clone();
                    content = content.child(button("stop-queue", "Stop downloads", c).on_click(
                        cx.listener(move |_, _, _, cx| {
                            stop.request();
                            cx.notify();
                        }),
                    ));
                }
            }
            if !self.retry.is_empty() && !self.busy && !self.demo && !self.prefs_error {
                content = content.child(
                    button(
                        "review-retry",
                        if self
                            .retry
                            .iter()
                            .any(|r| matches!(r, model::Retry::Skipped(_)))
                        {
                            format!("Review skipped or failed ({})", self.retry.len())
                        } else {
                            format!("Review retry ({})", self.retry.len())
                        },
                        c,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.review_retry(cx);
                        cx.notify();
                    })),
                );
                if self.pending.is_none()
                    && let Some((_, ids)) = model::retry_selection(&self.retry)
                    && ids.len() == 1
                    && let Some(page) = ids.first().and_then(|id| model::publisher_page(id))
                {
                    content = content.child(
                        button("retry-publisher", "Open publisher website ↗", c).on_click(
                            cx.listener(move |this, _, _, cx| {
                                if !this.busy && !this.demo && this.pending.is_none() {
                                    cx.open_url(page);
                                }
                            }),
                        ),
                    );
                }
                if self.pending.is_none() && model::retry_selection(&self.retry).is_some() {
                    content = content.child(
                        button("defer-review", "Review later this session", c).on_click(
                            cx.listener(|this, _, _, cx| {
                                if !this.busy
                                    && this.pending.is_none()
                                    && !this.demo
                                    && !this.prefs_error
                                    && let Some(tab) = this.deferred.save(&this.retry)
                                {
                                    this.select(tab);
                                    cx.notify();
                                }
                            }),
                        ),
                    );
                }
            }
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.visible(self.tab, Some(details)))
                && !self.prefs_error
                && !self.busy
                && !self.demo
            {
                let mut actions = div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .justify_between();
                if let Some(pending) = &self.pending {
                    for (index, (id, label)) in pending.separate().into_iter().enumerate() {
                        actions = actions.child(
                            button(("review-one-update", index), label, c).on_click(cx.listener(
                                move |this, _, _, cx| this.review_separate_update(id, cx),
                            )),
                        );
                    }
                }
                #[cfg(all(
                    feature = "firefox-pilot",
                    any(target_os = "macos", all(windows, target_arch = "x86_64"))
                ))]
                let actions = if self.pending.as_ref().is_some_and(|p| p.firefox_eligible) {
                    actions.child(
                        button(
                            "review-firefox",
                            if self.tab == 1 {
                                "Review Firefox update"
                            } else {
                                "Review Firefox installation"
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.review_firefox(cx))),
                    )
                } else {
                    actions
                };
                #[cfg(all(
                    any(target_os = "macos", all(windows, target_arch = "x86_64")),
                    feature = "code-pilot"
                ))]
                let actions = if self.pending.as_ref().is_some_and(|p| p.code_eligible) {
                    actions.child(
                        button(
                            "review-code",
                            if self.tab == 1 {
                                "Review VS Code update"
                            } else {
                                "Review VS Code installation"
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.review_code(cx))),
                    )
                } else {
                    actions
                };
                content = content.child(
                    actions.child(
                        button("approve-download", "Download and verify only", c)
                            .on_click(cx.listener(|this, _, _, cx| this.verify(cx))),
                    ),
                );
            }
            #[cfg(all(
                feature = "firefox-pilot",
                any(target_os = "macos", all(windows, target_arch = "x86_64"))
            ))]
            if let Some((request, _, shown)) = self.install.as_ref()
                && confirmation_ready(
                    Some(details),
                    request.summary(),
                    shown.elapsed(),
                    request.is_update(),
                    self.tab,
                )
                && !self.prefs_error
                && !self.busy
                && !self.demo
            {
                content = content.child(
                    div().flex().justify_end().child(
                        button(
                            "install-firefox",
                            if request.is_update() {
                                "Update Firefox"
                            } else {
                                "Install Firefox"
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.install_firefox(cx))),
                    ),
                );
            }
            #[cfg(all(
                any(target_os = "macos", all(windows, target_arch = "x86_64")),
                feature = "code-pilot"
            ))]
            if code_tab(self.tab)
                && !self.prefs_error
                && !self.busy
                && !self.demo
                && self
                    .code_install
                    .as_ref()
                    .is_some_and(|(request, _, shown)| {
                        code_confirmation_ready(Some(details), request.summary(), shown.elapsed())
                    })
            {
                content = content.child(
                    div().flex().justify_end().child(
                        button(
                            "install-code",
                            if self.tab == 1 {
                                "Update VS Code"
                            } else {
                                "Install VS Code"
                            },
                            c,
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.install_code(cx))),
                    ),
                );
            }
            if self.tab == 4
                && !self.busy
                && !self.demo
                && self.packages.is_none()
                && let Some((_, version)) = &self.detail_target
            {
                content = content.child(
                    div().flex().justify_end().child(
                        button("rollback-review", format!("Check rollback to {version}"), c)
                            .on_click(cx.listener(|this, _, _, cx| this.rollback_review(cx))),
                    ),
                );
            }
            if self.tab == 1
                && !self.demo
                && !self.busy
                && let Some((id, v)) = &self.detail_target
            {
                content=content.child(div().text_sm().child("Exclude updates for this app. Security alerts stay on. Remove rules in Settings."));
                let mut choices = div().flex().flex_wrap().gap_2();
                for kind in ["version", "minor", "major", "all"] {
                    if let Ok(rule) = Rule::new(id, kind, (kind != "all").then_some(v.as_str())) {
                        if self
                            .data
                            .exclusions
                            .as_ref()
                            .is_some_and(|items| items.iter().any(|r| r.equivalent(&rule)))
                        {
                            choices = choices.child(
                                div()
                                    .py_2()
                                    .text_color(rgb(c.muted))
                                    .child(format!("Excluded {}", rule.description())),
                            );
                            continue;
                        }
                        choices = choices.child(button(kind, rule.description(), c).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.change_rule(rule.clone(), false, cx)
                            }),
                        ));
                    }
                }
                content = content.child(choices);
            }
        } else if self.tab == 5 {
            let mut settings = div().flex().flex_col().gap_3();
            if !self.demo {
                if self.reports.is_empty()
                    && patchhandler::publication::release::configured()
                    && !self.busy
                    && !self.daily_wait
                {
                    settings = settings.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .p_4()
                            .bg(rgb(c.panel))
                            .rounded_md()
                            .child(
                                self.settings_button(
                                    "review-release",
                                    "Review PatchHandler update",
                                    c,
                                    cx,
                                )
                                .on_click(cx.listener(
                                    |_, _, _, cx| {
                                        let picker = cx.prompt_for_paths(gpui::PathPromptOptions {
                                            files: false,
                                            directories: true,
                                            multiple: false,
                                            prompt: Some("Choose release folder".into()),
                                        });
                                        cx.spawn(async move |this, cx| {
                                            let picked = picker.await;
                                            let _ = this.update(cx, |view, cx| match picked {
                                                Ok(Ok(Some(mut paths))) if paths.len() == 1 => {
                                                    view.release_archive(paths.pop(), cx)
                                                }
                                                Ok(Ok(_)) => (),
                                                _ => {
                                                    view.data.summary =
                                                        "Folder picker unavailable".into();
                                                    cx.notify();
                                                }
                                            });
                                        })
                                        .detach();
                                    },
                                )),
                            )
                            .child(
                                self.settings_button(
                                    "check-saved-release",
                                    "Verify saved update",
                                    c,
                                    cx,
                                )
                                .on_click(
                                    cx.listener(|this, _, _, cx| this.check_saved_update(cx)),
                                ),
                            ),
                    );
                }
                if !self.reports.is_empty() || !self.actions.is_empty() {
                    let mut actions = div().flex().flex_wrap().gap_2();
                    for (index, report) in self.reports.iter().copied().enumerate() {
                        actions = actions.child(
                            self.settings_button(("host-report", index), report.title, c, cx)
                                .on_click(
                                    cx.listener(move |this, _, _, cx| this.open_report(report, cx)),
                                ),
                        );
                    }
                    for (index, action) in self.actions.iter().enumerate() {
                        actions = actions.child(
                            self.settings_button(("host-action", index), action.labels().0, c, cx)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.prepare_host_action(index, cx)
                                })),
                        );
                    }
                    settings = settings.child(actions);
                }
                if let Some(control) = self.daily {
                    let mut panel = div()
                        .p_3()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .bg(rgb(c.panel))
                        .rounded_md()
                        .child(if self.resident {
                            "Update schedule"
                        } else {
                            control.title
                        });
                    if self.resident {
                        panel = panel.child(div().text_sm().text_color(rgb(c.muted)).child(
                            if self.schedule_options.refresh {
                                "Checks while signed in. GitHub may receive your platform and supported app IDs. No automatic installs."
                            } else {
                                "Checks saved catalog data while signed in, even with the app closed. No online refresh or automatic installs."
                            }
                        ));
                    }
                    if self.daily_wait {
                        panel = panel.child("Checking schedule...");
                    } else {
                        let mut controls = div().flex().flex_wrap().items_center().gap_2();
                        match &self.daily_state {
                            Some(Ok(Some(time))) => {
                                if self.resident && !self.busy && !self.demo && !self.prefs_error {
                                    let expected = (*time, self.schedule_options);
                                    controls = controls.child(
                                        self.settings_button("schedule-now", "Run now", c, cx)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if this.tab == 5
                                                    && this.resident
                                                    && !this.demo
                                                    && !this.prefs_error
                                                    && !this.daily_wait
                                                    && this.daily_state
                                                        == Some(Ok(Some(expected.0)))
                                                    && this.schedule_options == expected.1
                                                {
                                                    this.scan_mode(
                                                        ScanMode::RunSchedule(expected),
                                                        cx,
                                                    );
                                                }
                                            })),
                                    );
                                }
                                controls = controls.child(
                                    self.settings_button("daily-off", "Turn off", c, cx)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.daily_action(crate::DailyAction::Disable, cx)
                                        })),
                                );
                            }
                            Some(Ok(None)) => {
                                if self.resident {
                                    controls = controls.child(
                                        self.settings_button(
                                            "schedule-refresh",
                                            if self.schedule_options.refresh {
                                                "Online refresh: on"
                                            } else {
                                                "Online refresh: off"
                                            },
                                            c,
                                            cx,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.schedule_options.refresh =
                                                    !this.schedule_options.refresh;
                                                cx.notify();
                                            }),
                                        ),
                                    );
                                    let mut interval = self.schedule_options;
                                    interval.login = false;
                                    controls =
                                        controls
                                            .child(
                                                self.settings_button(
                                                    "interval",
                                                    interval.label(),
                                                    c,
                                                    cx,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.schedule_options.next_interval();
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                self.settings_button(
                                                    "at-login",
                                                    if self.schedule_options.login {
                                                        "At sign-in: on"
                                                    } else {
                                                        "At sign-in: off"
                                                    },
                                                    c,
                                                    cx,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.schedule_options.login =
                                                        !this.schedule_options.login;
                                                    cx.notify();
                                                })),
                                            );
                                }
                                controls = controls
                                    .child(
                                        self.settings_button("earlier", "Earlier", c, cx).on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.daily_time.hour =
                                                    (this.daily_time.hour + 23) % 24;
                                                cx.notify()
                                            }),
                                        ),
                                    )
                                    .child(self.daily_time.to_string())
                                    .child(self.settings_button("later", "Later", c, cx).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.daily_time.hour = (this.daily_time.hour + 1) % 24;
                                            cx.notify()
                                        }),
                                    ))
                                    .child(
                                        self.settings_button(
                                            "daily-minute",
                                            "Change minutes",
                                            c,
                                            cx,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.daily_time.minute =
                                                    ((this.daily_time.minute / 15 + 1) * 15) % 60;
                                                cx.notify()
                                            }),
                                        ),
                                    )
                                    .child(
                                        self.settings_button(
                                            "daily-on",
                                            if self.resident {
                                                "Enable schedule"
                                            } else {
                                                "Enable daily"
                                            },
                                            c,
                                            cx,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.daily_action(
                                                    crate::DailyAction::Enable(this.daily_time),
                                                    cx,
                                                )
                                            }),
                                        ),
                                    );
                            }
                            state => {
                                // Only our own fixed guidance is shown. Other errors stay generic.
                                let message = match state {
                                    Some(Err(e))
                                        if e == patchhandler::schedule::TEMPORARY_LOCATION =>
                                    {
                                        patchhandler::schedule::TEMPORARY_LOCATION
                                    }
                                    _ => "Schedule unavailable",
                                };
                                controls = controls
                                    .child(
                                        div()
                                            .id("schedule-unavailable")
                                            .role(gpui::Role::Status)
                                            .aria_label(message)
                                            .child(message),
                                    )
                                    .child(
                                        self.settings_button(
                                            "schedule-retry",
                                            "Check again",
                                            c,
                                            cx,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.daily_action(crate::DailyAction::Status, cx)
                                            }),
                                        ),
                                    );
                            }
                        }
                        panel = panel.child(controls);
                        if let Some(Ok(active)) = &self.daily_state {
                            let time = active.unwrap_or(self.daily_time);
                            let summary =
                                schedule_summary(self.schedule_options, time, active.is_some());
                            panel = panel.child(
                                div()
                                    .id("schedule-preview")
                                    .role(gpui::Role::Status)
                                    .aria_label(summary.clone())
                                    .text_sm()
                                    .text_color(rgb(c.muted))
                                    .child(summary),
                            );
                            if self.resident && active.is_some() {
                                let last = self
                                    .data
                                    .background
                                    .label(model::now(), Some(self.schedule_options.hours));
                                panel = panel.child(
                                    div()
                                        .id("last-scheduled-check")
                                        .role(gpui::Role::Status)
                                        .aria_label(last.clone())
                                        .text_sm()
                                        .text_color(rgb(c.muted))
                                        .child(last),
                                );
                            }
                        }
                        if self.resident
                            && !self.prefs_error
                            && let Some(Ok(active)) = &self.daily_state
                            && let Ok(calendar) = patchhandler::schedule::Calendar::parse(
                                &active.unwrap_or(self.daily_time).to_string(),
                                &self.schedule_options.hours.to_string(),
                                self.schedule_options.login,
                            )
                            && let Some(warning) = calendar.quiet_warning(self.prefs)
                        {
                            panel = panel.child(
                                div()
                                    .id("quiet-warning")
                                    .role(gpui::Role::Status)
                                    .aria_label(warning.clone())
                                    .text_sm()
                                    .child(warning),
                            );
                            if active.is_none()
                                && !self.busy
                                && !self.demo
                                && let Some(time) = calendar.alert_time_suggestion(self.prefs)
                            {
                                panel = panel.child(
                                    self.settings_button(
                                        "alert-time-preview",
                                        format!("Preview {time}"),
                                        c,
                                        cx,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if !this.daily_wait
                                                && !this.busy
                                                && !this.prefs_error
                                                && matches!(this.daily_state, Some(Ok(None)))
                                            {
                                                this.daily_time = time;
                                                cx.notify();
                                            }
                                        },
                                    )),
                                );
                            }
                        }
                    }
                    settings = settings.child(panel);
                } else {
                    settings = settings.child(
                        self.settings_button(
                            "refresh-timer",
                            if self.refresh {
                                "Four-hour checks on for this session. Turn off"
                            } else {
                                "Check online every four hours while open"
                            },
                            c,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh = !this.refresh;
                            cx.notify();
                        })),
                    );
                }
                if self.resident && !self.demo {
                    use patchhandler::startup::State;
                    let label = match &self.startup {
                        Ok(State::On) => "Open at sign-in: on",
                        Ok(State::OtherCopy) => {
                            "Open at sign-in: set for another copy. Use this one"
                        }
                        Ok(State::Off) => "Open at sign-in: off",
                        Err(_) => "Open at sign-in: try again",
                    };
                    let note = match &self.startup {
                        Err(e) => e.clone(),
                        Ok(_) => "Starts PatchHandler in the notification area (the menu bar on Mac) when you sign in. Nothing installs automatically.".into(),
                    };
                    settings = settings.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                self.settings_button("open-at-sign-in", label, c, cx)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.toggle_startup(cx)),
                                    ),
                            )
                            .child(div().text_sm().text_color(rgb(c.muted)).child(note)),
                    );
                }
                #[cfg(windows)]
                if !self.demo {
                    let label = match &self.automatic {
                        Ok(p) if p.all => "Automatic updates: on for supported apps".to_owned(),
                        Ok(p) if !p.apps.is_empty() => format!(
                            "Automatic updates: on for {} app{}. Turn on for all",
                            p.apps.len(),
                            if p.apps.len() == 1 { "" } else { "s" }
                        ),
                        Ok(_) => "Automatic updates: off".to_owned(),
                        Err(_) => "Automatic updates: try again".to_owned(),
                    };
                    let note = match &self.automatic {
                        Err(e) => e.clone(),
                        Ok(_) => "When on, each daily check quietly updates up to five supported apps installed for you. Open apps, all-users apps and updates that need an agreement are left for your review. History lists every result. Needs daily checks on.".into(),
                    };
                    settings = settings.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                self.settings_button("automatic-updates", &label, c, cx)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.toggle_automatic(cx)),
                                    ),
                            )
                            .child(div().text_sm().text_color(rgb(c.muted)).child(note)),
                    );
                }
                let mut alerts = div().flex().flex_wrap().gap_2();
                for (key, title, enabled, change) in [
                    (
                        "more-apps",
                        "Include more apps in online desktop checks",
                        self.prefs.more_apps,
                        Change::MoreApps,
                    ),
                    (
                        "daily-more-apps",
                        "Include more apps in online daily checks",
                        self.prefs.daily_more_apps,
                        Change::DailyMoreApps,
                    ),
                    (
                        "updates-alert",
                        "Updates",
                        self.prefs.update_alerts,
                        Change::UpdateAlerts,
                    ),
                    (
                        "security-alert",
                        "Security",
                        self.prefs.security_alerts,
                        Change::SecurityAlerts,
                    ),
                    (
                        "network-policy",
                        "Skip metered networks",
                        self.prefs.unmetered_only,
                        Change::UnmeteredOnly,
                    ),
                    (
                        "power-policy",
                        "Only refresh when plugged in",
                        self.prefs.plugged_in_only,
                        Change::PluggedInOnly,
                    ),
                    (
                        "quiet-nights",
                        "Quiet hours",
                        self.prefs.quiet_nights,
                        Change::QuietNights,
                    ),
                ] {
                    let label = format!("{title}   {}", if enabled { "On" } else { "Off" });
                    alerts =
                        alerts.child(self.settings_button(key, label, c, cx).on_click(
                            cx.listener(move |this, _, _, cx| this.preference(change, cx)),
                        ));
                }
                if self.prefs.quiet_nights {
                    let [start, end] = self.prefs.quiet_hours();
                    for (key, title, hour, change) in [
                        ("quiet-start", "From", start, Change::QuietStart),
                        ("quiet-end", "Until", end, Change::QuietEnd),
                    ] {
                        alerts = alerts.child(
                            self.settings_button(key, format!("{title} {hour:02}:00"), c, cx)
                                .on_click(
                                    cx.listener(move |this, _, _, cx| this.preference(change, cx)),
                                ),
                        );
                    }
                }
                if !self.demo && !self.busy && !self.daily_wait {
                    alerts = alerts.child(
                        self.settings_button("test-notification", "Test notification", c, cx)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.host_task(
                                    "Test notification",
                                    "Requesting a notification...",
                                    || {
                                        let message = match patchhandler::schedule::alerts::test_notification() {
                                            Ok(()) => "Notification requested. If you did not see it, check system notification settings and Focus or Do Not Disturb.",
                                            Err(_) => "The notification request failed. Check system notification settings and try again.",
                                        };
                                        Ok(message.to_owned())
                                    },
                                    cx,
                                )
                            })),
                    );
                }
                settings=settings.child(div().flex_none().flex().flex_col().gap_2().p_3().rounded_md().bg(rgb(c.panel))
                    .child("Background checks and notifications")
                    .child(alerts)
                    .child(div().text_sm().text_color(rgb(c.muted)).child("Daily checks can contact your package source even with the app closed. Alerts show counts only. Power and network limits apply to background refreshes. Manual checks still work.")));
                let rate = if self.prefs.limits().bytes_per_second == 0 {
                    "Unlimited".into()
                } else {
                    format!("{} MiB/s", self.prefs.limits().bytes_per_second / 1048576)
                };
                settings =
                    settings.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                self.settings_button(
                                    "workers",
                                    format!("Parallel downloads: {}", self.prefs.limits().workers),
                                    c,
                                    cx,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| this.preference(Change::Workers, cx),
                                )),
                            )
                            .child(
                                self.settings_button("rate", format!("Bandwidth: {rate}"), c, cx)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.preference(Change::Speed, cx)
                                    })),
                            ),
                    );
                if let Some(enabled) = self.data.snapshots {
                    settings = settings.child(
                        self.settings_button(
                            "snapshots",
                            if enabled {
                                "Stop recording versions (keep history)"
                            } else {
                                "Save mapped app and runtime versions locally"
                            },
                            c,
                            cx,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.busy {
                                return;
                            }
                            match model::cache().and_then(|p| {
                                patchhandler::observations::configure(&p, !enabled)
                                    .map_err(|e| e.to_string())
                            }) {
                                Ok(()) => this.reload(cx),
                                Err(e) => {
                                    this.details = Some(format!("Cannot change snapshots. {e}"));
                                    cx.notify();
                                }
                            }
                        })),
                    );
                }
                if let Some(folders) = &self.data.folders {
                    let mut panel =
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(c.panel))
                            .child("Portable apps")
                            .child(div().text_sm().text_color(rgb(c.muted)).child(
                                "Scan the top level only. Removing a folder keeps its files.",
                            ));
                    for (index, folder) in folders.iter().enumerate() {
                        let path = folder.clone();
                        panel = panel.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_sm()
                                        .child(folder.display().to_string()),
                                )
                                .child(
                                    self.settings_button(("remove-folder", index), "Remove", c, cx)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.edit_folder(path.clone(), false, cx)
                                        })),
                                ),
                        );
                    }
                    if !self.busy && folders.len() < 12 {
                        panel = panel.child(
                            div().flex().child(
                                self.settings_button("add-folder", "Add folder", c, cx)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.busy || this.demo || this.tab != 5 {
                                            return;
                                        }
                                        let picker = cx.prompt_for_paths(gpui::PathPromptOptions {
                                            files: false,
                                            directories: true,
                                            multiple: false,
                                            prompt: Some("Scan folder".into()),
                                        });
                                        cx.spawn(async move |this, cx| match picker.await {
                                            Ok(Ok(Some(mut paths))) if paths.len() == 1 => {
                                                let path = paths.remove(0);
                                                let _ = this.update(cx, |view, cx| {
                                                    view.edit_folder(path, true, cx)
                                                });
                                            }
                                            Ok(Ok(_)) => (),
                                            _ => {
                                                let _ = this.update(cx, |view, cx| {
                                                    view.data.summary =
                                                        "Folder picker unavailable".into();
                                                    cx.notify()
                                                });
                                            }
                                        })
                                        .detach();
                                    })),
                            ),
                        );
                    }
                    settings = settings.child(panel);
                } else if !self.demo {
                    // Same as exclusions: a list that cannot be read is said, not hidden.
                    settings = settings.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(c.panel))
                            .child("Portable apps")
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(c.muted))
                                    .child(missing_folders_note(self.busy)),
                            ),
                    );
                }
                let mut rules = div()
                    .flex_none()
                    .p_4()
                    .bg(rgb(c.panel))
                    .rounded_md()
                    .child("Update exclusions");
                match &self.data.exclusions {
                    None => {
                        rules = rules.child(if self.busy {
                            "Loading..."
                        } else {
                            "Exclusions unavailable"
                        })
                    }
                    Some(items) if items.is_empty() => {
                        rules = rules.child(
                            div()
                                .text_sm()
                                .text_color(rgb(c.muted))
                                .child("Select an app in Updates to exclude a version or series."),
                        )
                    }
                    Some(items) => {
                        for (i, r) in items.iter().enumerate() {
                            let rule = r.clone();
                            rules = rules.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .py_2()
                                    .child(format!("{}   /   {}", r.id, r.description()))
                                    .child(
                                        self.settings_button(("remove-rule", i), "Remove", c, cx)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.change_rule(rule.clone(), true, cx)
                                            })),
                                    ),
                            );
                        }
                    }
                }
                settings = settings.child(rules);
            }
            settings = settings.child(div().p_3().bg(rgb(c.panel)).rounded_md().flex().flex_col().gap_2()
                .child("Keyboard shortcuts")
                .child(div().text_sm().text_color(rgb(c.muted)).child("Tab moves between controls. Ctrl+Tab switches sections. Escape returns to the list. Type to filter, use arrows to move, Enter for details and Space to select.\nPage Up, Page Down, Home and End scroll Settings. F5 checks for updates. F6 opens downloads.")));
            settings = settings.child(
                div()
                    .p_3()
                    .bg(rgb(c.panel))
                    .rounded_md()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child("License")
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(c.muted))
                            .child(include_str!("../../LICENSE").trim()),
                    ),
            );
            if self.resident {
                let label = if cfg!(windows) {
                    "Exit PatchHandler   ·   Ctrl+Q"
                } else {
                    "Quit PatchHandler   ·   ⌘Q"
                };
                let hint = if cfg!(windows) {
                    "Closing the window keeps PatchHandler in the notification area."
                } else {
                    "Closing the window keeps PatchHandler in the menu bar."
                };
                let mut panel = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_4()
                    .rounded_md()
                    .bg(rgb(c.panel))
                    .child(hint);
                if self.can_quit() {
                    panel = panel.child(
                        self.settings_button("quit-desktop", label, c, cx)
                            .on_click(cx.listener(|this, _, _, cx| this.quit_if_idle(cx))),
                    );
                } else {
                    panel = panel.child(
                        div()
                            .text_sm()
                            .text_color(rgb(c.muted))
                            .child("Exit is available when the current task finishes."),
                    );
                }
                settings = settings.child(panel);
            }
            content = content.child(
                div()
                    .id("settings-scroll")
                    .role(gpui::Role::ScrollView)
                    .aria_label("Settings. Use Page Up, Page Down, Home or End to scroll.")
                    .track_scroll(&self.settings_scroll)
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(settings),
            );
        } else {
            let rows = self.data.visible_rows(
                self.tab,
                self.packages
                    .as_deref()
                    .or_else(|| self.extra.as_ref().map(|extra| extra.rows.as_slice())),
                &self.query,
            );
            let count =
                model::review_ids(&self.data.sections[1], &self.query, &self.chosen_updates).len();
            #[cfg(windows)]
            let count = if self.update_queue.picked.is_empty() {
                count
            } else {
                0
            };
            #[cfg(windows)]
            let package_count =
                if self.tab == 1 && !self.prefs_error && self.chosen_updates.is_empty() {
                    self.update_packages().len()
                } else {
                    0
                };
            #[cfg(not(windows))]
            let package_count = 0usize;
            let review_label = if !self.chosen_updates.is_empty() {
                format!("Review selected ({count})")
            } else if package_count > 0 {
                format!("Review downloads ({count})")
            } else if !self.query.is_empty() {
                format!("Review matches ({count})")
            } else {
                "Review all".into()
            };
            let coverage = self.data.advisories.label();
            let hint = match self.tab {
                1 if self.extra.is_some() => self.extra.as_ref().unwrap().summary.as_str(),
                4 if self.packages.is_some() => "Installer receipts may include removed apps.",
                1 if package_count > 0 && count > 0 => "Separate reviews required",
                1 if package_count > 0 => "Ctrl+Enter to review",
                1 if !self.demo && count > 0 => {
                    if cfg!(target_os = "macos") {
                        "Select apps or review all. Cmd+Enter to review."
                    } else {
                        "Select apps or review all. Ctrl+Enter to review."
                    }
                }
                2 => &coverage,
                3 => "Type to search apps",
                _ => "Type to filter   ·   Esc to clear",
            };
            let status = if self.query.is_empty() {
                hint.to_string()
            } else {
                format!(
                    "{}    ·    {} {}",
                    self.query,
                    rows.len(),
                    if rows.len() == 1 { "match" } else { "matches" }
                )
            };
            content = content.child(
                div()
                    .flex()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("list-summary")
                            .role(gpui::Role::Status)
                            .aria_label(status.clone())
                            .text_sm()
                            .text_color(rgb(c.muted))
                            .child(status),
                    )
                    .when(self.tab == 1 && !self.demo && !self.busy, |el| {
                        #[cfg(any(windows, target_os = "macos"))]
                        let el = el.when(
                            self.extra.as_ref().is_some_and(|e| e.skipped.is_some()),
                            |el| {
                                el.child(button("skipped-updates", "Why skipped?", c).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.details =
                                            this.extra.as_ref().and_then(|e| e.skipped.clone());
                                        cx.notify();
                                    }),
                                ))
                            },
                        );
                        #[cfg(windows)]
                        let el = if package_count > 0 {
                            let count = package_count;
                            let limit = patchhandler::publication::winget::handoff::Batch::LIMIT;
                            let label = if !self.update_queue.picked.is_empty() {
                                format!("Review selected ({})", self.update_queue.picked.len())
                            } else if count > limit {
                                format!("Review first {limit} of {count}")
                            } else {
                                format!("Review updates ({count})")
                            };
                            el.child(
                                button("review-more", label, c).on_click(
                                    cx.listener(|this, _, _, cx| this.review_packages(cx)),
                                ),
                            )
                        } else {
                            el
                        };
                        #[cfg(any(windows, target_os = "macos"))]
                        return el.child(
                            button(
                                "check-more",
                                if self.extra.is_some() {
                                    "Back to updates"
                                } else {
                                    "Check more apps"
                                },
                                c,
                            )
                            .on_click(cx.listener(|this, _, _, cx| this.check_more(cx))),
                        );
                        #[cfg(not(any(windows, target_os = "macos")))]
                        el
                    })
                    .when(
                        self.tab == 1
                            && self.extra.is_none()
                            && !self.demo
                            && !self.busy
                            && count > 0,
                        |el| {
                            el.child(
                                button("review-updates", review_label, c).on_click(
                                    cx.listener(|this, _, _, cx| this.review_updates(cx)),
                                ),
                            )
                        },
                    )
                    .when(
                        self.tab == 4 && cfg!(target_os = "macos") && !self.demo && !self.busy,
                        |el| {
                            el.child(
                                button(
                                    "receipts",
                                    if self.packages.is_some() {
                                        "Scan history"
                                    } else {
                                        "Installer receipts"
                                    },
                                    c,
                                )
                                .on_click(
                                    cx.listener(|this, _, _, cx| this.package_history(None, cx)),
                                ),
                            )
                        },
                    )
                    .when(
                        self.tab == 0 && self.data.scan_details.is_some() && !self.busy,
                        |el| {
                            el.child(button("scan-coverage", "Scan coverage", c).on_click(
                                cx.listener(|this, _, _, cx| {
                                    let details = this.data.scan_details.clone();
                                    this.select(0);
                                    this.details = details;
                                    cx.notify();
                                }),
                            ))
                        },
                    )
                    .when(self.tab == 0, |el| {
                        el.child(button("copy-installed", "Copy app list", c).on_click(
                            cx.listener(|this, _, _, cx| this.copy_list(ListExtras::None, cx)),
                        ))
                    })
                    .when(
                        self.tab == 0
                            && self.data.sections[0].iter().any(|r| r.python_id.is_some()),
                        |el| {
                            el.child(button("copy-python", "Copy with Python", c).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.copy_list(ListExtras::Python, cx)
                                }),
                            ))
                        },
                    )
                    .when(
                        self.tab == 0 && self.data.sections[0].iter().any(|r| r.sdk_id.is_some()),
                        |el| {
                            el.child(button("copy-sdk", "Copy with .NET SDKs", c).on_click(
                                cx.listener(|this, _, _, cx| this.copy_list(ListExtras::Sdk, cx)),
                            ))
                        },
                    )
                    .when(
                        self.tab == 0
                            && self.data.sections[0].iter().any(|r| r.sdk_id.is_some())
                            && self.data.sections[0].iter().any(|r| r.python_id.is_some()),
                        |el| {
                            el.child(
                                button("copy-both", "Copy with Python and .NET SDKs", c).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.copy_list(ListExtras::Both, cx)
                                    }),
                                ),
                            )
                        },
                    )
                    .when(self.tab == 3 && !self.busy, |el| {
                        #[cfg(windows)]
                        if !self.manager_ids.is_empty() {
                            return el
                                .child(
                                    button(
                                        "manager-batch",
                                        format!("Review installs ({})", self.manager_ids.len()),
                                        c,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.manager_action(WindowsAction::Selection, cx);
                                        },
                                    )),
                                )
                                .child(button("manager-clear", "Clear", c).on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.manager_ids.clear();
                                        cx.notify();
                                    },
                                )));
                        }
                        el
                    })
                    .when(self.tab == 3, |el| {
                        el.child(
                            button("paste-list", "Import app list", c)
                                .on_click(cx.listener(|this, _, _, cx| this.paste_list(cx))),
                        )
                    })
                    .when(self.tab == 3 && !self.selected_list().is_empty(), |el| {
                        el.child(
                            button(
                                "copy-list",
                                format!("Copy list ({})", self.selected_list().len()),
                                c,
                            )
                            .on_click(
                                cx.listener(|this, _, _, cx| this.copy_list(ListExtras::None, cx)),
                            ),
                        )
                    })
                    .when(self.tab == 3 && !self.queue.is_empty(), |el| {
                        el.child(
                            button("review", format!("Review ({})", self.queue.len()), c).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.review(cx);
                                    cx.notify()
                                }),
                            ),
                        )
                    }),
            );
            let mut list = div()
                .id(("list", self.tab))
                .role(gpui::Role::List)
                .aria_label(format!("{} results", TABS[self.tab]))
                .track_scroll(&self.scroll)
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .rounded_md()
                .bg(rgb(c.panel))
                .border_1()
                .border_color(rgb(c.line));
            if rows.is_empty() {
                list = list.child(div().p_5().text_color(rgb(c.muted)).child(if self.busy {
                    "Checking apps…"
                } else if !self.query.is_empty() {
                    "No matches. Press Esc to clear the filter."
                } else if self.tab == 2 {
                    if self.data.advisories.with_advisories == 0 {
                        "No advisory data for the scanned installations."
                    } else {
                        "No findings in the available advisories. Coverage is partial."
                    }
                } else if self.extra.is_some() {
                    "No additional updates could be confirmed."
                } else if self.tab == 1 && self.query.is_empty() {
                    "No updates found for supported apps."
                } else {
                    "No entries in this view."
                }));
            }
            for (ix, r) in rows.iter().enumerate().skip(self.offset).take(30) {
                let id = r.id;
                let package = self.packages.as_ref().map(|_| r.name.clone());
                let retry = r.retry;
                let evidence = r.evidence.clone();
                let detail_target = r.detail_target();
                let update_choice =
                    id.filter(|_| self.tab == 1 && r.available && !self.demo && !self.busy);
                let chosen = update_choice.is_some_and(|key| self.chosen_updates.contains(key));
                let selectable = self.tab == 3 && id.is_some() && !r.installed;
                let picked = id.is_some_and(|key| self.queue.contains(key)) && selectable;
                let winget_index = r.winget_index;
                let app_icon = matches!(self.tab, 0 | 1 | 3).then(|| {
                    let listing =
                        winget_index.and_then(|i| self.data.winget.as_ref()?.packages.get(i));
                    let image = r
                        .update_artwork
                        .as_ref()
                        .and_then(|key| self.icons.update_artwork(key))
                        .or_else(|| {
                            self.icons.for_row(
                                self.tab,
                                id,
                                listing
                                    .map(|p| crate::icons::Listing::WinGet(p.id.as_str()))
                                    .or_else(|| {
                                        r.cask_token.as_deref().map(crate::icons::Listing::Cask)
                                    }),
                            )
                        });
                    let tile = div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(30.))
                        .flex_shrink_0();
                    if let Some(icon) = image {
                        if self.icons.needs_backplate(&icon) {
                            tile.rounded_md()
                                .bg(rgb(0xffffff))
                                .child(gpui::img(icon).size(px(24.)))
                        } else {
                            tile.child(gpui::img(icon).size(px(28.)))
                        }
                    } else {
                        tile.rounded_md()
                            .bg(rgb(c.chosen))
                            .text_color(rgb(c.accent))
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(crate::icons::initial(&r.name))
                    }
                });
                let detail = format!("{}\n{}\n\n{}", r.name, r.meta, r.detail);
                list = list.child(
                    div()
                        .id(("row", ix))
                        .role(gpui::Role::ListItem)
                        .aria_label(format!("{}. {}. {}", r.name, r.meta, r.status))
                        .aria_selected(chosen || picked)
                        .when(self.cursor == Some(ix), |row| row.aria_active_descendant())
                        .when(self.cursor == Some(ix), |row| {
                            row.bg(rgb(c.chosen)).child(
                                div()
                                    .absolute()
                                    .left_0()
                                    .top_0()
                                    .bottom_0()
                                    .w(px(4.))
                                    .bg(rgb(c.accent)),
                            )
                        })
                        .cursor_pointer()
                        .flex()
                        .gap_3()
                        .items_center()
                        .justify_between()
                        .py_3()
                        .px_4()
                        .border_b_1()
                        .border_color(rgb(if self.cursor == Some(ix) {
                            c.accent
                        } else {
                            c.line
                        }))
                        .hover(move |s| s.bg(rgb(c.line)))
                        .map(|row| {
                            #[cfg(windows)]
                            if self.tab == 1
                                && !self.busy
                                && !self.demo
                                && !self.prefs_error
                                && let Some(key) = r.update_package.clone()
                            {
                                let selected = self.update_queue.picked.contains(&key);
                                if !selected
                                    && self.update_queue.picked.len() >= WindowsUpdates::LIMIT
                                {
                                    return row;
                                }
                                let single = key.clone();
                                return row
                                    .child(
                                        button(
                                            ("select-package", ix),
                                            if selected { "Selected" } else { "Select" },
                                            c,
                                        )
                                        .aria_label(format!(
                                            "{} {}",
                                            if selected { "Deselect" } else { "Select" },
                                            r.name
                                        ))
                                        .when(selected, |b| b.border_color(rgb(c.accent)))
                                        .on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                if !this.busy {
                                                    this.cursor = Some(ix);
                                                    this.chosen_updates.clear();
                                                    this.update_queue.toggle(&key);
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    )
                                    .when(self.update_queue.picked.is_empty(), |row| {
                                        row.child(
                                            button(("review-package", ix), "Review", c).on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.manager_action(
                                                        WindowsAction::Updates(vec![
                                                            single.clone(),
                                                        ]),
                                                        cx,
                                                    );
                                                }),
                                            ),
                                        )
                                    });
                            }
                            row
                        })
                        .when_some(
                            winget_index.filter(|_| {
                                !r.installed
                                    && cfg!(windows)
                                    && self.tab == 3
                                    && !self.busy
                                    && !self.demo
                                    && !self.prefs_error
                            }),
                            |row, index| {
                                #[cfg(windows)]
                                if let Some(package) = self
                                    .data
                                    .winget
                                    .as_ref()
                                    .and_then(|d| d.packages.get(index))
                                {
                                    if patchhandler::runtime::manual_toolchain(&package.id) {
                                        return row;
                                    }
                                    let key = package.id.clone();
                                    let selected = self.manager_ids.contains(&key);
                                    let mut row = row;
                                    if self.manager_ids.is_empty() {
                                        let single = key.clone();
                                        let install = button(("manager-review", ix), "Install…", c);
                                        row = row.child(install.on_click(cx.listener(
                                            move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.manager_action(
                                                    WindowsAction::Single(single.clone()),
                                                    cx,
                                                );
                                            },
                                        )));
                                    }
                                    let limit =
                                        patchhandler::publication::winget::handoff::Batch::LIMIT;
                                    if selected || self.manager_ids.len() < limit {
                                        let label = if selected { "Remove" } else { "Add" };
                                        let toggle = button(("manager-add", ix), label, c);
                                        row = row.child(toggle.on_click(cx.listener(
                                            move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                if let Some(i) =
                                                    this.manager_ids.iter().position(|k| k == &key)
                                                {
                                                    this.manager_ids.remove(i);
                                                } else if this.manager_ids.len() < limit {
                                                    this.manager_ids.push(key.clone());
                                                }
                                                cx.notify();
                                            },
                                        )));
                                    }
                                    return row;
                                }
                                let _ = index;
                                row
                            },
                        )
                        .when_some(
                            r.direct_receipt
                                .clone()
                                .filter(|_| self.tab == 4 && !self.busy && !self.demo),
                            |row, receipt| {
                                row.child(button(("recheck-direct", ix), "Recheck", c).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.recheck_direct(receipt.clone(), cx);
                                    }),
                                ))
                            },
                        )
                        .when_some(
                            r.manager_receipt
                                .as_ref()
                                .filter(|_| self.tab == 4 && !self.demo && !self.busy)
                                .map(|receipt| (r.name.clone(), receipt.clone())),
                            |row, (id, receipt)| {
                                row.child(button(("recheck", ix), "Recheck", c).on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        #[cfg(windows)]
                                        this.recheck_manager(id.clone(), receipt.clone(), cx);
                                        #[cfg(not(windows))]
                                        let _ = (this, &id, &receipt);
                                    }),
                                ))
                            },
                        )
                        .when_some(
                            match self.tab {
                                1 => r.id.and_then(model::publisher_page),
                                4 => r.recovery,
                                _ => None,
                            }
                            .filter(|_| !self.busy && !self.demo),
                            |row, page| {
                                row.child(
                                    button(("publisher-page", ix), "Publisher ↗", c).on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            if !this.demo && !this.busy {
                                                cx.open_url(page);
                                            }
                                        }),
                                    ),
                                )
                            },
                        )
                        .when_some(
                            r.cask_token
                                .as_deref()
                                .filter(|_| self.tab == 3 && !self.busy && !self.demo)
                                .and_then(patchhandler::publication::cask::listing_page),
                            |row, url| {
                                row.child(button(("mac-listing", ix), "Homebrew ↗", c).on_click(
                                    cx.listener(move |_, _, _, cx| {
                                        cx.stop_propagation();
                                        cx.open_url(&url);
                                    }),
                                ))
                            },
                        )
                        .when_some(
                            (self.tab == 3 && !self.busy && !self.demo)
                                .then(|| {
                                    r.cask_token
                                        .as_ref()
                                        .map(|token| format!("macos:{token}"))
                                        .or_else(|| {
                                            if cfg!(windows) || r.id.is_some() {
                                                return None;
                                            }
                                            let entry = self
                                                .data
                                                .winget
                                                .as_ref()?
                                                .packages
                                                .get(winget_index?)?;
                                            Some(format!("windows:{}", entry.id))
                                        })
                                })
                                .flatten(),
                            |row, key| {
                                let selected = self.portable_listings.contains(&key);
                                row.child(
                                    button(
                                        ("list-entry", ix),
                                        if selected { "Remove" } else { "Add to list" },
                                        c,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            if !this.portable_listings.remove(&key) {
                                                this.portable_listings.insert(key.clone());
                                            }
                                            cx.notify();
                                        },
                                    )),
                                )
                            },
                        )
                        .when_some(update_choice, |row, key| {
                            row.child(
                                button(
                                    ("choose-update", ix),
                                    if chosen { "Selected" } else { "Select" },
                                    c,
                                )
                                .w(px(90.))
                                .flex_shrink_0()
                                .text_center()
                                .when(chosen, |button| button.border_color(rgb(c.accent)))
                                .aria_label(format!(
                                    "{} {}",
                                    if chosen { "Deselect" } else { "Select" },
                                    r.name
                                ))
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.cursor = Some(ix);
                                        #[cfg(windows)]
                                        this.update_queue.picked.clear();
                                        if !this.busy && !this.chosen_updates.remove(key) {
                                            this.chosen_updates.insert(key);
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                        })
                        .when_some(app_icon, |row, icon| row.child(icon))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .truncate()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(r.name.clone()),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_sm()
                                        .text_color(rgb(c.muted))
                                        .child(r.meta.clone()),
                                ),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(if r.alert {
                                    c.warn
                                } else if selectable || r.status == "Update available" {
                                    c.accent
                                } else {
                                    c.muted
                                }))
                                .child(if picked {
                                    "Selected".to_string()
                                } else if selectable {
                                    "Select".to_string()
                                } else {
                                    r.status.clone()
                                }),
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.focus.focus(window, cx);
                            this.cursor = Some(ix);
                            if let Some(package) = &package {
                                this.package_history(Some(package.clone()), cx);
                            } else if selectable && let Some(key) = id {
                                if !this.queue.remove(key) {
                                    this.queue.insert(key);
                                }
                            } else {
                                this.retry = retry.into_iter().collect();
                                this.evidence = evidence.clone().map(|text| (text, false));
                                this.detail_target = detail_target.clone();
                                this.details =
                                    Some(this.data.listing_details(detail.clone(), winget_index))
                            }
                            cx.notify()
                        })),
                );
            }
            content = content.child(list);
            if rows.len() > 30 {
                let count = rows.len();
                content = content.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(button("prev", "Previous", c).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.offset = this.offset.saturating_sub(30);
                                this.cursor = None;
                                this.scroll.scroll_to_item(0);
                                cx.notify()
                            },
                        )))
                        .child(format!(
                            "{}–{} of {}",
                            self.offset + 1,
                            (self.offset + 30).min(count),
                            count
                        ))
                        .child(button("next", "Next", c).on_click(cx.listener(
                            move |this, _, _, cx| {
                                if this.offset + 30 < count {
                                    this.offset += 30;
                                    this.cursor = None;
                                    this.scroll.scroll_to_item(0);
                                    cx.notify()
                                }
                            },
                        ))),
                );
            }
        }
        let view = div()
            .id("desktop")
            .role(gpui::Role::Application)
            .aria_label("PatchHandler")
            .aria_description("Tab moves between controls. Control-Tab changes sections. With the main view focused, type to filter and use arrows to navigate results. Escape returns to the main view.")
            .tab_group()
            .size_full()
            .flex()
            .bg(rgb(c.bg))
            .text_color(rgb(c.text))
            .font_family(if cfg!(windows) {
                "Segoe UI"
            } else {
                ".AppleSystemUIFont"
            })
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &crate::menu::OpenSettings, window, cx| {
                this.select(5);
                this.focus.focus(window, cx);
                this.daily_action(crate::DailyAction::Status, cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &crate::menu::CloseWindow, window, cx| {
                if !this.hide_to_tray(window, cx) { window.remove_window() }
            }))
            .on_action(cx.listener(|this, _: &crate::menu::Quit, _, cx| {
                cx.stop_propagation();
                this.quit_if_idle(cx);
            }))
            .on_action(|_: &crate::menu::MinimizeWindow, window, _| window.minimize_window())
            .on_action(|_: &crate::menu::ZoomWindow, window, _| window.zoom_window())
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let k = &event.keystroke;
                #[cfg(windows)]
                if this.resident && quit_shortcut(&k.key,k.modifiers,event.is_held){
                    cx.stop_propagation();
                    this.quit_if_idle(cx);
                    return;
                }
                match k.key.as_str() {
                    "tab" if k.modifiers.control && !k.modifiers.platform && !k.modifiers.alt => {
                        this.select((this.tab + if k.modifiers.shift { 5 } else { 1 }) % 6);
                        this.focus.focus(window, cx);
                        if this.tab == 5 {
                            this.daily_action(crate::DailyAction::Status, cx);
                        }
                    }
                    "tab" if !k.modifiers.platform && !k.modifiers.alt => {
                        if k.modifiers.shift {
                            window.focus_prev(cx);
                        } else {
                            window.focus_next(cx);
                        }
                        cx.stop_propagation();
                    }
                    key @ ("down" | "up" | "home" | "end" | "pageup" | "pagedown" | "enter"
                    | "space")
                        if this.tab != 5
                            && this.focus.is_focused(window)
                            && !this.busy
                            && this.details.is_none()
                            && !k.modifiers.control
                            && !k.modifiers.platform
                            && !k.modifiers.alt
                            && (key != "space" || this.cursor.is_some()) =>
                    {
                        this.list_key(key, cx)
                    }
                    "enter"
                        if (k.modifiers.control || k.modifiers.platform)
                            && !k.modifiers.alt
                            && !k.modifiers.shift
                            && !event.is_held
                            && this.details.is_none()
                            && !this.busy =>
                    {
                        match this.tab {
                            1 => this.review_updates(cx),
                            3 => this.review(cx),
                            _ => {}
                        }
                    }
                    key @ ("home" | "end" | "pageup" | "pagedown")
                        if this.tab == 5 && this.details.is_none() && !k.modifiers.modified() =>
                    {
                        let scroll = &this.settings_scroll;
                        let mut offset = scroll.offset();
                        offset.y = reading_offset(
                            key,
                            offset.y,
                            scroll.bounds().size.height,
                            scroll.max_offset().y,
                        );
                        scroll.set_offset(offset);
                    }
                    key @ ("down" | "up" | "home" | "end" | "pageup" | "pagedown")
                        if this.details.is_some() =>
                    {
                        let scroll = &this.details_scroll;
                        let mut offset = scroll.offset();
                        offset.y = reading_offset(
                            key,
                            offset.y,
                            scroll.bounds().size.height,
                            scroll.max_offset().y,
                        );
                        scroll.set_offset(offset);
                    }
                    #[cfg(any(windows,target_os="macos"))]
                    "f7" if !event.is_held => this.check_more(cx),
                    "f6" => this.show_downloads(cx),
                    "f5" => this.rescan(true, cx),
                    "escape" => {
                        this.focus.focus(window, cx);
                        this.viewing_progress = false;
                        this.detail_target = None;
                        this.pending = None;
                        this.clear_install_reviews();
                        this.preflight = false;
                        this.retry.clear();
                        #[cfg(windows)]
                        {
                            this.manager_review = None;
                        }
                        if this.details.is_none() && this.query.is_empty() && this.extra.take().is_some() {
                            this.clear_update_selection();
                            this.reset_list();
                        } else if this.details.take().is_none() {
                            this.clear_update_selection();
                            this.query.clear();
                            this.reset_list()
                        }
                    }
                    "backspace" if this.tab != 5 && this.details.is_none() && this.focus.is_focused(window) => {
                        this.clear_update_selection();
                        this.query.pop();
                        this.reset_list()
                    }
                    _ if this.tab != 5
                        && this.focus.is_focused(window)
                        && this.details.is_none()
                        && !k.modifiers.control
                        && !k.modifiers.platform
                        && this.query.len() < 100 =>
                    {
                        if let Some(text) = &k.key_char {
                            this.clear_update_selection();
                            this.query.push_str(&text.to_lowercase());
                            this.reset_list()
                        }
                    }
                    _ => {}
                }
                cx.notify()
            }))
            .child(nav)
            .child(content.when_some(self.data.coverage, |panel, counts| {
                panel.child(
                    div()
                        .absolute()
                        .right(px(24.))
                        .bottom(px(4.))
                        .text_size(px(11.))
                        .text_color(rgb(c.muted))
                        .child(format!("v{}", counts.revision)),
                )
            }));
        self.settings_controls.borrow_mut().finish_frame();
        view
    }
}

// Keep the silhouette and check geometry shared with the native application icon.
fn dark_mark() -> String {
    include_str!("../mark-dark.svg").to_owned()
}

#[test]
fn dark_sidebar_preserves_mark_with_high_contrast_check() {
    let svg = dark_mark();
    assert!(svg.contains("fill=\"#eaf5ff\""));
    assert!(svg.contains("stroke=\"#39e2bd\""));
    assert_eq!(svg.matches("fill=\"#102744\"").count(), 2);
}

fn move_cursor(cursor: Option<usize>, offset: usize, len: usize, key: &str) -> Option<usize> {
    let last = len.checked_sub(1)?;
    let start = cursor.unwrap_or(offset).min(last);
    Some(match key {
        "down" if cursor.is_some() => (start + 1).min(last),
        "up" if cursor.is_some() => start.saturating_sub(1),
        "up" | "down" => start,
        "home" => 0,
        "end" => last,
        "pageup" => start.saturating_sub(30),
        "pagedown" => start.saturating_add(30).min(last),
        _ => return None,
    })
}

#[test]
fn keyboard_traverses_filtered_pages_without_wrapping() {
    assert_eq!(move_cursor(None, 0, 0, "down"), None);
    assert_eq!(move_cursor(None, 30, 39, "down"), Some(30));
    assert_eq!(move_cursor(Some(29), 0, 39, "down"), Some(30));
    assert_eq!(move_cursor(Some(30), 30, 39, "up"), Some(29));
    assert_eq!(move_cursor(Some(9), 0, 39, "pagedown"), Some(38));
    assert_eq!(move_cursor(Some(2), 0, 39, "pageup"), Some(0));
    assert_eq!(move_cursor(None, 0, 39, "end"), Some(38));
    assert_eq!(move_cursor(Some(38), 30, 39, "home"), Some(0));
    assert_eq!(move_cursor(Some(38), 30, 39, "down"), Some(38));
}

fn reading_offset(
    key: &str,
    current: gpui::Pixels,
    height: gpui::Pixels,
    maximum: gpui::Pixels,
) -> gpui::Pixels {
    let page = (height - px(32.)).max(px(32.));
    match key {
        "up" => current + px(32.),
        "down" => current - px(32.),
        "pageup" => current + page,
        "pagedown" => current - page,
        "home" => px(0.),
        "end" => -maximum,
        _ => current,
    }
    .clamp(-maximum.max(px(0.)), px(0.))
}

#[test]
fn keyboard_reads_long_reviews_without_overscroll() {
    let read = |key, y| reading_offset(key, px(y), px(200.), px(400.));
    assert_eq!(read("pagedown", 0.), px(-168.));
    assert_eq!(read("pageup", -168.), px(0.));
    assert_eq!(read("down", -399.), px(-400.));
    assert_eq!(read("up", -10.), px(0.));
    assert_eq!(read("end", 0.), px(-400.));
    assert_eq!(read("home", -400.), px(0.));
    assert_eq!(reading_offset("down", px(0.), px(200.), px(0.)), px(0.));
}

fn advisory_count(summary: patchhandler::report::AdvisorySummary) -> String {
    match (summary.confirmed_cves, summary.unverified_only_cves) {
        (0, 0) if summary.with_advisories == 0 => String::from("?"),
        (0, 0) => String::from("0"),
        (0, n) => format!("{n} possible"),
        (n, _) => n.to_string(),
    }
}

#[test]
fn sidebar_counts_confirmed_cves_before_possible_findings() {
    let mut summary = patchhandler::report::AdvisorySummary::default();
    assert_eq!(advisory_count(summary), "?");
    summary.with_advisories = 1;
    assert_eq!(advisory_count(summary), "0");
    summary.unverified_only_cves = 3;
    assert_eq!(advisory_count(summary), "3 possible");
    summary.confirmed_cves = 2;
    assert_eq!(advisory_count(summary), "2");
}

fn grouped(value: usize) -> String {
    let s = value.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}
#[test]
fn readable_totals() {
    assert_eq!(grouped(213155), "213,155");
    assert_eq!(grouped(15), "15");
}

/// Whether this copy of the app opens at sign-in.
fn startup_state() -> Result<patchhandler::startup::State, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    patchhandler::startup::state(&exe).map_err(|e| e.to_string())
}
