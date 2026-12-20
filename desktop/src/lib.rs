mod badge;
mod controls;
mod icons;
mod instance;
mod menu;
mod model;
mod ui;
use gpui::{App, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
pub use patchhandler::schedule::daily::{Action as DailyAction, Time as DailyTime};

static HOST_CATALOG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Alternate desktop hosts may supply their signed catalog location before startup.
/// This changes only directory discovery. Signature and expiry checks still apply.
pub fn set_host_catalog(path: &std::path::Path) -> std::io::Result<()> {
    if !path.is_absolute() || !path.is_dir() {
        return Err(std::io::Error::other(
            "Expected an absolute catalog directory",
        ));
    }
    HOST_CATALOG
        .set(path.to_owned())
        .map_err(|_| std::io::Error::other("Catalog already configured"))
}

#[test]
fn host_catalog_rejects_relative_paths() {
    assert!(set_host_catalog(std::path::Path::new("catalog")).is_err());
}

fn bundled_control() -> Option<DailyControl> {
    let cli = std::env::current_exe()
        .ok()?
        .with_file_name(if cfg!(windows) {
            "patchhandler.exe"
        } else {
            "patchhandler"
        });
    cli.is_file().then_some(DailyControl {
        title: "Online checks while signed in. GitHub receives the platform and supported app IDs. No automatic installs.",
        apply: patchhandler::schedule::daily::apply,
    })
}
#[derive(Clone, Copy)]
pub struct DailyControl {
    pub title: &'static str,
    pub apply: fn(DailyAction) -> Result<Option<DailyTime>, String>,
}
/// Optional read-only views supplied by the host at compile time.
#[derive(Clone, Copy)]
pub struct ReportView {
    pub title: &'static str,
    pub read: fn() -> Result<String, String>,
}
/// A fixed optional operation that requires a separate confirmation screen.
#[derive(Clone, Copy)]
pub struct ManualAction {
    pub title: &'static str,
    pub prompt: &'static str,
    pub confirm: &'static str,
    pub execute: fn() -> Result<String, String>,
}
/// Returned only by a compiled-in host. The callback owns the reviewed inputs.
pub struct PreparedAction {
    pub prompt: String,
    pub execute: Box<dyn FnOnce() -> Result<String, String> + Send>,
}
#[derive(Clone, Copy)]
pub struct ReviewAction {
    pub title: &'static str,
    pub confirm: &'static str,
    pub prepare: fn() -> Result<PreparedAction, String>,
}
#[derive(Clone, Copy)]
pub enum HostAction {
    Fixed(ManualAction),
    Review(ReviewAction),
}
impl HostAction {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Fixed(a) => (a.title, a.confirm),
            Self::Review(a) => (a.title, a.confirm),
        }
    }
    fn prepare(self) -> Result<PreparedAction, String> {
        match self {
            Self::Fixed(a) => Ok(PreparedAction {
                prompt: a.prompt.into(),
                execute: Box::new(a.execute),
            }),
            Self::Review(a) => (a.prepare)(),
        }
    }
}
pub fn run(daily: Option<DailyControl>) {
    run_with_reports(daily, &[])
}
pub fn run_with_reports(daily: Option<DailyControl>, reports: &'static [ReportView]) {
    run_with_action(daily, reports, None)
}
pub fn run_with_action(
    daily: Option<DailyControl>,
    reports: &'static [ReportView],
    action: Option<ManualAction>,
) {
    run_with_actions(daily, reports, action.into_iter().collect())
}
pub fn run_with_actions(
    daily: Option<DailyControl>,
    reports: &'static [ReportView],
    actions: Vec<ManualAction>,
) {
    run_with_host_actions(
        daily,
        reports,
        actions.into_iter().map(HostAction::Fixed).collect(),
    )
}
pub fn run_with_host_actions(
    daily: Option<DailyControl>,
    reports: &'static [ReportView],
    actions: Vec<HostAction>,
) {
    let primary = if daily.is_none()
        && reports.is_empty()
        && actions.is_empty()
        && !std::env::args().any(|arg| arg == "--demo")
    {
        match model::cache().and_then(|root| instance::claim(&root).map_err(|e| e.to_string())) {
            Ok(Some(owner)) => Some(owner),
            Ok(None) => return,
            Err(error) => {
                eprintln!("Desktop activation unavailable: {error}");
                None
            }
        }
    } else {
        None
    };
    let daily = daily.or_else(bundled_control);
    gpui_platform::application().run(move |cx: &mut App| {
        #[cfg(target_os = "macos")]
        menu::install(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(1050.), px(730.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(780.), px(510.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("PatchHandler".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |w, cx| cx.new(|cx| ui::Desktop::open(w, cx, daily, reports, actions, primary)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
