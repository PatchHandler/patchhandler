mod badge;
mod model;
mod ui;
use gpui::{App, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
/// Optional locally compiled settings integration. Public builds pass None.
#[derive(Clone, Copy)]
pub enum DailyAction {
    Status,
    Enable(u8),
    Disable,
}
#[derive(Clone, Copy)]
pub struct DailyControl {
    pub title: &'static str,
    pub apply: fn(DailyAction) -> Result<Option<u8>, String>,
}
pub fn run(daily: Option<DailyControl>) {
    gpui_platform::application().run(move |cx: &mut App| {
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
            move |w, cx| cx.new(|cx| ui::Desktop::open(w, cx, daily)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
