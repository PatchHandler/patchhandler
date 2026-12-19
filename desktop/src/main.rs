#![cfg_attr(windows, windows_subsystem = "windows")]
mod badge;
mod model;
mod ui;
use gpui::{App, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
fn main() {
    gpui_platform::application().run(|cx: &mut App| {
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
            |w, cx| cx.new(|cx| ui::Desktop::open(w, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
