//! Native macOS menus. Window actions follow the focused desktop's dispatch tree.
gpui::actions!(
    patchhandler,
    [CloseWindow, MinimizeWindow, ZoomWindow, OpenSettings, Quit]
);

#[cfg(target_os = "macos")]
pub(crate) fn install(cx: &mut gpui::App) {
    use gpui::{KeyBinding, Menu, MenuItem, actions};
    actions!(patchhandler, [Hide, HideOthers, ShowAll]);

    cx.on_action(|_: &Quit, cx| {
        // Hidden Mac windows do not receive the focused-window action handler.
        // Keep the same work guard when App dispatches directly to this fallback.
        let idle = cx.windows().into_iter().all(|window| {
            window
                .read(cx, |view: gpui::Entity<crate::ui::Desktop>, cx| {
                    view.read(cx).can_quit()
                })
                .unwrap_or(false)
        });
        if idle {
            cx.quit();
        }
    });
    cx.on_action(|_: &Hide, cx| {
        for window in cx.windows() {
            if let Ok(view) = window.read(cx, |view: gpui::Entity<crate::ui::Desktop>, _| view) {
                view.update(cx, |desktop, cx| {
                    desktop.dismiss_for_hide();
                    cx.notify();
                });
            }
        }
        cx.hide();
    });
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    cx.bind_keys([
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("cmd-alt-h", HideOthers, None),
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("cmd-m", MinimizeWindow, None),
        KeyBinding::new("cmd-,", OpenSettings, None),
    ]);
    cx.set_menus([
        Menu::new("PatchHandler").items([
            MenuItem::action("Settings…", OpenSettings),
            MenuItem::Separator,
            MenuItem::action("Hide PatchHandler", Hide),
            MenuItem::action("Hide Others", HideOthers),
            MenuItem::action("Show All", ShowAll),
            MenuItem::Separator,
            MenuItem::action("Quit PatchHandler", Quit),
        ]),
        Menu::new("Window").items([
            MenuItem::action("Minimize", MinimizeWindow),
            MenuItem::action("Zoom", ZoomWindow),
            MenuItem::Separator,
            MenuItem::action("Close Window", CloseWindow),
        ]),
    ]);
}
