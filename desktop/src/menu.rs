//! Native macOS menus. Window actions follow the focused desktop's dispatch tree.
gpui::actions!(
    patchhandler,
    [CloseWindow, MinimizeWindow, ZoomWindow, OpenSettings, Quit]
);

#[cfg(target_os = "macos")]
pub(crate) fn install(cx: &mut gpui::App) {
    use gpui::{KeyBinding, Menu, MenuItem, actions};
    actions!(patchhandler, [Hide, HideOthers, ShowAll]);

    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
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
