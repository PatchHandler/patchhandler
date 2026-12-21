use patchhandler::report::Report;

use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Badge {
    #[default]
    Unknown,
    Partial {
        covered: usize,
        total: usize,
    },
    Current,
    Attention {
        count: usize,
        security: bool,
    },
}

impl Badge {
    pub fn incomplete_refresh(self) -> Self {
        match self {
            Self::Current | Self::Partial { .. } => Self::Unknown,
            other => other,
        }
    }

    pub fn from_report(report: &Report) -> Self {
        let ids = report.available_updates();
        let mut complete = report.inventory.unreadable == 0
            && report.inventory.instances.len() == report.assessments.len();
        let summary = report.advisory_summary();
        let vulnerabilities = summary.confirmed_cves;
        complete &= summary.installations > 0;
        if vulnerabilities > 0 {
            Self::Attention {
                count: vulnerabilities,
                security: true,
            }
        } else if !ids.is_empty() {
            Self::Attention {
                count: ids.len(),
                security: false,
            }
        } else if complete && summary.with_advisories < summary.installations {
            Self::Partial {
                covered: summary.with_advisories,
                total: summary.installations,
            }
        } else if complete
            && report
                .assessments
                .iter()
                .all(|a| a.status == "matches_catalog" && a.findings.is_empty())
        {
            Self::Current
        } else {
            Self::Unknown
        }
    }
    pub fn label(self) -> String {
        match self {
            Self::Unknown => "Check incomplete".into(),
            Self::Partial { covered, total } => {
                format!("Advisory data for {covered} of {total} installations")
            }
            Self::Current => "Mapped apps current · Partial advisory coverage".into(),
            Self::Attention {
                count,
                security: true,
            } => format!(
                "{count} confirmed {}",
                if count == 1 {
                    "vulnerability"
                } else {
                    "vulnerabilities"
                }
            ),
            Self::Attention {
                count,
                security: false,
            } => format!("Updates · {count} app{}", if count == 1 { "" } else { "s" }),
        }
    }
    pub fn tab(self) -> usize {
        match self {
            Self::Attention { security: true, .. } => 2,
            Self::Attention { .. } => 1,
            _ => 0,
        }
    }
    fn pixels(self) -> Vec<u8> {
        // Five rows of three bits per digit, rendered independently of system fonts.
        const DIGITS: [[u8; 5]; 11] = [
            [7, 5, 5, 5, 7],
            [2, 6, 2, 2, 7],
            [7, 1, 7, 4, 7],
            [7, 1, 7, 1, 7],
            [5, 5, 7, 1, 1],
            [7, 4, 7, 1, 7],
            [7, 4, 7, 5, 7],
            [7, 1, 1, 2, 2],
            [7, 5, 7, 5, 7],
            [7, 5, 7, 1, 7],
            [7, 1, 3, 0, 2],
        ];
        let (bg, fg) = match self {
            Self::Current => ([12, 139, 85], [255; 3]),
            Self::Unknown | Self::Partial { .. } => ([81, 99, 121], [255; 3]),
            Self::Attention { security: true, .. } => ([201, 32, 48], [255; 3]),
            _ => ([255, 194, 44], [25, 26, 31]),
        };
        let mut bytes = Vec::with_capacity(4096);
        for y in 0..32i32 {
            for x in 0..32i32 {
                // Align the frame and title bar to the 16px Windows tray grid.
                let navy = [16, 39, 68];
                let edge = x.min(31 - x) + y.min(31 - y);
                let alpha = if edge < 3 { 0 } else { 255 };
                let frame = !(2..30).contains(&x) || y >= 30 || edge < 5;
                let dot = (3..=5).contains(&y) && matches!(x, 4..=6 | 10..=12 | 16..=18);
                let accent = x >= 23 && y < 8 && x + 4 >= y + 20;
                let ink = match self {
                    Self::Current => {
                        (6..=14).contains(&x) && (y - x - 10).abs() <= 3
                            || (13..=25).contains(&x) && (y + x - 37).abs() <= 3
                    }
                    _ => {
                        let n = match self {
                            Self::Attention { count, .. } => count.min(99),
                            _ => 0,
                        };
                        let (left, scale, digit) =
                            if matches!(self, Self::Unknown | Self::Partial { .. }) {
                                (10, 4, 10)
                            } else if n < 10 {
                                (10, 4, n)
                            } else if x < 16 {
                                (4, 3, n / 10)
                            } else {
                                (19, 3, n % 10)
                            };
                        let col = x - left;
                        (0..3 * scale).contains(&col)
                            && (10..28).contains(&y)
                            && DIGITS[digit][((y - 10) * 5 / 18) as usize] & (4 >> (col / scale))
                                != 0
                    }
                };
                let color = if accent {
                    [0, 182, 157]
                } else if dot {
                    [255; 3]
                } else if frame || y < 8 {
                    navy
                } else if ink {
                    fg
                } else {
                    bg
                };
                bytes.extend_from_slice(&color);
                bytes.push(alpha);
            }
        }
        bytes
    }
}

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Action {
    Open,
    Quit,
}
fn action(id: &str) -> Option<Action> {
    match id {
        "patchhandler.open" => Some(Action::Open),
        "patchhandler.quit" => Some(Action::Quit),
        _ => None,
    }
}
#[test]
fn tray_menu_routes_only_own_actions() {
    assert_eq!(action("patchhandler.open"), Some(Action::Open));
    assert_eq!(action("patchhandler.quit"), Some(Action::Quit));
    assert_eq!(action("quit"), None);
}

pub struct Tray {
    quit: MenuItem,
    menu: Option<Menu>,
    busy: bool,
    icon: Option<TrayIcon>,
    demo: bool,
}
impl Tray {
    pub fn new(demo: bool) -> (Self, async_channel::Receiver<Action>) {
        let (tx, rx) = async_channel::bounded(8);
        let open = MenuItem::with_id("patchhandler.open", "Open PatchHandler", true, None);
        let quit = MenuItem::with_id(
            "patchhandler.quit",
            if cfg!(windows) {
                "Exit PatchHandler"
            } else {
                "Quit PatchHandler"
            },
            true,
            None,
        );
        let menu = Menu::with_items(&[&open, &PredefinedMenuItem::separator(), &quit]).ok();
        let sender = tx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            if let Some(command) = action(&event.id.0) {
                let _ = sender.try_send(command);
            }
        })));
        TrayIconEvent::set_event_handler(Some(move |event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                let _ = tx.try_send(Action::Open);
            }
        }));
        (
            Self {
                icon: None,
                demo,
                menu,
                quit,
                busy: false,
            },
            rx,
        )
    }
    pub fn ready(&self) -> bool {
        self.icon.is_some() && self.menu.is_some()
    }
    pub fn set_busy(&mut self, busy: bool) {
        if self.busy != busy {
            self.busy = busy;
            self.quit.set_enabled(!busy);
        }
    }
    pub fn show(&mut self, badge: Badge) -> bool {
        let title = format!(
            "PatchHandler{} · {}",
            if self.demo { " (demo)" } else { "" },
            badge.label()
        );
        let Ok(image) = Icon::from_rgba(badge.pixels(), 32, 32) else {
            return false;
        };
        if let Some(icon) = &self.icon {
            if icon.set_icon(Some(image.clone())).is_ok() && icon.set_tooltip(Some(&title)).is_ok()
            {
                return true;
            }
            self.icon = None;
        }
        let mut builder = TrayIconBuilder::new()
            .with_menu_on_left_click(false)
            .with_menu_on_right_click(true);
        if let Some(menu) = &self.menu {
            builder = builder.with_menu(Box::new(menu.clone()));
        }
        self.icon = builder.with_icon(image).with_tooltip(title).build().ok();
        self.icon.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patchhandler::{
        inventory::{Instance, Inventory},
        report::{Assessment, Notice},
    };
    fn sample() -> Report {
        let app = Instance {
            staged_version: None,
            name: "Firefox".into(),
            id: Some("mozilla.firefox"),
            publisher: None,
            version: Some("1.0".into()),
            scope: "user",
            source: "demo",
            identity: "fixture".into(),
            location: None,
        };
        let assessment = Assessment {
            blocked_by: vec![],
            status: "matches_catalog",
            latest: Some("1.0".into()),
            coverage: "partial",
            findings: vec![],
            cached: false,
            observed: Some(1),
        };
        Report {
            inventory: Inventory {
                instances: vec![app],
                unreadable: 0,
            },
            additional: Default::default(),
            assessments: vec![assessment],
        }
    }
    fn finding(status: &'static str, severity: &str) -> Notice {
        Notice {
            cve: "fixture".into(),
            details: Default::default(),
            status,
            severity: severity.into(),
            fixed: None,
            evidence: String::new(),
            kev_added: None,
        }
    }
    #[test]
    fn signed_badge_deadline_survives_cache_fallback() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../catalog");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("publication.json")).unwrap())
                .unwrap();
        let end = manifest["expires"].as_u64().unwrap();
        for platform in ["windows", "macos"] {
            let cache = tempfile::tempdir().unwrap();
            let missing = cache.path().join("missing");
            let version = patchhandler::publication::lookup(
                &folder,
                cache.path(),
                platform,
                "mozilla.firefox",
                end - 1,
            )
            .unwrap()
            .0
            .version;
            for source in [&folder, &missing] {
                let mut inventory = sample().inventory;
                inventory.instances[0].version = Some(version.clone());
                let (report, deadline) = patchhandler::report::check_with_expiry(
                    inventory,
                    source,
                    cache.path(),
                    platform,
                    end - 1,
                );
                assert_eq!(deadline, Some(end));
                assert_eq!(report.assessments[0].cached, source == &missing);
                let mut data = crate::model::Data {
                    badge: Badge::from_report(&report),
                    badge_window: deadline.map(|d| (end - 1, d)),
                    ..Default::default()
                };
                assert_eq!(data.badge, Badge::Current);
                assert_eq!(data.check_badge_time(end - 1), Some(1));
                assert_eq!(data.check_badge_time(end), None);
                assert_eq!(data.badge, Badge::Unknown);
            }
        }
    }

    #[test]
    fn incomplete_refresh_only_withholds_the_check() {
        assert_eq!(Badge::Current.incomplete_refresh(), Badge::Unknown);
        assert_eq!(Badge::Unknown.incomplete_refresh(), Badge::Unknown);
        for security in [true, false] {
            let badge = Badge::Attention { count: 3, security };
            assert_eq!(badge.incomplete_refresh(), badge);
        }
    }

    #[test]
    fn check_only_for_successful_comparison() {
        let mut r = sample();
        assert_eq!(Badge::from_report(&r), Badge::Current);
        r.assessments[0].coverage = "unknown";
        assert_eq!(
            Badge::from_report(&r),
            Badge::Partial {
                covered: 0,
                total: 1
            }
        );
        r.assessments[0].coverage = "partial";
        r.inventory.unreadable = 1;
        assert_eq!(Badge::from_report(&r), Badge::Unknown);
        r.inventory.unreadable = 0;
        r.assessments[0]
            .findings
            .push(finding("unverified", "critical"));
        assert_eq!(Badge::from_report(&r), Badge::Unknown);
        r.assessments[0].findings.clear();
        for status in [
            "blocked_affected",
            "update_excluded",
            "catalog_unavailable",
            "ahead_of_catalog",
            "policy_unavailable",
        ] {
            r.assessments[0].status = status;
            assert_eq!(Badge::from_report(&r), Badge::Unknown);
        }
        r.inventory.instances[0].id = None;
        assert_eq!(
            Badge::from_report(&r),
            Badge::Partial {
                covered: 0,
                total: 1
            }
        );
    }
    #[test]
    fn mixed_coverage_never_turns_green_or_hides_alerts() {
        let mut r = sample();
        let mut other = sample();
        other.inventory.instances[0].id = None;
        r.inventory.instances.append(&mut other.inventory.instances);
        r.assessments.append(&mut other.assessments);
        let badge = Badge::from_report(&r);
        assert_eq!(badge.label(), "Advisory data for 1 of 2 installations");
        assert_eq!(badge.pixels(), Badge::Unknown.pixels());
        assert_eq!(badge.incomplete_refresh(), Badge::Unknown);
        r.assessments[0].status = "newer_version_listed";
        assert_eq!(Badge::from_report(&r).tab(), 1);
        r.assessments[0].findings.push(finding("affected", "high"));
        assert_eq!(Badge::from_report(&r).tab(), 2);
    }
    #[test]
    fn distinct_count_and_priority() {
        let mut r = sample();
        r.assessments[0].status = "newer_version_listed";
        assert_eq!(
            Badge::from_report(&r),
            Badge::Attention {
                count: 1,
                security: false
            }
        );
        r.assessments[0]
            .findings
            .push(finding("affected", "moderate"));
        assert_eq!(Badge::from_report(&r).tab(), 2);
        let red = Badge::from_report(&r).pixels();
        assert_eq!(&red[4 * 485..4 * 485 + 3], &[201, 32, 48]);
        r.assessments[0].status = "update_excluded";
        r.assessments[0].findings.push(finding("affected", "high"));
        let expected = Badge::Attention {
            count: 1,
            security: true,
        };
        assert_eq!(Badge::from_report(&r), expected);
        r.assessments[0].findings.pop();
        r.assessments[0].findings[0].kev_added = Some("2026-01-01".into());
        assert_eq!(Badge::from_report(&r), expected);
        let mut another = sample();
        another.assessments[0].status = "newer_version_listed";
        r.assessments.append(&mut another.assessments);
        r.inventory
            .instances
            .append(&mut another.inventory.instances);
        assert_eq!(Badge::from_report(&r), expected);
        r.inventory.instances[1].id = Some("videolan.vlc");
        assert_eq!(Badge::from_report(&r), expected);
        let mut other = finding("affected", "low");
        other.cve = "second".into();
        r.assessments[1].findings.push(other);
        assert_eq!(
            Badge::from_report(&r),
            Badge::Attention {
                count: 2,
                security: true
            }
        );
    }
    #[test]
    fn artwork() {
        for state in [
            Badge::Current,
            Badge::Attention {
                count: 3,
                security: false,
            },
            Badge::Attention {
                count: 2,
                security: true,
            },
            Badge::Unknown,
            Badge::Attention {
                count: 10,
                security: false,
            },
        ] {
            let pixels = state.pixels();
            assert_eq!(pixels.len(), 4096);
            assert_eq!(pixels[3], 0);
            let rgb = |x: usize, y: usize| &pixels[4 * (32 * y + x)..4 * (32 * y + x) + 3];
            let fill = match state {
                Badge::Current => [12, 139, 85],
                Badge::Unknown => [81, 99, 121],
                Badge::Attention { security: true, .. } => [201, 32, 48],
                _ => [255, 194, 44],
            };
            for x in 4..28 {
                assert_eq!(rgb(x, 8), fill);
                assert_eq!(rgb(x, 28), fill);
            }
            assert_eq!(rgb(5, 4), [255; 3]);
            assert_eq!(rgb(26, 4), [0, 182, 157]);
            for (x, y) in [(8, 4), (0, 16), (31, 16), (16, 31)] {
                assert_eq!(rgb(x, y), [16, 39, 68]);
            }
            assert_eq!(pixels[4 * (16 * 32 + 16) + 3], 255);
        }
    }
}
