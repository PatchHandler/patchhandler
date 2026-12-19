use patchhandler::report::Report;
use std::collections::BTreeSet;
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Badge {
    #[default]
    Unknown,
    Current,
    Attention {
        apps: usize,
        urgent: bool,
        security: bool,
    },
}

impl Badge {
    pub fn from_report(report: &Report) -> Self {
        let mut ids = BTreeSet::new();
        let mut complete = report.inventory.unreadable == 0
            && report.inventory.instances.len() == report.assessments.len();
        let mut mapped = false;
        let mut urgent = false;
        let mut security = false;
        for (item, a) in report.inventory.instances.iter().zip(&report.assessments) {
            let Some(id) = item.id else { continue };
            mapped = true;
            complete &= a.status == "matches_catalog" && a.findings.is_empty();
            if a.status == "newer_version_listed" {
                ids.insert(id);
            }
            for f in a.findings.iter().filter(|f| f.status == "affected") {
                ids.insert(id);
                security = true;
                urgent |=
                    f.kev_added.is_some() || matches!(f.severity.as_str(), "high" | "critical");
            }
        }
        if !ids.is_empty() {
            Self::Attention {
                apps: ids.len(),
                urgent,
                security,
            }
        } else if complete && mapped {
            Self::Current
        } else {
            Self::Unknown
        }
    }
    pub fn label(self) -> String {
        match self {
            Self::Unknown => "Check incomplete".into(),
            Self::Current => "Mapped apps current".into(),
            Self::Attention {
                apps,
                urgent,
                security,
            } => {
                let kind = if urgent {
                    "High risk"
                } else if security {
                    "Security review"
                } else {
                    "Updates"
                };
                format!("{kind} · {apps} app{}", if apps == 1 { "" } else { "s" })
            }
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
            Self::Unknown => ([81, 99, 121], [255; 3]),
            Self::Attention { urgent: true, .. } => ([201, 32, 48], [255; 3]),
            _ => ([255, 194, 44], [25, 26, 31]),
        };
        let mut bytes = Vec::with_capacity(4096);
        for y in 0..32i32 {
            for x in 0..32i32 {
                let dx = (x * 2 - 31).abs().saturating_sub(17).max(0);
                let dy = (y * 2 - 31).abs().saturating_sub(17).max(0);
                let alpha = if dx * dx + dy * dy <= 196 { 255 } else { 0 };
                let ink = match self {
                    Self::Current => {
                        (5..=14).contains(&x) && (y - x - 10).abs() <= 3
                            || (12..=27).contains(&x) && (y + x - 35).abs() <= 3
                    }
                    _ => {
                        let n = match self {
                            Self::Attention { apps, .. } => apps.min(99),
                            _ => 0,
                        };
                        let (left, scale, digit) = if self == Self::Unknown {
                            (10, 4, 10)
                        } else if n < 10 {
                            (10, 4, n)
                        } else if x < 16 {
                            (2, 4, n / 10)
                        } else {
                            (18, 4, n % 10)
                        };
                        let col = x - left;
                        (0..3 * scale).contains(&col)
                            && (6..26).contains(&y)
                            && DIGITS[digit][((y - 6) / 4) as usize] & (4 >> (col / scale)) != 0
                    }
                };
                bytes.extend_from_slice(if ink { &fg } else { &bg });
                bytes.push(alpha);
            }
        }
        bytes
    }
}

pub struct Tray {
    icon: Option<TrayIcon>,
    demo: bool,
}
impl Tray {
    pub fn new(demo: bool) -> (Self, async_channel::Receiver<()>) {
        let (tx, rx) = async_channel::bounded(1);
        TrayIconEvent::set_event_handler(Some(move |event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                let _ = tx.try_send(());
            }
        }));
        (Self { icon: None, demo }, rx)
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
        self.icon = TrayIconBuilder::new()
            .with_icon(image)
            .with_tooltip(title)
            .build()
            .ok();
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
    fn check_only_for_successful_comparison() {
        let mut r = sample();
        assert_eq!(Badge::from_report(&r), Badge::Current);
        r.inventory.unreadable = 1;
        assert_eq!(Badge::from_report(&r), Badge::Unknown);
        r.inventory.unreadable = 0;
        r.assessments[0]
            .findings
            .push(finding("unverified", "critical"));
        assert_eq!(Badge::from_report(&r), Badge::Unknown);
        r.assessments[0].findings.clear();
        for status in [
            "update_excluded",
            "catalog_unavailable",
            "ahead_of_catalog",
            "policy_unavailable",
        ] {
            r.assessments[0].status = status;
            assert_eq!(Badge::from_report(&r), Badge::Unknown);
        }
        r.inventory.instances[0].id = None;
        assert_eq!(Badge::from_report(&r), Badge::Unknown);
    }
    #[test]
    fn distinct_count_and_priority() {
        let mut r = sample();
        r.assessments[0].status = "newer_version_listed";
        assert_eq!(
            Badge::from_report(&r),
            Badge::Attention {
                apps: 1,
                urgent: false,
                security: false
            }
        );
        r.assessments[0]
            .findings
            .push(finding("affected", "moderate"));
        assert_eq!(Badge::from_report(&r).tab(), 2);
        r.assessments[0].status = "update_excluded";
        r.assessments[0].findings.push(finding("affected", "high"));
        let expected = Badge::Attention {
            apps: 1,
            urgent: true,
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
        assert_eq!(
            Badge::from_report(&r),
            Badge::Attention {
                apps: 2,
                urgent: true,
                security: true
            }
        );
    }
    #[test]
    fn artwork() {
        for state in [
            Badge::Current,
            Badge::Attention {
                apps: 3,
                urgent: false,
                security: false,
            },
            Badge::Attention {
                apps: 2,
                urgent: true,
                security: true,
            },
            Badge::Unknown,
            Badge::Attention {
                apps: 10,
                urgent: false,
                security: false,
            },
        ] {
            let pixels = state.pixels();
            assert_eq!(pixels.len(), 4096);
            assert_eq!(pixels[3], 0);
            assert_eq!(pixels[4 * (16 * 32 + 16) + 3], 255);
        }
    }
}
