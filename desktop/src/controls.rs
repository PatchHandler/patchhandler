//! Keep Settings keyboard focus stable and reveal a newly focused control.
use gpui::{App, Bounds, ElementId, FocusHandle, Pixels, ScrollHandle, Window, px};
use std::{cell::Cell, collections::HashMap, rc::Rc};

#[derive(Clone)]
pub(crate) struct Control {
    pub focus: FocusHandle,
    was_focused: Rc<Cell<bool>>,
}
impl Control {
    pub fn reveal(&self, bounds: &[Bounds<Pixels>], scroll: &ScrollHandle, window: &mut Window) {
        let focused = self.focus.is_focused(window);
        if self.was_focused.replace(focused) || !focused {
            return;
        }
        let Some(bounds) = bounds.first() else {
            self.was_focused.set(false);
            return;
        };
        let viewport = scroll.bounds();
        if viewport.size.height <= px(0.) {
            self.was_focused.set(false);
            return;
        }
        // The child's bounds describe the label; include button padding and border.
        let bounds = bounds.dilate(px(10.));
        let mut offset = scroll.offset();
        let next = reveal_offset(
            offset.y,
            scroll.max_offset().y,
            viewport.top()..viewport.bottom(),
            bounds.top()..bounds.bottom(),
        );
        if next != offset.y {
            offset.y = next;
            scroll.set_offset(offset);
            // A refresh requested during prepaint is ignored; draw the updated offset next frame.
            window.on_next_frame(|window, _| window.refresh());
        }
    }
}

#[derive(Default)]
pub(crate) struct Registry(HashMap<ElementId, (Control, bool)>);
impl Registry {
    pub fn begin_frame(&mut self) {
        for (_, used) in self.0.values_mut() {
            *used = false;
        }
    }
    pub fn bind(&mut self, id: ElementId, cx: &mut App) -> Control {
        let (control, used) = self.0.entry(id).or_insert_with(|| {
            (
                Control {
                    focus: cx.focus_handle().tab_index(0).tab_stop(true),
                    was_focused: Default::default(),
                },
                false,
            )
        });
        *used = true;
        control.clone()
    }
    pub fn finish_frame(&mut self) {
        self.0.retain(|_, (_, used)| *used);
    }
}

fn reveal_offset(
    current: Pixels,
    max: Pixels,
    viewport: std::ops::Range<Pixels>,
    control: std::ops::Range<Pixels>,
) -> Pixels {
    let delta = if control.start < viewport.start
        || control.end - control.start > viewport.end - viewport.start
    {
        viewport.start - control.start
    } else if control.end > viewport.end {
        viewport.end - control.end
    } else {
        px(0.)
    };
    (current + delta).clamp(-max.max(px(0.)), px(0.))
}

#[test]
fn keyboard_reveal_keeps_visible_controls_and_clamps_edges() {
    let view = px(100.)..px(400.);
    let scroll = |current, max, top, bottom| {
        reveal_offset(px(current), px(max), view.clone(), px(top)..px(bottom))
    };
    assert_eq!(scroll(-50., 500., 120., 160.), px(-50.));
    assert_eq!(scroll(-50., 500., 60., 100.), px(-10.));
    assert_eq!(scroll(-50., 500., 420., 460.), px(-110.));
    assert_eq!(scroll(-50., 500., 0., 40.), px(0.));
    assert_eq!(scroll(-490., 500., 420., 460.), px(-500.));
    assert_eq!(scroll(-50., 500., 150., 700.), px(-100.));
    assert_eq!(scroll(0., 0., 420., 460.), px(0.));
}
