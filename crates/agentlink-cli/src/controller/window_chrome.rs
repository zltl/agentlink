//! VS Code / Windows Terminal–style frameless window chrome.
//!
//! Removes the native OS title bar on Windows and Linux (and uses a transparent
//! full-size content title bar with native traffic lights on macOS) so the tab
//! strip doubles as the window title bar. Keeps resize hit-testing and layout
//! geometry pure for headless unit tests.

use eframe::egui::{
    self, pos2, vec2, Color32, CornerRadius, CursorIcon, Pos2, Rect, Stroke, StrokeKind,
    ViewportCommand,
};
use eframe::egui::viewport::ResizeDirection;

use super::theme;

/// True on platforms where AgentLink paints its own Minimize / Maximize / Close
/// buttons (Windows and Linux). macOS keeps its native traffic lights in the
/// top-left corner via `fullsize_content_view`.
pub const fn uses_custom_window_controls() -> bool {
    !cfg!(target_os = "macos")
}

/// Horizontal inset reserved on the left side of the top bar for macOS native
/// traffic light buttons when windowed.
pub const fn macos_traffic_lights_pad(fullscreen: bool) -> f32 {
    if cfg!(target_os = "macos") && !fullscreen {
        76.0
    } else {
        0.0
    }
}

/// Total horizontal width reserved on the right side of the top bar for the
/// three custom caption buttons (`Minimize`, `Maximize/Restore`, `Close`).
pub const fn controls_total_width() -> f32 {
    if uses_custom_window_controls() {
        theme::WIN_CTRL_WIDTH * 3.0
    } else {
        0.0
    }
}

/// Configure the native viewport for a frameless / unified-titlebar window.
pub fn configure_viewport(viewport: egui::ViewportBuilder) -> egui::ViewportBuilder {
    #[cfg(target_os = "macos")]
    {
        viewport
            .with_fullsize_content_view(true)
            .with_titlebar_shown(false)
            .with_title_shown(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        viewport.with_decorations(false)
    }
}

/// Apply native platform polish to the frameless window (Windows 11 dark mode,
/// rounded corners, and subtle Obsidian border via DWM).
///
/// Returns `true` when the OS compositor paints its own rounded window border
/// (Windows 11 DWM), so callers can skip drawing a duplicate square 1px border.
pub fn apply_platform_window_style() -> bool {
    #[cfg(windows)]
    {
        apply_windows_dwm_style()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn apply_windows_dwm_style() -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWCP_ROUND, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DWMWA_WINDOW_CORNER_PREFERENCE,
    };
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, GetWindowLongW, GWL_STYLE, WS_CAPTION, WS_SIZEBOX,
    };

    struct FindCtx {
        hwnd: Option<HWND>,
    }

    unsafe extern "system" fn find_main_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
        let is_top_frame = (style & WS_CAPTION.0) != 0 && (style & WS_SIZEBOX.0) != 0;
        if is_top_frame {
            let ctx = unsafe { &mut *(lparam.0 as *mut FindCtx) };
            ctx.hwnd = Some(hwnd);
            return BOOL(0);
        }
        BOOL(1)
    }

    let mut ctx = FindCtx { hwnd: None };
    let tid = unsafe { GetCurrentThreadId() };
    let _ = unsafe {
        EnumThreadWindows(
            tid,
            Some(find_main_window),
            LPARAM(&mut ctx as *mut FindCtx as isize),
        )
    };
    let Some(hwnd) = ctx.hwnd else {
        return false;
    };

    let dark = BOOL(1);
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const BOOL as *const c_void,
            size_of::<BOOL>() as u32,
        )
    };

    let round = DWMWCP_ROUND;
    let rounded_ok = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &round as *const _ as *const c_void,
            size_of::<windows::Win32::Graphics::Dwm::DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        )
    }
    .is_ok();

    // Subtle dark Obsidian border matching theme::BORDER (Win32 COLORREF is 0x00BBGGRR).
    let border_colorref: u32 = 0x003a_2d28;
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &border_colorref as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        )
    };

    rounded_ok
}

/// Click sense that does NOT enter keyboard `Tab` focus order (caption buttons).
#[inline]
pub fn non_focusable_click() -> egui::Sense {
    egui::Sense::click().difference(egui::Sense::focusable_noninteractive())
}

/// Drag sense that does NOT enter keyboard `Tab` focus order (resize borders).
#[inline]
pub fn non_focusable_drag() -> egui::Sense {
    egui::Sense::drag().difference(egui::Sense::focusable_noninteractive())
}

/// Click+drag sense that does NOT enter keyboard `Tab` focus order (titlebar drag).
#[inline]
pub fn non_focusable_click_and_drag() -> egui::Sense {
    egui::Sense::click_and_drag().difference(egui::Sense::focusable_noninteractive())
}

/// User action triggered from the custom window caption buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowControlAction {
    Minimize,
    ToggleMaximize,
    Close,
}

/// User action triggered by dragging or double-clicking empty titlebar space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TitlebarDragAction {
    StartDrag,
    ToggleMaximize,
}

/// Screen rects of the three custom caption buttons for layout testing.
#[derive(Clone, Copy, Debug)]
pub struct WindowControlsRects {
    pub minimize: Rect,
    pub maximize: Rect,
    pub close: Rect,
}

/// Paint Windows / VS Code–style `[—] [□/❐] [×]` window caption buttons inside
/// a `Layout::right_to_left(Align::Center)` container flush against the right
/// edge of the top bar.
pub fn paint_window_controls(
    ui: &mut egui::Ui,
    is_maximized: bool,
    is_fullscreen: bool,
    hide_on_close: bool,
    window_focused: bool,
) -> (Option<WindowControlAction>, WindowControlsRects) {
    let mut action = None;
    let prev_spacing = ui.spacing().item_spacing;
    ui.spacing_mut().item_spacing = egui::Vec2::ZERO;

    let btn_size = vec2(theme::WIN_CTRL_WIDTH, theme::TAB_BAR_HEIGHT);
    let idle_fg = if window_focused {
        theme::TEXT_BODY
    } else {
        theme::TEXT_FAINT
    };

    // 1. Close button (farthest right in right-to-left layout).
    let (close_rect, close_resp) = ui.allocate_exact_size(btn_size, non_focusable_click());
    let close_active = close_resp.is_pointer_button_down_on();
    let close_hovered = close_resp.hovered();
    if close_active {
        ui.painter()
            .rect_filled(close_rect, CornerRadius::ZERO, theme::WIN_CLOSE_ACTIVE);
    } else if close_hovered {
        ui.painter()
            .rect_filled(close_rect, CornerRadius::ZERO, theme::WIN_CLOSE_HOVER);
    }
    let close_fg = if close_hovered || close_active {
        theme::TEXT_ON_ACCENT
    } else {
        idle_fg
    };
    paint_win_close_glyph(ui.painter(), close_rect, close_fg);
    let close_tip = if hide_on_close {
        "Hide to tray"
    } else {
        "Close"
    };
    if close_resp.on_hover_text(close_tip).clicked() {
        action = Some(WindowControlAction::Close);
    }

    // 2. Maximize / Restore button.
    let (max_rect, max_resp) = ui.allocate_exact_size(btn_size, non_focusable_click());
    let max_active = max_resp.is_pointer_button_down_on();
    let max_hovered = max_resp.hovered();
    if max_active {
        ui.painter()
            .rect_filled(max_rect, CornerRadius::ZERO, theme::BG_SURFACE);
    } else if max_hovered {
        ui.painter()
            .rect_filled(max_rect, CornerRadius::ZERO, theme::BG_HOVER);
    }
    let max_fg = if max_hovered || max_active {
        theme::TEXT_PRIMARY
    } else {
        idle_fg
    };
    if is_maximized || is_fullscreen {
        paint_win_restore_glyph(ui.painter(), max_rect, max_fg);
    } else {
        paint_win_maximize_glyph(ui.painter(), max_rect, max_fg);
    }
    let max_tip = if is_fullscreen {
        "Exit fullscreen"
    } else if is_maximized {
        "Restore"
    } else {
        "Maximize"
    };
    if max_resp.on_hover_text(max_tip).clicked() {
        action = Some(WindowControlAction::ToggleMaximize);
    }

    // 3. Minimize button.
    let (min_rect, min_resp) = ui.allocate_exact_size(btn_size, non_focusable_click());
    let min_active = min_resp.is_pointer_button_down_on();
    let min_hovered = min_resp.hovered();
    if min_active {
        ui.painter()
            .rect_filled(min_rect, CornerRadius::ZERO, theme::BG_SURFACE);
    } else if min_hovered {
        ui.painter()
            .rect_filled(min_rect, CornerRadius::ZERO, theme::BG_HOVER);
    }
    let min_fg = if min_hovered || min_active {
        theme::TEXT_PRIMARY
    } else {
        idle_fg
    };
    paint_win_minimize_glyph(ui.painter(), min_rect, min_fg);
    if min_resp.on_hover_text("Minimize").clicked() {
        action = Some(WindowControlAction::Minimize);
    }

    ui.spacing_mut().item_spacing = prev_spacing;

    (
        action,
        WindowControlsRects {
            minimize: min_rect,
            maximize: max_rect,
            close: close_rect,
        },
    )
}

/// Paint a subtle vertical divider separating app actions from window controls.
pub fn paint_controls_divider(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(1.0, 14.0), egui::Sense::hover());
    let x = rect.center().x;
    ui.painter().line_segment(
        [pos2(x, rect.top()), pos2(x, rect.bottom())],
        Stroke::new(1.0_f32, theme::BORDER_SUBTLE),
    );
}

/// Handle dragging and double-clicking on an empty titlebar rect.
pub fn interact_titlebar_drag(
    ui: &mut egui::Ui,
    rect: Rect,
    id_salt: impl std::hash::Hash,
    is_fullscreen: bool,
) -> Option<TitlebarDragAction> {
    if rect.width() <= 1.0 || rect.height() <= 1.0 {
        return None;
    }
    let resp = ui.interact(rect, ui.id().with(id_salt), non_focusable_click_and_drag());
    if resp.double_clicked() {
        return Some(TitlebarDragAction::ToggleMaximize);
    }
    if !is_fullscreen && resp.drag_started_by(egui::PointerButton::Primary) {
        return Some(TitlebarDragAction::StartDrag);
    }
    None
}

/// Execute a caption button action against the egui viewport.
///
/// Returns `true` when the action exited desktop fullscreen mode so the caller
/// can synchronize its `DesktopTab::fullscreen` flag.
pub fn apply_window_control_action(
    ctx: &egui::Context,
    action: WindowControlAction,
    is_maximized: bool,
    is_fullscreen: bool,
) -> bool {
    match action {
        WindowControlAction::Minimize => {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
            false
        }
        WindowControlAction::ToggleMaximize => {
            if is_fullscreen {
                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
                true
            } else {
                ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
                false
            }
        }
        WindowControlAction::Close => {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            false
        }
    }
}

/// Execute a titlebar drag/double-click action against the egui viewport.
///
/// Returns `true` when the action exited desktop fullscreen mode.
pub fn apply_titlebar_drag_action(
    ctx: &egui::Context,
    action: TitlebarDragAction,
    is_maximized: bool,
    is_fullscreen: bool,
) -> bool {
    match action {
        TitlebarDragAction::StartDrag => {
            if !is_fullscreen {
                ctx.send_viewport_cmd(ViewportCommand::StartDrag);
            }
            false
        }
        TitlebarDragAction::ToggleMaximize => {
            if is_fullscreen {
                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
                true
            } else {
                ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
                false
            }
        }
    }
}

/// Minimal frameless top bar used on pre-workspace screens (`Login`, `Restoring`)
/// so the window remains draggable and has Minimize / Maximize / Close controls.
pub fn paint_minimal_title_bar(
    ctx: &egui::Context,
    title: &str,
    hide_on_close: bool,
    window_focused: bool,
) -> Option<WindowControlsRects> {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    let left_pad = if cfg!(target_os = "macos") {
        macos_traffic_lights_pad(false) as i8
    } else {
        12
    };
    let mut win_action: Option<WindowControlAction> = None;
    let mut drag_action: Option<TitlebarDragAction> = None;
    let mut ctrl_rects: Option<WindowControlsRects> = None;

    egui::TopBottomPanel::top("auth_title_bar")
        .exact_height(theme::TAB_BAR_HEIGHT)
        .show_separator_line(false)
        .frame(
            egui::Frame::NONE
                .fill(theme::BG_PAGE)
                .inner_margin(egui::Margin {
                    left: left_pad,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(theme::medium_text(
                    title,
                    theme::BAR_SIZE,
                    if window_focused {
                        theme::TEXT_MUTED
                    } else {
                        theme::TEXT_FAINT
                    },
                ));

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if uses_custom_window_controls() {
                        let (act, rects) = paint_window_controls(
                            ui,
                            is_maximized,
                            false,
                            hide_on_close,
                            window_focused,
                        );
                        if act.is_some() {
                            win_action = act;
                        }
                        ctrl_rects = Some(rects);
                    }
                    let drag_rect = ui.available_rect_before_wrap();
                    if let Some(da) =
                        interact_titlebar_drag(ui, drag_rect, "auth-title-drag", false)
                    {
                        drag_action = Some(da);
                    }
                });
            });
        });

    if let Some(act) = win_action {
        apply_window_control_action(ctx, act, is_maximized, false);
    } else if let Some(da) = drag_action {
        apply_titlebar_drag_action(ctx, da, is_maximized, false);
    }
    ctrl_rects
}

/// Compute the 8 non-overlapping outer border & corner resize hit strips for a
/// windowed frameless viewport.
///
/// The `East` strip starts below `top_bar_height` and `NorthEast` stays compact
/// (`5×4` pt) so the top-right Close button body remains effortless to click.
pub fn resize_strips(screen: Rect, top_bar_height: f32) -> [(ResizeDirection, Rect); 8] {
    let l = screen.left();
    let r = screen.right();
    let t = screen.top();
    let b = screen.bottom();

    let edge = theme::WIN_RESIZE_BORDER;
    let top_edge = 4.0_f32;
    let nw_w = 8.0_f32;
    let ne_w = edge;
    let bot_corner = theme::WIN_RESIZE_CORNER;
    let east_top = (t + top_bar_height).min(b - bot_corner);

    [
        (
            ResizeDirection::NorthWest,
            Rect::from_min_max(pos2(l, t), pos2(l + nw_w, t + top_edge)),
        ),
        (
            ResizeDirection::North,
            Rect::from_min_max(pos2(l + nw_w, t), pos2(r - ne_w, t + top_edge)),
        ),
        (
            ResizeDirection::NorthEast,
            Rect::from_min_max(pos2(r - ne_w, t), pos2(r, t + top_edge)),
        ),
        (
            ResizeDirection::West,
            Rect::from_min_max(pos2(l, t + top_edge), pos2(l + edge, b - bot_corner)),
        ),
        (
            ResizeDirection::East,
            Rect::from_min_max(pos2(r - edge, east_top), pos2(r, b - bot_corner)),
        ),
        (
            ResizeDirection::SouthWest,
            Rect::from_min_max(pos2(l, b - bot_corner), pos2(l + bot_corner, b)),
        ),
        (
            ResizeDirection::South,
            Rect::from_min_max(pos2(l + bot_corner, b - edge), pos2(r - bot_corner, b)),
        ),
        (
            ResizeDirection::SouthEast,
            Rect::from_min_max(pos2(r - bot_corner, b - bot_corner), pos2(r, b)),
        ),
    ]
}

/// Pure hit-test query matching [`resize_strips`] (returns `None` when maximized
/// or fullscreen).
#[cfg_attr(not(test), allow(dead_code))]
pub fn resize_direction_at(
    screen: Rect,
    pos: Pos2,
    top_bar_height: f32,
    maximized_or_fullscreen: bool,
) -> Option<ResizeDirection> {
    if maximized_or_fullscreen || !screen.contains(pos) {
        return None;
    }
    for (dir, rect) in resize_strips(screen, top_bar_height) {
        if rect.width() > 0.5 && rect.height() > 0.5 && rect.contains(pos) {
            return Some(dir);
        }
    }
    None
}

/// Map a window resize direction to the matching OS cursor icon.
pub fn resize_cursor(dir: ResizeDirection) -> CursorIcon {
    match dir {
        ResizeDirection::North | ResizeDirection::South => CursorIcon::ResizeVertical,
        ResizeDirection::East | ResizeDirection::West => CursorIcon::ResizeHorizontal,
        ResizeDirection::NorthWest | ResizeDirection::SouthEast => CursorIcon::ResizeNwSe,
        ResizeDirection::NorthEast | ResizeDirection::SouthWest => CursorIcon::ResizeNeSw,
    }
}

/// Mount invisible 8-way edge/corner resize grips on frameless windowed frames
/// so the user can resize the window from any border just like a native frame.
pub fn paint_window_resize_handles(
    ctx: &egui::Context,
    is_maximized: bool,
    is_fullscreen: bool,
) {
    if !uses_custom_window_controls() || is_maximized || is_fullscreen {
        return;
    }
    let screen = ctx.screen_rect();
    if screen.width() < 64.0 || screen.height() < 64.0 {
        return;
    }
    for (idx, (dir, rect)) in resize_strips(screen, theme::TAB_BAR_HEIGHT)
        .into_iter()
        .enumerate()
    {
        if rect.width() <= 0.5 || rect.height() <= 0.5 {
            continue;
        }
        egui::Area::new(egui::Id::new(("win-resize-edge", idx)))
            .order(egui::Order::Middle)
            .fixed_pos(rect.min)
            .movable(false)
            .constrain(false)
            .interactable(true)
            .sense(egui::Sense::hover())
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::Vec2::ZERO;
                ui.spacing_mut().interact_size = egui::Vec2::ZERO;
                let (_, resp) = ui.allocate_exact_size(rect.size(), non_focusable_drag());
                if resp.hovered() || resp.dragged() {
                    ctx.set_cursor_icon(resize_cursor(dir));
                }
                if resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
                }
            });
    }
}

/// Paint a crisp 1px outer frame hairline when windowed on platforms without a
/// compositor-drawn border (Windows 10 and Linux).
pub fn paint_outer_frame_border(
    ctx: &egui::Context,
    is_maximized: bool,
    is_fullscreen: bool,
    dwm_styled: bool,
) {
    if !uses_custom_window_controls() || is_maximized || is_fullscreen || dwm_styled {
        return;
    }
    let screen = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Middle,
        egui::Id::new("frameless-outer-border"),
    ));
    painter.rect_stroke(
        screen,
        CornerRadius::ZERO,
        theme::stroke_border(),
        StrokeKind::Inside,
    );
}

// —— Windows 11 / VS Code–style crisp 1px vector window glyphs ———————————————

fn paint_win_minimize_glyph(painter: &egui::Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let half_w = 5.0_f32;
    let y = c.y.round() + 0.5;
    painter.line_segment(
        [pos2(c.x - half_w, y), pos2(c.x + half_w, y)],
        Stroke::new(1.1_f32, color),
    );
}

fn paint_win_maximize_glyph(painter: &egui::Painter, rect: Rect, color: Color32) {
    let box_rect = Rect::from_center_size(rect.center(), vec2(9.5, 9.5));
    painter.rect_stroke(
        box_rect,
        CornerRadius::same(1),
        Stroke::new(1.1_f32, color),
        StrokeKind::Inside,
    );
}

fn paint_win_restore_glyph(painter: &egui::Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let stroke = Stroke::new(1.1_f32, color);
    let front = Rect::from_center_size(pos2(c.x - 1.0, c.y + 1.0), vec2(8.0, 8.0));
    painter.rect_stroke(front, CornerRadius::same(1), stroke, StrokeKind::Inside);

    // Back overlapping window outline (+2pt right, -2pt up), clipped behind front.
    let offset = 2.0_f32;
    let bx_l = front.left() + offset;
    let bx_r = front.right() + offset;
    let by_t = front.top() - offset;
    let by_b = front.bottom() - offset;
    painter.line_segment([pos2(bx_l, front.top()), pos2(bx_l, by_t)], stroke);
    painter.line_segment([pos2(bx_l, by_t), pos2(bx_r, by_t)], stroke);
    painter.line_segment([pos2(bx_r, by_t), pos2(bx_r, by_b)], stroke);
    painter.line_segment([pos2(bx_r, by_b), pos2(front.right(), by_b)], stroke);
}

fn paint_win_close_glyph(painter: &egui::Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let half = 4.75_f32;
    let stroke = Stroke::new(1.15_f32, color);
    painter.line_segment(
        [pos2(c.x - half, c.y - half), pos2(c.x + half, c.y + half)],
        stroke,
    );
    painter.line_segment(
        [pos2(c.x + half, c.y - half), pos2(c.x - half, c.y + half)],
        stroke,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_strips_are_in_bounds_and_non_overlapping() {
        let screen = Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0));
        let strips = resize_strips(screen, theme::TAB_BAR_HEIGHT);
        for (i, (dir_a, a)) in strips.iter().enumerate() {
            assert!(
                a.width() > 0.0 && a.height() > 0.0,
                "{dir_a:?} strip empty: {a:?}"
            );
            assert!(
                a.left() >= screen.left()
                    && a.right() <= screen.right()
                    && a.top() >= screen.top()
                    && a.bottom() <= screen.bottom(),
                "{dir_a:?} strip out of bounds: {a:?}"
            );
            for (dir_b, b) in &strips[i + 1..] {
                let inter = a.intersect(*b);
                assert!(
                    inter.width() <= 0.01 || inter.height() <= 0.01,
                    "{dir_a:?} overlaps {dir_b:?}: {a:?} vs {b:?}"
                );
            }
        }
    }

    #[test]
    fn resize_hit_test_covers_all_eight_directions_and_clears_close_button_body() {
        let screen = Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 760.0));
        let h = theme::TAB_BAR_HEIGHT;
        assert_eq!(
            resize_direction_at(screen, pos2(2.0, 2.0), h, false),
            Some(ResizeDirection::NorthWest)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(500.0, 2.0), h, false),
            Some(ResizeDirection::North)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(1078.0, 2.0), h, false),
            Some(ResizeDirection::NorthEast)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(2.0, 300.0), h, false),
            Some(ResizeDirection::West)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(1078.0, 300.0), h, false),
            Some(ResizeDirection::East)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(4.0, 756.0), h, false),
            Some(ResizeDirection::SouthWest)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(500.0, 758.0), h, false),
            Some(ResizeDirection::South)
        );
        assert_eq!(
            resize_direction_at(screen, pos2(1076.0, 756.0), h, false),
            Some(ResizeDirection::SouthEast)
        );

        // Close button body (including its right edge below the 4px top strip)
        // must NOT be hijacked by East resize.
        assert_eq!(
            resize_direction_at(screen, pos2(1060.0, 18.0), h, false),
            None
        );
        assert_eq!(
            resize_direction_at(screen, pos2(1078.0, 18.0), h, false),
            None
        );

        // Interior points and maximized/fullscreen windows never trigger resize.
        assert_eq!(
            resize_direction_at(screen, pos2(540.0, 380.0), h, false),
            None
        );
        assert_eq!(
            resize_direction_at(screen, pos2(2.0, 2.0), h, true),
            None
        );
        assert_eq!(
            resize_direction_at(screen, pos2(1078.0, 300.0), h, true),
            None
        );
    }

    #[test]
    fn non_focusable_senses_never_enter_tab_focus_chain() {
        assert!(!non_focusable_click().is_focusable());
        assert!(non_focusable_click().senses_click());
        assert!(!non_focusable_drag().is_focusable());
        assert!(non_focusable_drag().senses_drag());
        assert!(!non_focusable_click_and_drag().is_focusable());
        assert!(non_focusable_click_and_drag().senses_click());
        assert!(non_focusable_click_and_drag().senses_drag());
    }
}
