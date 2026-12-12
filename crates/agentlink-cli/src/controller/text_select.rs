//! Universal GUI text selection and right-click copy for the desktop controller.
//!
//! Why not rely on egui 0.31's built-in `LabelSelectionState`?
//! 1. Built-in `LabelSelectionState` only sees `egui::Label`; custom-painted
//!    `painter.galley` / `painter.text` (action cards, tabs, pills, toasts) and
//!    non-label widgets (buttons, headers, window titles, checkboxes, combos)
//!    cannot be selected at all.
//! 2. egui 0.31's `TextCursorState::pointer_interaction` checks
//!    `pointer.any_pressed()` instead of `primary_pressed()`, so right-clicking
//!    on a selected `Label` or `TextEdit` immediately collapses the selection.
//! 3. Neither `Label` nor `TextEdit` provides a right-click Copy context menu.
//!
//! This module solves all three cleanly:
//! - [`GlobalTextSelect`] inspects painted `epaint::Shape::Text` shapes across
//!   visible layers each frame (skipping `TextEdit`, Terminal canvas, live
//!   controllable Desktop image, tooltips, and open context menus), supports
//!   single- & multi-span mouse drag, double-click word, triple-click line,
//!   Shift+click extend, Ctrl+C copy, high-contrast selection highlights, and a
//!   right-click Copy menu.
//! - [`show_editable_text_edit`] and [`show_readonly_text_edit`] wrap
//!   `egui::TextEdit` to preserve selection on right-click and attach a native
//!   Cut / Copy / Paste / Select all (or Copy / Select all) context menu while
//!   strictly respecting masked password fields.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use eframe::egui::{
    self,
    emath::TSTransform,
    epaint::{self, text::cursor::Cursor, Shape},
    layers::ShapeIdx,
    text::{CCursor, CCursorRange, CursorRange},
    text_selection::visuals::paint_text_selection,
    Galley, Id, LayerId, Order, PointerButton, Pos2, Rect, Ui, Vec2,
};

use super::theme;

const GLOBAL_COPY_MENU_AREA_ID: &str = "agentlink-global-text-copy-menu";
const EGUI_CONTEXT_MENU_ID: &str = "__egui::context_menu";
const DRAG_THRESHOLD_PTS: f32 = 4.0;

// ---------------------------------------------------------------------------
// Per-frame registry in `ctx.data` so widgets (including `&self` helpers) can
// register TextEdit rects and pending refocus requests without threading `&mut`.
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct FrameRegistry {
    text_edit_rects: Vec<(LayerId, Rect)>,
    /// TextEdit ID -> last non-empty selection saved from the previous frame.
    saved_edit_ranges: HashMap<Id, CCursorRange>,
    /// TextEdit ID that should regain keyboard focus after a menu action
    /// (Paste / Select all / Copy / Cut).
    pending_refocus: Option<Id>,
    /// Menu action that requested focus on this frame (kept alive 1 extra pass
    /// so inline rename fields do not auto-commit on the click frame).
    refocus_grace_id: Option<Id>,
}

fn registry_id(ctx: &egui::Context) -> Id {
    Id::new(("agentlink-text-select-registry", ctx.viewport_id()))
}

fn with_registry<R>(ctx: &egui::Context, f: impl FnOnce(&mut FrameRegistry) -> R) -> R {
    let id = registry_id(ctx);
    ctx.data_mut(|d| {
        let reg = d.get_temp_mut_or_default::<FrameRegistry>(id);
        f(reg)
    })
}

fn register_text_edit_rect(ctx: &egui::Context, layer_id: LayerId, rect: Rect) {
    with_registry(ctx, |reg| reg.text_edit_rects.push((layer_id, rect)));
}

fn load_saved_range(ctx: &egui::Context, id: Id) -> Option<CCursorRange> {
    with_registry(ctx, |reg| reg.saved_edit_ranges.get(&id).copied())
}

#[inline]
fn ccursor_range_non_empty(r: CCursorRange) -> bool {
    r.primary != r.secondary
}

fn save_range(ctx: &egui::Context, id: Id, range: Option<CCursorRange>) {
    with_registry(ctx, |reg| match range {
        Some(r) if ccursor_range_non_empty(r) => {
            reg.saved_edit_ranges.insert(id, r);
        }
        _ => {
            reg.saved_edit_ranges.remove(&id);
        }
    });
}

fn set_pending_refocus(ctx: &egui::Context, id: Id) {
    with_registry(ctx, |reg| {
        reg.pending_refocus = Some(id);
        reg.refocus_grace_id = Some(id);
    });
}

fn take_pending_refocus(ctx: &egui::Context, id: Id) -> bool {
    with_registry(ctx, |reg| {
        if reg.pending_refocus == Some(id) {
            reg.pending_refocus = None;
            true
        } else {
            false
        }
    })
}

/// True when `id` just received a context-menu action (Paste / Select all / Copy / Cut)
/// and should not be treated as losing focus to commit/cancel an inline edit.
pub fn has_pending_refocus(ctx: &egui::Context, id: Id) -> bool {
    with_registry(ctx, |reg| {
        reg.pending_refocus == Some(id) || reg.refocus_grace_id == Some(id)
    })
}

// ---------------------------------------------------------------------------
// TextEdit wrappers with selection preservation on right-click & context menu
// ---------------------------------------------------------------------------

/// Show an editable `TextEdit` (`&mut String`) with selection-preserving
/// right-click Cut / Copy / Paste / Select all menu.
///
/// Masked password fields (`is_password == true`) never copy or cut text.
pub fn show_editable_text_edit(
    ui: &mut Ui,
    text: &mut String,
    is_password: bool,
    build: impl FnOnce(&mut String) -> egui::TextEdit<'_>,
) -> egui::text_edit::TextEditOutput {
    let ctx = ui.ctx().clone();
    let layer_id = ui.layer_id();
    let start_shape_idx = ctx.graphics(|g| g.get(layer_id).map(|l| l.next_idx().0).unwrap_or(0));
    let secondary_pressed =
        ui.input(|i| i.pointer.secondary_pressed() && !i.pointer.primary_pressed());

    let mut output = build(text).show(ui);
    let edit_id = output.response.id;
    register_text_edit_rect(&ctx, layer_id, output.response.rect);

    if take_pending_refocus(&ctx, edit_id) {
        ui.memory_mut(|m| m.request_focus(edit_id));
    }

    let prev_range = load_saved_range(&ctx, edit_id);
    if secondary_pressed && output.response.hovered() {
        restore_text_edit_selection_on_secondary_press(
            ui,
            layer_id,
            start_shape_idx,
            text.as_str(),
            prev_range,
            &mut output,
        );
    }

    let menu_open_before = output.response.context_menu_opened();
    let has_focus = output.response.has_focus();
    let current_range = if has_focus || menu_open_before || secondary_pressed {
        output
            .state
            .cursor
            .char_range()
            .filter(|&r| ccursor_range_non_empty(r))
    } else {
        None
    };
    if current_range.is_some() {
        save_range(&ctx, edit_id, current_range);
    } else if !menu_open_before && !secondary_pressed {
        save_range(&ctx, edit_id, None);
    }

    let effective_range = current_range.or_else(|| {
        if menu_open_before || output.response.secondary_clicked() {
            prev_range.filter(|&r| ccursor_range_non_empty(r))
        } else {
            None
        }
    });

    let mut menu_mutated = false;
    let mut response = output.response.clone();
    response.context_menu(|menu_ui| {
        style_context_menu_ui(menu_ui);
        let selected_text = if is_password {
            None
        } else {
            effective_range.and_then(|r| slice_by_ccursor_range(text.as_str(), r))
        };
        let has_sel = selected_text.as_ref().is_some_and(|s| !s.is_empty());

        if menu_item(menu_ui, "Cut", "Ctrl+X", has_sel && !is_password).clicked() {
            if let (Some(range), Some(sel)) = (effective_range, selected_text.clone()) {
                menu_ui.ctx().copy_text(sel);
                let new_idx = delete_ccursor_range(text, range);
                let collapsed = CCursorRange::one(CCursor::new(new_idx));
                output.state.cursor.set_char_range(Some(collapsed));
                output.state.clone().store(menu_ui.ctx(), edit_id);
                save_range(menu_ui.ctx(), edit_id, None);
                menu_ui.memory_mut(|m| m.request_focus(edit_id));
                set_pending_refocus(menu_ui.ctx(), edit_id);
                menu_mutated = true;
            }
            menu_ui.close_menu();
        }
        if menu_item(menu_ui, "Copy", "Ctrl+C", has_sel && !is_password).clicked() {
            if let Some(sel) = selected_text {
                menu_ui.ctx().copy_text(sel);
            }
            menu_ui.memory_mut(|m| m.request_focus(edit_id));
            set_pending_refocus(menu_ui.ctx(), edit_id);
            menu_ui.close_menu();
        }
        if menu_item(menu_ui, "Paste", "Ctrl+V", true).clicked() {
            menu_ui.memory_mut(|m| m.request_focus(edit_id));
            set_pending_refocus(menu_ui.ctx(), edit_id);
            menu_ui
                .ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            menu_ui.close_menu();
        }
        menu_ui.separator();
        if menu_item(menu_ui, "Select all", "Ctrl+A", !text.is_empty()).clicked() {
            let char_len = text.chars().count();
            let all = CCursorRange::two(CCursor::new(0), CCursor::new(char_len));
            output.state.cursor.set_char_range(Some(all));
            output.state.clone().store(menu_ui.ctx(), edit_id);
            save_range(menu_ui.ctx(), edit_id, Some(all));
            menu_ui.memory_mut(|m| m.request_focus(edit_id));
            set_pending_refocus(menu_ui.ctx(), edit_id);
            menu_ui.close_menu();
        }
    });
    if menu_mutated {
        response.mark_changed();
    }
    output.response = response;
    output
}

/// Show a read-only yet selectable `TextEdit` (`&str`) with selection-preserving
/// right-click Copy / Select all menu.
pub fn show_readonly_text_edit<'a>(
    ui: &mut Ui,
    text: &'a str,
    build: impl for<'b> FnOnce(&'b mut &'a str) -> egui::TextEdit<'b>,
) -> egui::text_edit::TextEditOutput {
    let ctx = ui.ctx().clone();
    let layer_id = ui.layer_id();
    let start_shape_idx = ctx.graphics(|g| g.get(layer_id).map(|l| l.next_idx().0).unwrap_or(0));
    let secondary_pressed =
        ui.input(|i| i.pointer.secondary_pressed() && !i.pointer.primary_pressed());

    let mut view = text;
    let mut output = build(&mut view).show(ui);
    let edit_id = output.response.id;
    register_text_edit_rect(&ctx, layer_id, output.response.rect);

    if take_pending_refocus(&ctx, edit_id) {
        ui.memory_mut(|m| m.request_focus(edit_id));
    }

    let prev_range = load_saved_range(&ctx, edit_id);
    if secondary_pressed && output.response.hovered() {
        restore_text_edit_selection_on_secondary_press(
            ui,
            layer_id,
            start_shape_idx,
            text,
            prev_range,
            &mut output,
        );
    }

    let menu_open_before = output.response.context_menu_opened();
    let has_focus = output.response.has_focus();
    let current_range = if has_focus || menu_open_before || secondary_pressed {
        output
            .state
            .cursor
            .char_range()
            .filter(|&r| ccursor_range_non_empty(r))
    } else {
        None
    };
    if current_range.is_some() {
        save_range(&ctx, edit_id, current_range);
    } else if !menu_open_before && !secondary_pressed {
        save_range(&ctx, edit_id, None);
    }

    let effective_range = current_range.or_else(|| {
        if menu_open_before || output.response.secondary_clicked() {
            prev_range.filter(|&r| ccursor_range_non_empty(r))
        } else {
            None
        }
    });

    output.response.context_menu(|menu_ui| {
        style_context_menu_ui(menu_ui);
        let selected_text = effective_range.and_then(|r| slice_by_ccursor_range(text, r));
        let has_sel = selected_text.as_ref().is_some_and(|s| !s.is_empty());

        if menu_item(menu_ui, "Copy", "Ctrl+C", has_sel).clicked() {
            if let Some(sel) = selected_text {
                menu_ui.ctx().copy_text(sel);
            }
            menu_ui.memory_mut(|m| m.request_focus(edit_id));
            set_pending_refocus(menu_ui.ctx(), edit_id);
            menu_ui.close_menu();
        }
        menu_ui.separator();
        if menu_item(menu_ui, "Select all", "Ctrl+A", !text.is_empty()).clicked() {
            let char_len = text.chars().count();
            let all = CCursorRange::two(CCursor::new(0), CCursor::new(char_len));
            output.state.cursor.set_char_range(Some(all));
            output.state.clone().store(menu_ui.ctx(), edit_id);
            save_range(menu_ui.ctx(), edit_id, Some(all));
            menu_ui.memory_mut(|m| m.request_focus(edit_id));
            set_pending_refocus(menu_ui.ctx(), edit_id);
            menu_ui.close_menu();
        }
    });

    output
}

fn restore_text_edit_selection_on_secondary_press(
    ui: &Ui,
    layer_id: LayerId,
    start_shape_idx: usize,
    text: &str,
    prev_range: Option<CCursorRange>,
    output: &mut egui::text_edit::TextEditOutput,
) {
    let Some(saved) = prev_range.filter(|&r| ccursor_range_non_empty(r)) else {
        return;
    };
    let char_len = text.chars().count();
    let clamped = CCursorRange::two(
        CCursor::new(saved.primary.index.min(char_len)),
        CCursor::new(saved.secondary.index.min(char_len)),
    );
    if !ccursor_range_non_empty(clamped) {
        return;
    }
    let edit_id = output.response.id;
    output.state.cursor.set_char_range(Some(clamped));
    output.state.clone().store(ui.ctx(), edit_id);
    ui.memory_mut(|m| m.request_focus(edit_id));

    let cur_range = CursorRange {
        primary: output.galley.from_ccursor(clamped.primary),
        secondary: output.galley.from_ccursor(clamped.secondary),
    };
    output.cursor_range = Some(cur_range);
    paint_selection_on_recent_text_shape(
        ui.ctx(),
        layer_id,
        start_shape_idx,
        &cur_range,
        ui.visuals(),
    );
    ui.ctx().request_repaint();
}

fn paint_selection_on_recent_text_shape(
    ctx: &egui::Context,
    layer_id: LayerId,
    start_shape_idx: usize,
    cursor_range: &CursorRange,
    visuals: &egui::Visuals,
) {
    ctx.graphics_mut(|layers| {
        let Some(list) = layers.get_mut(layer_id) else {
            return;
        };
        let total = list.next_idx().0;
        for idx in (start_shape_idx..total).rev() {
            let mut found = false;
            list.mutate_shape(ShapeIdx(idx), |clipped| {
                if let Shape::Text(ts) = &mut clipped.shape {
                    if !ts.galley.rows.is_empty() {
                        paint_text_selection(&mut ts.galley, visuals, cursor_range, None);
                        found = true;
                    }
                }
            });
            if found {
                break;
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Universal GUI text selection & right-click copy engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SpanKey {
    layer_id: LayerId,
    text_hash: u64,
    occurrence: usize,
}

#[derive(Clone, Debug)]
struct SpanEndpoint {
    key: SpanKey,
    ccursor: usize,
    last_pos: Pos2,
}

#[derive(Clone, Debug)]
struct ActiveSelection {
    layer_id: LayerId,
    anchor: SpanEndpoint,
    focus: SpanEndpoint,
    anchor_clip: Rect,
}

#[derive(Clone, Debug)]
struct PendingDrag {
    layer_id: LayerId,
    origin: Pos2,
    anchor_clip: Rect,
    /// Present if press started directly inside a `TextSpan`.
    anchor_span: Option<(SpanKey, usize)>,
}

#[derive(Clone, Debug)]
struct CopyMenuState {
    pos: Pos2,
    text: String,
    rect: Rect,
}

#[derive(Clone)]
struct TextSpan {
    layer_id: LayerId,
    shape_idx: ShapeIdx,
    nested_path: Vec<usize>,
    pos_in_layer: Pos2,
    global_from_layer: TSTransform,
    global_clip: Rect,
    visible_rect: Rect,
    galley: Arc<Galley>,
    key: SpanKey,
}

impl TextSpan {
    fn cursor_from_global(&self, global_pos: Pos2) -> Cursor {
        let layer_pos = self.global_from_layer.inverse() * global_pos;
        let galley_local = layer_pos - self.pos_in_layer;
        self.galley.cursor_from_pos(galley_local)
    }

    fn ccursor_len(&self) -> usize {
        self.galley.end().ccursor.index
    }
}

/// Global selection & right-click copy engine owned by `ControllerApp`.
pub struct GlobalTextSelect {
    selection: Option<ActiveSelection>,
    pending_drag: Option<PendingDrag>,
    is_dragging: bool,
    menu: Option<CopyMenuState>,
    /// Cached selected string from the most recent completed pass.
    cached_selected_text: String,
    /// Bounding box of the highlighted text from the most recent pass.
    cached_selection_bbox: Rect,

    // Per-frame exclusions (reset in `begin_frame`).
    terminal_rects: Vec<Rect>,
    remote_desktop_rects: Vec<Rect>,
    custom_context_menu_rects: Vec<Rect>,
    /// Drag widget IDs that should NOT cancel text selection when dragging
    /// across text painted on top of them (e.g. view-only desktop canvas).
    passive_drag_ids: Vec<Id>,
}

impl Default for GlobalTextSelect {
    fn default() -> Self {
        Self {
            selection: None,
            pending_drag: None,
            is_dragging: false,
            menu: None,
            cached_selected_text: String::new(),
            cached_selection_bbox: Rect::NOTHING,
            terminal_rects: Vec::new(),
            remote_desktop_rects: Vec::new(),
            custom_context_menu_rects: Vec::new(),
            passive_drag_ids: Vec::new(),
        }
    }
}

impl GlobalTextSelect {
    /// Reset per-frame exclusion lists before widgets render.
    pub fn begin_frame(&mut self, ctx: &egui::Context) {
        self.terminal_rects.clear();
        self.remote_desktop_rects.clear();
        self.custom_context_menu_rects.clear();
        self.passive_drag_ids.clear();
        with_registry(ctx, |reg| {
            reg.text_edit_rects.clear();
            // Clear grace id after one full frame without pending_refocus.
            if reg.pending_refocus.is_none() {
                reg.refocus_grace_id = None;
            }
        });
    }

    /// Exclude a Terminal emulator canvas rect (owned by `term.rs`).
    pub fn exclude_terminal(&mut self, rect: Rect) {
        if rect.width() > 0.0 && rect.height() > 0.0 {
            self.terminal_rects.push(rect);
        }
    }

    /// Exclude a live controllable remote desktop image rect (bare-image
    /// clicks/drags/right-clicks go to the remote machine).
    pub fn exclude_remote_desktop(&mut self, rect: Rect) {
        if rect.width() > 0.0 && rect.height() > 0.0 {
            self.remote_desktop_rects.push(rect);
        }
    }

    /// Exclude a rect whose right-click already opens a dedicated context menu
    /// (e.g. closable tabs or view-only desktop letterbox). Text inside can
    /// still be drag-selected unless also excluded elsewhere.
    pub fn exclude_custom_context_menu(&mut self, rect: Rect) {
        if rect.width() > 0.0 && rect.height() > 0.0 {
            self.custom_context_menu_rects.push(rect);
        }
    }

    /// Allow text selection drag over a background drag-sensing widget ID when
    /// the drag starts directly on text painted over it (e.g. view-only canvas).
    pub fn allow_text_drag_over_widget(&mut self, id: Id) {
        self.passive_drag_ids.push(id);
    }

    /// True if there is a non-empty global text selection active.
    pub fn has_selection(&self) -> bool {
        !self.cached_selected_text.is_empty()
    }

    /// Currently selected text (empty if none).
    pub fn selected_text(&self) -> &str {
        &self.cached_selected_text
    }

    /// True while the global Copy context menu is open.
    pub fn is_menu_open(&self) -> bool {
        self.menu.is_some()
    }

    /// If `rect` intersects the current selection, return the selected text.
    /// Useful for unified custom context menus (e.g. closable tabs).
    pub fn selected_text_in(&self, rect: Rect) -> Option<String> {
        if !self.cached_selected_text.is_empty()
            && self.cached_selection_bbox.is_positive()
            && self.cached_selection_bbox.intersects(rect)
        {
            Some(self.cached_selected_text.clone())
        } else {
            None
        }
    }

    /// Clear any active selection and close the Copy menu.
    pub fn clear(&mut self) {
        self.selection = None;
        self.pending_drag = None;
        self.is_dragging = false;
        self.menu = None;
        self.cached_selected_text.clear();
        self.cached_selection_bbox = Rect::NOTHING;
    }

    /// Run at the end of `ControllerApp::ui_frame(ctx)` after all widgets have
    /// painted their shapes.
    pub fn end_frame(&mut self, ctx: &egui::Context, block_copy_shortcut: bool) {
        let text_edit_rects = with_registry(ctx, |reg| reg.text_edit_rects.clone());
        let egui_ctx_menu_layer = open_egui_context_menu_layer(ctx);

        // If a built-in egui context menu opened (Terminal, Tab, Desktop, TextEdit),
        // close our global Copy menu so two menus never overlap.
        if egui_ctx_menu_layer.is_some() {
            self.menu = None;
        }

        // 1. Collect all visible selectable text spans across layers.
        let spans = self.collect_spans(ctx, &text_edit_rects, egui_ctx_menu_layer);

        // 2. Snapshot pointer & keyboard inputs for this pass.
        let (
            primary_pressed,
            primary_down,
            primary_released,
            primary_double_clicked,
            primary_triple_clicked,
            secondary_pressed,
            secondary_clicked,
            shift_held,
            escape_pressed,
            copy_event,
            interact_pos,
            hover_pos,
            latest_pos,
        ) = ctx.input(|i| {
            let p = &i.pointer;
            let has_copy = i
                .events
                .iter()
                .any(|e| matches!(e, egui::Event::Copy));
            (
                p.primary_pressed(),
                p.primary_down(),
                p.primary_released(),
                p.button_double_clicked(PointerButton::Primary),
                p.button_triple_clicked(PointerButton::Primary),
                p.secondary_pressed(),
                p.secondary_clicked(),
                i.modifiers.shift,
                i.key_pressed(egui::Key::Escape),
                has_copy,
                p.interact_pos(),
                p.hover_pos(),
                p.latest_pos(),
            )
        });
        let pointer_pos = interact_pos.or(latest_pos).or(hover_pos);

        // 3. Render our Copy context menu first if open, so clicks inside the
        //    menu are handled before click-outside logic runs.
        let mut menu_consumed_pointer = false;
        if self.menu.is_some() {
            if escape_pressed {
                self.menu = None;
            } else {
                let prev_rect = self.menu.as_ref().map(|m| m.rect).unwrap_or(Rect::NOTHING);
                let own_menu_layer = LayerId::new(Order::Foreground, Id::new(GLOBAL_COPY_MENU_AREA_ID));
                let clicked_inside_menu = pointer_pos.is_some_and(|p| {
                    (prev_rect.is_positive() && prev_rect.contains(p))
                        || ctx.layer_id_at(p) == Some(own_menu_layer)
                });
                if (primary_pressed || secondary_pressed) && !clicked_inside_menu {
                    self.menu = None;
                } else {
                    if clicked_inside_menu
                        && (primary_pressed || primary_released || secondary_pressed || secondary_clicked)
                    {
                        menu_consumed_pointer = true;
                    }
                    let menu_result = self.paint_copy_menu(ctx);
                    if menu_result.copied {
                        menu_consumed_pointer = true;
                        self.menu = None;
                    }
                }
            }
        }

        // Escape clears active selection too.
        if escape_pressed {
            self.selection = None;
            self.pending_drag = None;
            self.is_dragging = false;
        }

        // 4. Check if an egui drag-sensing widget owns this drag (Slider,
        //    Scrollbar, TextEdit, Terminal, movable Window, controllable Desktop).
        let active_egui_drag = ctx
            .dragged_id()
            .is_some_and(|id| !self.passive_drag_ids.contains(&id));
        if active_egui_drag {
            self.pending_drag = None;
            self.is_dragging = false;
        }

        // 5. Handle primary pointer selection gestures (unless consumed by our
        //    copy menu, an open egui context menu, or an excluded region).
        let pointer_in_open_egui_menu = egui_ctx_menu_layer.is_some_and(|menu_layer| {
            pointer_pos.is_some_and(|pos| ctx.layer_id_at(pos) == Some(menu_layer))
        });

        if !menu_consumed_pointer && !pointer_in_open_egui_menu && !active_egui_drag {
            if let Some(pos) = pointer_pos {
                let top_layer = ctx.layer_id_at(pos);
                let in_excluded_input = self.point_in_excluded_selection_area(
                    pos,
                    top_layer,
                    &text_edit_rects,
                    &spans,
                );

                // Triple-click: select entire line / span.
                if primary_triple_clicked && !in_excluded_input {
                    if let Some(span_idx) = find_span_at(&spans, pos, top_layer, 2.0) {
                        let span = &spans[span_idx];
                        let cursor = span.cursor_from_global(pos);
                        let (start, end) = select_line_at(span.galley.text(), cursor.ccursor.index);
                        let (start, end) = clamp_ccursor_pair(span, start, end);
                        self.selection = Some(ActiveSelection {
                            layer_id: span.layer_id,
                            anchor: SpanEndpoint {
                                key: span.key,
                                ccursor: start,
                                last_pos: pos,
                            },
                            focus: SpanEndpoint {
                                key: span.key,
                                ccursor: end,
                                last_pos: pos,
                            },
                            anchor_clip: span.global_clip,
                        });
                        self.pending_drag = None;
                        self.is_dragging = false;
                    }
                } else if primary_double_clicked && !in_excluded_input {
                    // Double-click: select word (skip if a closable tab owns double-click rename).
                    let in_custom_menu = self.point_in_custom_context_menu(pos, top_layer);
                    if !in_custom_menu {
                        if let Some(span_idx) = find_span_at(&spans, pos, top_layer, 2.0) {
                            let span = &spans[span_idx];
                            let cursor = span.cursor_from_global(pos);
                            let (start, end) =
                                select_word_at(span.galley.text(), cursor.ccursor.index);
                            let (start, end) = clamp_ccursor_pair(span, start, end);
                            self.selection = Some(ActiveSelection {
                                layer_id: span.layer_id,
                                anchor: SpanEndpoint {
                                    key: span.key,
                                    ccursor: start,
                                    last_pos: pos,
                                },
                                focus: SpanEndpoint {
                                    key: span.key,
                                    ccursor: end,
                                    last_pos: pos,
                                },
                                anchor_clip: span.global_clip,
                            });
                            self.pending_drag = None;
                            self.is_dragging = false;
                        }
                    }
                } else if primary_pressed {
                    if in_excluded_input {
                        self.selection = None;
                        self.pending_drag = None;
                        self.is_dragging = false;
                    } else if shift_held {
                        // Shift+click extends an existing selection on the same layer.
                        if let Some(sel) = &mut self.selection {
                            let target_layer = sel.layer_id;
                            if top_layer.is_none() || top_layer == Some(target_layer) {
                                if let Some((idx, ccursor)) = resolve_pointer_in_layer(
                                    &spans,
                                    target_layer,
                                    pos,
                                    sel.anchor_clip,
                                    sel.anchor.last_pos,
                                ) {
                                    sel.focus = SpanEndpoint {
                                        key: spans[idx].key,
                                        ccursor,
                                        last_pos: pos,
                                    };
                                }
                            }
                        }
                        self.pending_drag = None;
                        self.is_dragging = false;
                    } else {
                        // Plain primary press: clear previous selection and arm pending drag.
                        // Do NOT create a selection yet so single clicks on buttons/rows/cards
                        // stay completely unaffected.
                        self.selection = None;
                        self.is_dragging = false;
                        if let Some(span_idx) = find_span_at(&spans, pos, top_layer, 2.0) {
                            let span = &spans[span_idx];
                            let ccursor = span.cursor_from_global(pos).ccursor.index;
                            self.pending_drag = Some(PendingDrag {
                                layer_id: span.layer_id,
                                origin: pos,
                                anchor_clip: span.global_clip,
                                anchor_span: Some((span.key, ccursor)),
                            });
                        } else if let Some(layer) = top_layer {
                            // Starting a drag on whitespace near text (browser-like sweep).
                            if let Some(clip) = nearest_clip_in_layer(&spans, layer, pos) {
                                self.pending_drag = Some(PendingDrag {
                                    layer_id: layer,
                                    origin: pos,
                                    anchor_clip: clip,
                                    anchor_span: None,
                                });
                            } else {
                                self.pending_drag = None;
                            }
                        } else {
                            self.pending_drag = None;
                        }
                    }
                }

                // Active drag progression.
                if primary_down && !in_excluded_input {
                    if let Some(pending) = self.pending_drag.clone() {
                        if pos.distance(pending.origin) >= DRAG_THRESHOLD_PTS {
                            // Promote pending drag into an active text selection.
                            let anchor = if let Some((key, ccursor)) = pending.anchor_span {
                                Some(SpanEndpoint {
                                    key,
                                    ccursor,
                                    last_pos: pending.origin,
                                })
                            } else {
                                resolve_pointer_in_layer(
                                    &spans,
                                    pending.layer_id,
                                    pending.origin,
                                    pending.anchor_clip,
                                    pending.origin,
                                )
                                .map(|(idx, ccursor)| SpanEndpoint {
                                    key: spans[idx].key,
                                    ccursor,
                                    last_pos: pending.origin,
                                })
                            };
                            if let Some(anchor) = anchor {
                                let focus = resolve_pointer_in_layer(
                                    &spans,
                                    pending.layer_id,
                                    pos,
                                    pending.anchor_clip,
                                    anchor.last_pos,
                                )
                                .map(|(idx, ccursor)| SpanEndpoint {
                                    key: spans[idx].key,
                                    ccursor,
                                    last_pos: pos,
                                })
                                .unwrap_or_else(|| anchor.clone());
                                self.selection = Some(ActiveSelection {
                                    layer_id: pending.layer_id,
                                    anchor,
                                    focus,
                                    anchor_clip: pending.anchor_clip,
                                });
                                self.pending_drag = None;
                                self.is_dragging = true;
                            }
                        }
                    } else if self.is_dragging {
                        if let Some(sel) = &mut self.selection {
                            if let Some((idx, ccursor)) = resolve_pointer_in_layer(
                                &spans,
                                sel.layer_id,
                                pos,
                                sel.anchor_clip,
                                sel.anchor.last_pos,
                            ) {
                                sel.focus = SpanEndpoint {
                                    key: spans[idx].key,
                                    ccursor,
                                    last_pos: pos,
                                };
                            }
                        }
                    }
                }

                if primary_released || !primary_down {
                    self.pending_drag = None;
                    self.is_dragging = false;
                }
            } else if !primary_down {
                self.pending_drag = None;
                self.is_dragging = false;
            }
        } else if !primary_down {
            self.pending_drag = None;
            self.is_dragging = false;
        }

        // 6. Resolve current selection against this frame's spans (extract text & bbox).
        let mut resolved = self.resolve_selection(&spans);
        if resolved.is_none() && self.selection.is_some() && !self.is_dragging {
            // Selected spans vanished (e.g. switched tabs or closed modal).
            self.selection = None;
        }

        // 7. Handle right-click to open our Copy menu (NEVER collapses selection!).
        if !menu_consumed_pointer
            && secondary_clicked
            && egui_ctx_menu_layer.is_none()
        {
            if let Some(pos) = pointer_pos {
                let top_layer = ctx.layer_id_at(pos);
                let blocked_by_widget = self.point_blocked_for_global_menu(
                    pos,
                    top_layer,
                    &text_edit_rects,
                    &spans,
                );
                if !blocked_by_widget {
                    let current_text = resolved
                        .as_ref()
                        .map(|r| r.text.as_str())
                        .unwrap_or("");
                    let current_bbox = resolved
                        .as_ref()
                        .map(|r| r.bbox)
                        .unwrap_or(Rect::NOTHING);

                    let on_existing_sel = !current_text.is_empty()
                        && current_bbox.is_positive()
                        && current_bbox.expand(12.0).contains(pos);

                    let hit_span_idx = find_span_at(&spans, pos, top_layer, 3.0);

                    let menu_text = if on_existing_sel {
                        Some(current_text.to_string())
                    } else if let Some(span_idx) = hit_span_idx {
                        // Right-clicked directly on a text element without prior
                        // selection (or on a different element): select it so the
                        // user sees exactly what Copy will copy.
                        let span = &spans[span_idx];
                        let full = span.galley.text().to_string();
                        if !full.trim().is_empty() {
                            self.selection = Some(ActiveSelection {
                                layer_id: span.layer_id,
                                anchor: SpanEndpoint {
                                    key: span.key,
                                    ccursor: 0,
                                    last_pos: span.visible_rect.left_center(),
                                },
                                focus: SpanEndpoint {
                                    key: span.key,
                                    ccursor: span.ccursor_len(),
                                    last_pos: span.visible_rect.right_center(),
                                },
                                anchor_clip: span.global_clip,
                            });
                            resolved = self.resolve_selection(&spans);
                            Some(full)
                        } else {
                            None
                        }
                    } else if !current_text.is_empty() {
                        Some(current_text.to_string())
                    } else {
                        None
                    };

                    if let Some(text) = menu_text.filter(|t| !t.is_empty()) {
                        self.menu = Some(CopyMenuState {
                            pos,
                            text,
                            rect: Rect::NOTHING,
                        });
                        // Paint immediately on the secondary_clicked frame so there
                        // is zero frame delay.
                        let _ = self.paint_copy_menu(ctx);
                    }
                }
            }
        }

        // 8. Paint selection highlights directly onto the matched TextShape galleys.
        if let Some(ref res) = resolved {
            self.cached_selected_text = res.text.clone();
            self.cached_selection_bbox = res.bbox;
            self.paint_selection_highlights(ctx, &spans, &res.ranges);

            // Ctrl+C / Cmd+C copies the selected text when no TextEdit / focused
            // terminal selection / captured desktop owns the shortcut.
            if copy_event && !block_copy_shortcut && !ctx.wants_keyboard_input() && !res.text.is_empty() {
                ctx.copy_text(res.text.clone());
            }
        } else {
            self.cached_selected_text.clear();
            self.cached_selection_bbox = Rect::NOTHING;
        }

        // 9. Cursor icon feedback (I-beam while dragging, or hovering plain text).
        if self.is_dragging {
            ctx.set_cursor_icon(egui::CursorIcon::Text);
        } else if self.menu.is_none() && egui_ctx_menu_layer.is_none() {
            if let Some(pos) = hover_pos {
                let top_layer = ctx.layer_id_at(pos);
                let excluded = self.point_in_excluded_selection_area(
                    pos,
                    top_layer,
                    &text_edit_rects,
                    &spans,
                );
                if !excluded
                    && find_span_at(&spans, pos, top_layer, 1.0).is_some()
                    && ctx.output(|o| o.cursor_icon == egui::CursorIcon::Default)
                {
                    ctx.set_cursor_icon(egui::CursorIcon::Text);
                }
            }
        }
    }

    fn point_in_excluded_selection_area(
        &self,
        pos: Pos2,
        top_layer: Option<LayerId>,
        text_edit_rects: &[(LayerId, Rect)],
        spans: &[TextSpan],
    ) -> bool {
        let on_overlay_layer = top_layer.is_some_and(|l| l.order > Order::Background);
        if text_edit_rects
            .iter()
            .any(|(te_layer, r)| Some(*te_layer) == top_layer && r.contains(pos))
        {
            return true;
        }
        if !on_overlay_layer && self.terminal_rects.iter().any(|r| r.contains(pos)) {
            return true;
        }
        if !on_overlay_layer
            && self.remote_desktop_rects.iter().any(|r| r.contains(pos))
            && find_span_at(spans, pos, top_layer, 2.0).is_none()
        {
            return true;
        }
        false
    }

    fn point_in_custom_context_menu(&self, pos: Pos2, top_layer: Option<LayerId>) -> bool {
        let on_overlay_layer = top_layer.is_some_and(|l| l.order > Order::Background);
        !on_overlay_layer
            && self
                .custom_context_menu_rects
                .iter()
                .any(|r| r.contains(pos))
    }

    fn point_blocked_for_global_menu(
        &self,
        pos: Pos2,
        top_layer: Option<LayerId>,
        text_edit_rects: &[(LayerId, Rect)],
        spans: &[TextSpan],
    ) -> bool {
        let on_overlay_layer = top_layer.is_some_and(|l| l.order > Order::Background);
        if text_edit_rects
            .iter()
            .any(|(te_layer, r)| Some(*te_layer) == top_layer && r.contains(pos))
        {
            return true;
        }
        if !on_overlay_layer && self.terminal_rects.iter().any(|r| r.contains(pos)) {
            return true;
        }
        if !on_overlay_layer
            && self.remote_desktop_rects.iter().any(|r| r.contains(pos))
            && find_span_at(spans, pos, top_layer, 2.0).is_none()
        {
            return true;
        }
        if self.point_in_custom_context_menu(pos, top_layer) {
            return true;
        }
        false
    }

    fn collect_spans(
        &self,
        ctx: &egui::Context,
        text_edit_rects: &[(LayerId, Rect)],
        egui_ctx_menu_layer: Option<LayerId>,
    ) -> Vec<TextSpan> {
        let own_menu_id = Id::new(GLOBAL_COPY_MENU_AREA_ID);
        let mut layer_ids: Vec<LayerId> = ctx
            .memory(|mem| mem.areas().visible_layer_ids())
            .into_iter()
            .filter(|l| {
                matches!(l.order, Order::Background | Order::Middle | Order::Foreground)
                    && l.id != own_menu_id
                    && Some(*l) != egui_ctx_menu_layer
            })
            .collect();
        // Deterministic ordering across layers.
        layer_ids.sort_by_key(|l| (l.order, l.id.value()));

        let mut spans = Vec::new();
        for layer_id in layer_ids {
            let global_from_layer = ctx
                .layer_transform_to_global(layer_id)
                .unwrap_or_default();
            let mut layer_spans = Vec::new();
            let mut occurrence_counts: HashMap<u64, usize> = HashMap::new();

            ctx.graphics(|layers| {
                let Some(paint_list) = layers.get(layer_id) else {
                    return;
                };
                for (raw_idx, clipped) in paint_list.all_entries().enumerate() {
                    let mut nested = Vec::new();
                    collect_shape_text(
                        layer_id,
                        ShapeIdx(raw_idx),
                        &mut nested,
                        clipped.clip_rect,
                        &clipped.shape,
                        global_from_layer,
                        text_edit_rects,
                        &self.terminal_rects,
                        &mut occurrence_counts,
                        &mut layer_spans,
                    );
                }
            });

            normalize_rtl_row_runs(&mut layer_spans);
            spans.extend(layer_spans);
        }

        spans
    }

    fn resolve_selection(&self, spans: &[TextSpan]) -> Option<ResolvedSelection> {
        let sel = self.selection.as_ref()?;
        let anchor_idx = find_span_index_by_endpoint(spans, &sel.anchor)?;
        let focus_idx = find_span_index_by_endpoint(spans, &sel.focus)?;

        let mut ranges: Vec<(usize, CursorRange)> = Vec::new();
        let mut bbox = Rect::NOTHING;

        if anchor_idx == focus_idx {
            let span = &spans[anchor_idx];
            let len = span.ccursor_len();
            let a = sel.anchor.ccursor.min(len);
            let f = sel.focus.ccursor.min(len);
            if a == f {
                return None;
            }
            let cr = CursorRange {
                primary: span.galley.from_ccursor(CCursor::new(f)),
                secondary: span.galley.from_ccursor(CCursor::new(a)),
            };
            if cr.is_empty() {
                return None;
            }
            bbox = bbox.union(span.visible_rect);
            ranges.push((anchor_idx, cr));
        } else {
            let (start_idx, start_cc, end_idx, end_cc) = if anchor_idx < focus_idx {
                (anchor_idx, sel.anchor.ccursor, focus_idx, sel.focus.ccursor)
            } else {
                (focus_idx, sel.focus.ccursor, anchor_idx, sel.anchor.ccursor)
            };

            for (i, span) in spans.iter().enumerate().take(end_idx + 1).skip(start_idx) {
                if span.layer_id != sel.layer_id {
                    continue;
                }
                let len = span.ccursor_len();
                let (lo, hi) = if i == start_idx {
                    (start_cc.min(len), len)
                } else if i == end_idx {
                    (0, end_cc.min(len))
                } else {
                    (0, len)
                };
                if lo >= hi {
                    continue;
                }
                let cr = CursorRange::two(
                    span.galley.from_ccursor(CCursor::new(lo)),
                    span.galley.from_ccursor(CCursor::new(hi)),
                );
                if !cr.is_empty() {
                    bbox = bbox.union(span.visible_rect);
                    ranges.push((i, cr));
                }
            }
        }

        if ranges.is_empty() {
            return None;
        }

        let text = join_selected_ranges(spans, &ranges);
        if text.is_empty() {
            return None;
        }
        Some(ResolvedSelection { ranges, text, bbox })
    }

    fn paint_selection_highlights(
        &self,
        ctx: &egui::Context,
        spans: &[TextSpan],
        ranges: &[(usize, CursorRange)],
    ) {
        let mut visuals = ctx.style().visuals.clone();
        visuals.selection.bg_fill = theme::TERM_SELECTION_BG;

        ctx.graphics_mut(|layers| {
            for (span_idx, cursor_range) in ranges {
                let span = &spans[*span_idx];
                if let Some(list) = layers.get_mut(span.layer_id) {
                    list.mutate_shape(span.shape_idx, |clipped| {
                        mutate_nested_text_shape(
                            &mut clipped.shape,
                            &span.nested_path,
                            |text_shape| {
                                if !text_shape.galley.rows.is_empty() {
                                    paint_text_selection(
                                        &mut text_shape.galley,
                                        &visuals,
                                        cursor_range,
                                        None,
                                    );
                                }
                            },
                        );
                    });
                }
            }
        });
    }

    fn paint_copy_menu(&mut self, ctx: &egui::Context) -> CopyMenuResult {
        let Some(menu) = self.menu.as_mut() else {
            return CopyMenuResult { copied: false };
        };
        let screen = ctx.screen_rect();
        let est_w = 152.0_f32;
        let est_h = 40.0_f32;
        let clamped_pos = Pos2::new(
            menu.pos.x.min((screen.max.x - est_w - 6.0).max(screen.min.x + 4.0)),
            menu.pos.y.min((screen.max.y - est_h - 6.0).max(screen.min.y + 4.0)),
        );

        let mut copied = false;
        let text_to_copy = menu.text.clone();
        let area_resp = egui::Area::new(Id::new(GLOBAL_COPY_MENU_AREA_ID))
            .order(Order::Foreground)
            .fixed_pos(clamped_pos)
            .interactable(true)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(theme::BG_SURFACE)
                    .stroke(theme::stroke_border())
                    .shadow(theme::popup_shadow())
                    .inner_margin(egui::Margin::same(4))
                    .corner_radius(egui::CornerRadius::same(theme::RADIUS_CONTROL))
                    .show(ui, |ui| {
                        style_context_menu_ui(ui);
                        if menu_item(ui, "Copy", "Ctrl+C", !text_to_copy.is_empty()).clicked() {
                            ui.ctx().copy_text(text_to_copy.clone());
                            copied = true;
                        }
                    });
            });
        menu.rect = area_resp.response.rect;
        CopyMenuResult { copied }
    }
}

struct CopyMenuResult {
    copied: bool,
}

struct ResolvedSelection {
    ranges: Vec<(usize, CursorRange)>,
    text: String,
    bbox: Rect,
}

// ---------------------------------------------------------------------------
// Shared context-menu styling & helpers
// ---------------------------------------------------------------------------

fn style_context_menu_ui(ui: &mut Ui) {
    ui.set_min_width(144.0);
    ui.spacing_mut().item_spacing = Vec2::new(0.0, 2.0);
    ui.spacing_mut().button_padding = Vec2::new(theme::BTN_PAD_X, theme::SPACE_XS);
    ui.visuals_mut().window_fill = theme::BG_SURFACE;
    ui.visuals_mut().widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
    ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::NONE;
    ui.visuals_mut().widgets.hovered.weak_bg_fill = theme::BG_HOVER;
    ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::NONE;
    ui.visuals_mut().widgets.active.weak_bg_fill = theme::BG_HOVER;
    ui.visuals_mut().widgets.active.bg_stroke = egui::Stroke::NONE;
}

fn menu_item(ui: &mut Ui, label: &str, shortcut: &str, enabled: bool) -> egui::Response {
    let fg = if enabled {
        theme::TEXT_PRIMARY
    } else {
        theme::TEXT_FAINT
    };
    let mut btn = egui::Button::new(
        egui::RichText::new(label)
            .size(theme::SECONDARY_SIZE)
            .color(fg),
    )
    .fill(egui::Color32::TRANSPARENT)
    .stroke(egui::Stroke::NONE)
    .corner_radius(egui::CornerRadius::same(theme::RADIUS_CONTROL))
    .min_size(Vec2::new(ui.available_width().max(136.0), theme::BTN_TOOLBAR_H));
    if !shortcut.is_empty() {
        btn = btn.shortcut_text(
            egui::RichText::new(shortcut)
                .size(theme::BAR_SIZE)
                .color(theme::TEXT_FAINT),
        );
    }
    let resp = ui.add_enabled(enabled, btn);
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn open_egui_context_menu_layer(ctx: &egui::Context) -> Option<LayerId> {
    let bar_state = egui::menu::BarState::load(ctx, Id::new(EGUI_CONTEXT_MENU_ID));
    bar_state
        .as_ref()
        .map(|root| LayerId::new(Order::Foreground, root.id.with("__menu")))
}

// ---------------------------------------------------------------------------
// Shape traversal, reading order, word/line selection & text joining helpers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn collect_shape_text(
    layer_id: LayerId,
    shape_idx: ShapeIdx,
    nested_path: &mut Vec<usize>,
    clip_rect: Rect,
    shape: &Shape,
    global_from_layer: TSTransform,
    text_edit_rects: &[(LayerId, Rect)],
    terminal_rects: &[Rect],
    occurrence_counts: &mut HashMap<u64, usize>,
    out: &mut Vec<TextSpan>,
) {
    match shape {
        Shape::Text(ts) => {
            if ts.galley.text().is_empty() || ts.galley.rows.is_empty() || ts.angle.abs() > 1e-4 {
                return;
            }
            let local_rect = ts.galley.rect.translate(ts.pos.to_vec2());
            let global_rect = global_from_layer * local_rect;
            let global_clip = global_from_layer * clip_rect;
            let visible_rect = global_rect.intersect(global_clip);
            if visible_rect.width() <= 0.5 || visible_rect.height() <= 0.5 {
                return;
            }
            // Skip text owned by TextEdit (same layer) or Terminal emulator (Background).
            let center = visible_rect.center();
            if text_edit_rects
                .iter()
                .any(|(te_layer, r)| *te_layer == layer_id && r.contains(center))
            {
                return;
            }
            if layer_id.order == Order::Background
                && terminal_rects.iter().any(|r| r.contains(center))
            {
                return;
            }

            let text_hash = hash_str(ts.galley.text());
            let entry = occurrence_counts.entry(text_hash).or_insert(0);
            let occurrence = *entry;
            *entry += 1;

            out.push(TextSpan {
                layer_id,
                shape_idx,
                nested_path: nested_path.clone(),
                pos_in_layer: ts.pos,
                global_from_layer,
                global_clip,
                visible_rect,
                galley: Arc::clone(&ts.galley),
                key: SpanKey {
                    layer_id,
                    text_hash,
                    occurrence,
                },
            });
        }
        Shape::Vec(children) => {
            for (i, child) in children.iter().enumerate() {
                nested_path.push(i);
                collect_shape_text(
                    layer_id,
                    shape_idx,
                    nested_path,
                    clip_rect,
                    child,
                    global_from_layer,
                    text_edit_rects,
                    terminal_rects,
                    occurrence_counts,
                    out,
                );
                nested_path.pop();
            }
        }
        _ => {}
    }
}

fn mutate_nested_text_shape(
    shape: &mut Shape,
    path: &[usize],
    f: impl FnOnce(&mut epaint::TextShape),
) {
    match (shape, path) {
        (Shape::Text(ts), []) => f(ts),
        (Shape::Vec(children), [first, rest @ ..]) => {
            if let Some(child) = children.get_mut(*first) {
                mutate_nested_text_shape(child, rest, f);
            }
        }
        _ => {}
    }
}

/// Sort contiguous spans that share the same clip rect and horizontal line so
/// `Layout::right_to_left` rows still select cleanly left-to-right.
fn normalize_rtl_row_runs(spans: &mut [TextSpan]) {
    let mut start = 0;
    while start < spans.len() {
        let mut end = start + 1;
        while end < spans.len() && same_horizontal_row(&spans[start], &spans[end]) {
            end += 1;
        }
        if end - start > 1 {
            spans[start..end].sort_by(|a, b| {
                a.visible_rect
                    .left()
                    .total_cmp(&b.visible_rect.left())
                    .then_with(|| a.visible_rect.top().total_cmp(&b.visible_rect.top()))
            });
        }
        start = end;
    }
}

fn same_horizontal_row(a: &TextSpan, b: &TextSpan) -> bool {
    if !clips_close(a.global_clip, b.global_clip) {
        return false;
    }
    let cy_a = a.visible_rect.center().y;
    let cy_b = b.visible_rect.center().y;
    let max_h = a.visible_rect.height().min(b.visible_rect.height()).max(6.0);
    (cy_a - cy_b).abs() <= max_h * 0.55
}

fn clips_close(a: Rect, b: Rect) -> bool {
    (a.min.x - b.min.x).abs() <= 2.0
        && (a.max.x - b.max.x).abs() <= 2.0
        && (a.min.y - b.min.y).abs() <= 2.0
        && (a.max.y - b.max.y).abs() <= 2.0
}

fn find_span_at(
    spans: &[TextSpan],
    pos: Pos2,
    top_layer: Option<LayerId>,
    pad: f32,
) -> Option<usize> {
    // Prefer spans on the exact top layer at `pos` or non-interactable higher
    // order overlays painted above `top`. Walk in reverse paint order so the
    // topmost painted text wins when two spans overlap.
    for (idx, span) in spans.iter().enumerate().rev() {
        if let Some(top) = top_layer {
            if span.layer_id != top && span.layer_id.order <= top.order {
                continue;
            }
        }
        if span.visible_rect.expand(pad).contains(pos) {
            return Some(idx);
        }
    }
    None
}

fn nearest_clip_in_layer(spans: &[TextSpan], layer_id: LayerId, pos: Pos2) -> Option<Rect> {
    let mut best: Option<(f32, Rect)> = None;
    for span in spans {
        if span.layer_id != layer_id {
            continue;
        }
        if span.global_clip.contains(pos) {
            let d = distance_to_rect(span.visible_rect, pos);
            if best.map_or(true, |(bd, _)| d < bd) {
                best = Some((d, span.global_clip));
            }
        }
    }
    best.map(|(_, r)| r)
}

fn resolve_pointer_in_layer(
    spans: &[TextSpan],
    layer_id: LayerId,
    pos: Pos2,
    anchor_clip: Rect,
    anchor_pos: Pos2,
) -> Option<(usize, usize)> {
    // 1. Direct hit on a span in this layer.
    for (idx, span) in spans.iter().enumerate().rev() {
        if span.layer_id == layer_id && span.visible_rect.expand(2.0).contains(pos) {
            return Some((idx, span.cursor_from_global(pos).ccursor.index));
        }
    }

    // 2. Candidate spans in the same layer & horizontal column (prevents
    //    side-by-side rail/detail bleed when dragging vertically in whitespace).
    let mut candidates: Vec<usize> = spans
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.layer_id == layer_id
                && s.global_clip.x_range().intersects(anchor_clip.x_range())
        })
        .map(|(i, _)| i)
        .collect();
    if candidates.is_empty() {
        candidates = spans
            .iter()
            .enumerate()
            .filter(|(_, s)| s.layer_id == layer_id)
            .map(|(i, _)| i)
            .collect();
    }
    if candidates.is_empty() {
        return None;
    }

    // 3. Same visual row as `pos.y`?
    let mut same_row: Vec<usize> = candidates
        .iter()
        .copied()
        .filter(|&i| {
            let r = spans[i].visible_rect;
            pos.y >= r.top() - 4.0 && pos.y <= r.bottom() + 4.0
        })
        .collect();
    if !same_row.is_empty() {
        same_row.sort_by(|&a, &b| {
            spans[a]
                .visible_rect
                .left()
                .total_cmp(&spans[b].visible_rect.left())
        });
        // Find rightmost span starting at or left of `pos.x`.
        if let Some(&left_span) = same_row
            .iter()
            .rev()
            .find(|&&i| spans[i].visible_rect.left() <= pos.x)
        {
            let span = &spans[left_span];
            let cc = if pos.x >= span.visible_rect.right() {
                span.ccursor_len()
            } else {
                span.cursor_from_global(pos).ccursor.index
            };
            return Some((left_span, cc));
        }
        // Pointer is left of all spans on this row.
        return Some((same_row[0], 0));
    }

    // 4. Vertical gap: above all, below all, or between rows.
    let first = candidates[0];
    let last = *candidates.last().unwrap();
    let min_top = candidates
        .iter()
        .map(|&i| spans[i].visible_rect.top())
        .fold(f32::INFINITY, f32::min);
    let max_bottom = candidates
        .iter()
        .map(|&i| spans[i].visible_rect.bottom())
        .fold(f32::NEG_INFINITY, f32::max);

    if pos.y < min_top {
        return Some((first, 0));
    }
    if pos.y > max_bottom {
        return Some((last, spans[last].ccursor_len()));
    }

    if pos.y >= anchor_pos.y {
        // Dragging down: snap to end of last span above `pos.y`.
        if let Some(&above) = candidates
            .iter()
            .rev()
            .find(|&&i| spans[i].visible_rect.bottom() <= pos.y)
        {
            return Some((above, spans[above].ccursor_len()));
        }
    } else {
        // Dragging up: snap to start of first span below `pos.y`.
        if let Some(&below) = candidates
            .iter()
            .find(|&&i| spans[i].visible_rect.top() >= pos.y)
        {
            return Some((below, 0));
        }
    }

    // Final nearest-rect fallback.
    candidates
        .into_iter()
        .min_by(|&a, &b| {
            distance_to_rect(spans[a].visible_rect, pos)
                .total_cmp(&distance_to_rect(spans[b].visible_rect, pos))
        })
        .map(|i| (i, spans[i].cursor_from_global(pos).ccursor.index))
}

fn find_span_index_by_endpoint(spans: &[TextSpan], ep: &SpanEndpoint) -> Option<usize> {
    if let Some(pos) = spans.iter().position(|s| s.key == ep.key) {
        return Some(pos);
    }
    // Fallback if an earlier identical label scrolled out (shifting occurrence):
    // match same layer + text_hash closest to last known position.
    spans
        .iter()
        .enumerate()
        .filter(|(_, s)| s.key.layer_id == ep.key.layer_id && s.key.text_hash == ep.key.text_hash)
        .min_by(|(_, a), (_, b)| {
            distance_to_rect(a.visible_rect, ep.last_pos)
                .total_cmp(&distance_to_rect(b.visible_rect, ep.last_pos))
        })
        .map(|(i, _)| i)
}

fn distance_to_rect(r: Rect, p: Pos2) -> f32 {
    let dx = if p.x < r.min.x {
        r.min.x - p.x
    } else if p.x > r.max.x {
        p.x - r.max.x
    } else {
        0.0
    };
    let dy = if p.y < r.min.y {
        r.min.y - p.y
    } else if p.y > r.max.y {
        p.y - r.max.y
    } else {
        0.0
    };
    dx.hypot(dy)
}

fn hash_str(s: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}

fn clamp_ccursor_pair(span: &TextSpan, start: usize, end: usize) -> (usize, usize) {
    let len = span.ccursor_len();
    let s = start.min(len);
    let e = end.min(len);
    if s == e && len > 0 {
        (0, len)
    } else {
        (s, e)
    }
}

fn selected_text_from_galley(galley: &Galley, cursor_range: &CursorRange) -> String {
    let everything_selected = cursor_range.contains(&CursorRange::select_all(galley));
    if everything_selected {
        galley.text().to_owned()
    } else {
        cursor_range.slice_str(galley.text()).to_owned()
    }
}

fn join_selected_ranges(spans: &[TextSpan], ranges: &[(usize, CursorRange)]) -> String {
    let mut out = String::new();
    let mut prev_rect: Option<Rect> = None;

    for (span_idx, cursor_range) in ranges {
        let span = &spans[*span_idx];
        let piece = selected_text_from_galley(&span.galley, cursor_range);
        if piece.is_empty() {
            continue;
        }
        if let Some(prev) = prev_rect {
            if prev.bottom() <= span.visible_rect.top() + 2.0 {
                out.push('\n');
                let row_h = span
                    .galley
                    .rows
                    .first()
                    .map(|r| r.rect.height())
                    .unwrap_or_else(|| span.visible_rect.height());
                let vgap = span.visible_rect.top() - prev.bottom();
                if row_h > 0.0 && vgap > row_h * 0.65 {
                    out.push('\n');
                }
            } else {
                let ends_ws = out.chars().last().is_some_and(char::is_whitespace);
                let starts_ws_or_punct = piece
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_whitespace() || c.is_ascii_punctuation());
                if !ends_ws && !starts_ws_or_punct {
                    out.push(' ');
                }
            }
        }
        out.push_str(&piece);
        prev_rect = Some(span.visible_rect);
    }

    out
}

/// Slice `text` by a character-index `CCursorRange`.
pub fn slice_by_ccursor_range(text: &str, range: CCursorRange) -> Option<String> {
    let [min_c, max_c] = range.sorted();
    let start = min_c.index;
    let end = max_c.index;
    if start >= end {
        return None;
    }
    let slice: String = text.chars().skip(start).take(end - start).collect();
    if slice.is_empty() {
        None
    } else {
        Some(slice)
    }
}

/// Delete a character-index `CCursorRange` from `text` and return the resulting
/// collapsed char index.
pub fn delete_ccursor_range(text: &mut String, range: CCursorRange) -> usize {
    let [min_c, max_c] = range.sorted();
    let start = min_c.index;
    let end = max_c.index;
    if start >= end {
        return start;
    }
    let byte_start = char_to_byte_idx(text, start);
    let byte_end = char_to_byte_idx(text, end);
    text.replace_range(byte_start..byte_end, "");
    start
}

fn char_to_byte_idx(text: &str, char_idx: usize) -> usize {
    text.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Whitespace,
    Word,
    Cjk,
    Punct,
}

fn classify_char(c: char) -> CharClass {
    if c.is_whitespace() {
        CharClass::Whitespace
    } else if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
        CharClass::Word
    } else if is_cjk(c) {
        CharClass::Cjk
    } else if c.is_alphanumeric() {
        CharClass::Word
    } else {
        CharClass::Punct
    }
}

fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
    )
}

/// Unicode-friendly word selection bounds (in char indices).
pub fn select_word_at(text: &str, char_idx: usize) -> (usize, usize) {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return (0, 0);
    }
    let idx = char_idx.min(chars.len() - 1);
    let cls = classify_char(chars[idx]);
    let mut start = idx;
    while start > 0 && classify_char(chars[start - 1]) == cls {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && classify_char(chars[end]) == cls {
        end += 1;
    }
    (start, end)
}

/// Line selection bounds (in char indices) containing `char_idx`.
pub fn select_line_at(text: &str, char_idx: usize) -> (usize, usize) {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return (0, 0);
    }
    let idx = char_idx.min(chars.len() - 1);
    let mut start = idx;
    while start > 0 && chars[start - 1] != '\n' && chars[start - 1] != '\r' {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && chars[end] != '\n' && chars[end] != '\r' {
        end += 1;
    }
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_and_line_selection_handle_ascii_cjk_and_multiline() {
        let s = "Controller fingerprint: SHA256:abc_123\n第二行测试";
        assert_eq!(
            slice_str_range(s, select_word_at(s, 2)),
            "Controller"
        );
        assert_eq!(
            slice_str_range(s, select_word_at(s, 33)),
            "abc_123"
        );
        assert_eq!(
            slice_str_range(s, select_line_at(s, 5)),
            "Controller fingerprint: SHA256:abc_123"
        );
        let cjk_idx = s.chars().position(|c| c == '第').unwrap();
        assert_eq!(slice_str_range(s, select_word_at(s, cjk_idx + 1)), "第二行测试");
        assert_eq!(slice_str_range(s, select_line_at(s, cjk_idx + 1)), "第二行测试");
    }

    #[test]
    fn ccursor_slice_and_delete_preserve_utf8_boundaries() {
        let mut s = "你好world测试".to_string();
        let range = CCursorRange::two(CCursor::new(2), CCursor::new(7));
        assert_eq!(slice_by_ccursor_range(&s, range).as_deref(), Some("world"));
        let collapsed = delete_ccursor_range(&mut s, range);
        assert_eq!(collapsed, 2);
        assert_eq!(s, "你好测试");
    }

    fn slice_str_range(s: &str, (a, b): (usize, usize)) -> String {
        s.chars().skip(a).take(b.saturating_sub(a)).collect()
    }
}
