//! Mosh-style speculative local echo & rollback engine for the desktop Controller.
//!
//! # Architecture (Speculative Overlay + Authoritative Reconciliation)
//!
//! Predictions live in a **separate overlay**, never mutating the authoritative
//! `alacritty_terminal` grid. Remote PTY bytes are always applied unchanged via
//! [`super::term::Emulator::feed`]; the overlay is then reconciled cell-by-cell
//! against the authoritative grid so confirmed characters seamlessly transition
//! to the real remote output (with real ANSI styling) while any divergence or
//! no-echo mode flip rolls back immediately.
//!
//! ## Safety & Rollback Guarantees
//!
//! - **Works across Unix, Windows ConPTY, and legacy nodes (`LocalEchoMode::Auto`)**:
//!   Predicts immediately from the first character on safe interactive prompts
//!   (bash/zsh/fish/sh, PowerShell, cmd.exe, REPLs) and canonical `ECHO` PTYs,
//!   while staying silent on password prompts, sensitive commands, and full-screen
//!   apps.
//! - **Hard no-echo block (`icanon && !echo`)**: When a Unix node reports
//!   canonical no-echo (`stty -echo`, `sudo`, `passwd`, `ssh`, `read -s`),
//!   speculative painting is unconditionally blocked and any pending overlay is
//!   rolled back immediately — across all modes including `Aggressive`.
//! - **Enter / Control Barriers & Sensitive Command Guard**: Sending `\r`, `\n`,
//!   `\t`, ESC, or control signals clears the overlay and raises an `input_seq`
//!   barrier until remote ACK (and post-Enter output). Submitting sensitive
//!   commands (`sudo`, `ssh`, `passwd`, `stty`, `read`, `Read-Host`, etc.) puts
//!   the next line into probe-only mode until remote echo is re-confirmed.
//! - **Secret & Colon-Prompt Protection**: Any line matching password/secret
//!   prompt patterns (English or CJK) — or ending with `:` / `：` on non-`ECHO`
//!   lines — never auto-predicts unconfirmed input.
//! - **Adaptive Rollback Muting**: If remote diverges or ACKs input without
//!   echoing within `POST_ACK_ROLLBACK_GRACE`, predictions roll back immediately
//!   and `Auto` mutes speculation in non-echoing primary-screen apps until the
//!   remote echoes verbatim again.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use agentlink_core::{PtyChunkMeta, PtyModeState};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Term, TermMode};
use serde::{Deserialize, Serialize};
use unicode_width::UnicodeWidthChar;

use super::term::TermHost;

/// Hard cap on pending prediction entries (DoS / runaway paste).
pub const MAX_PENDING: usize = 256;
/// Drop predictions the remote never acknowledged or matched (accommodates high-RTT WANs).
pub const PREDICTION_TTL: Duration = Duration::from_millis(3_000);
/// After the remote node ACKs writing `pred.seq` into the PTY, roll back if
/// the echoed glyph does not appear within this grace window.
pub const POST_ACK_ROLLBACK_GRACE: Duration = Duration::from_millis(220);
/// Maximum wait after Enter ACK before releasing the post-Enter output gate
/// (prevents getting stuck if a remote program produces no output on Enter).
pub const POST_ENTER_OUTPUT_GRACE: Duration = Duration::from_millis(180);
/// Underline unconfirmed predictions once RTT or age exceeds these thresholds
/// (Mosh visual cue that text is optimistic / pending confirmation).
pub const UNDERLINE_RTT_US: u64 = 60_000;
pub const UNDERLINE_AGE: Duration = Duration::from_millis(120);
/// Max length of the current-line command prefix retained for sensitive-command checks.
const MAX_TYPED_LINE_BUF: usize = 128;

/// User-configurable terminal local echo policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalEchoMode {
    /// Adaptive Mosh-style speculative local echo with rollback. Works on Unix,
    /// Windows ConPTY, and legacy nodes while blocking password prompts,
    /// `icanon && !echo`, sensitive commands, and full-screen apps.
    #[default]
    Auto,
    /// Disabled: always wait for remote PTY echo.
    Off,
    /// Predict even on unrecognized prompts without adaptive muting (still
    /// hard-blocks `icanon && !echo`, alt-screen, Enter barriers, and password prompts).
    Aggressive,
}

impl LocalEchoMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Off => "Off",
            Self::Aggressive => "Always",
        }
    }
}

/// One pending predicted glyph or speculative backspace at a grid point.
#[derive(Debug, Clone)]
pub struct Prediction {
    pub seq: u64,
    pub line: i32,
    pub col: usize,
    pub ch: char,
    pub cells: usize,
    pub created: Instant,
    pub acked_at: Option<Instant>,
    pub painted: bool,
    /// True when this entry represents a speculative Backspace blanking a
    /// previously typed cell on the current input line.
    pub is_erase: bool,
}

/// Snapshot rendered by `term.rs` on top of the authoritative alacritty grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayCell {
    pub row: usize,
    pub col: usize,
    pub ch: char,
    pub cells: usize,
    pub erase: bool,
    pub underlined: bool,
}

/// Remembers a recently backspaced in-flight glyph so its transient echo from
/// before the Backspace reached the remote does not falsely roll back a replacement.
#[derive(Debug, Clone, Copy)]
struct CancelledChar {
    bs_seq: u64,
    line: i32,
    col: usize,
    ch: char,
}

#[derive(Debug)]
pub struct SpeculativeEcho {
    pending: VecDeque<Prediction>,
    cursor_line: i32,
    cursor_col: usize,
    generation: u64,
    blocked: bool,
    policy: LocalEchoMode,
    /// Whether the remote node reports authoritative `termios` state.
    mode_supported: bool,
    /// Latest authoritative `termios` flags from the remote node.
    remote_mode: Option<PtyModeState>,
    /// Monotonic client input sequence counter.
    next_input_seq: u64,
    /// Highest `input_seq` acknowledged by the remote node.
    acked_input_seq: u64,
    /// Sequence barrier set on Enter / control keys; pauses painting until ACKed.
    barrier_seq: Option<u64>,
    /// After Enter, wait for post-Enter remote output (or a short grace after ACK)
    /// so type-ahead does not paint onto the previous command's line.
    awaiting_post_enter_output: bool,
    /// Line index where Enter was pressed, used to detect newline transitions.
    enter_origin_line: Option<i32>,
    /// Timestamp when Enter's `barrier_seq` was ACKed while still waiting for output.
    post_enter_ack_at: Option<Instant>,
    /// True after submitting a sensitive/no-echo command (`sudo`, `ssh`, `stty`,
    /// `passwd`, `read`, `Read-Host`, ...). Requires verbatim echo confirmation
    /// (or authoritative `echo: true`) before predicting again.
    cautious_after_enter: bool,
    /// True after a divergence or post-ACK silence rollback in `Auto` mode so
    /// non-echoing primary-screen apps stay quiet until remote echoes again.
    adaptive_muted: bool,
    /// Recently popped unconfirmed glyph waiting for its Backspace ACK.
    cancelled_char: Option<CancelledChar>,
    /// True once at least 1 printable char on the current line was echoed verbatim.
    epoch_confirmed: bool,
    /// True once at least 1 printable char in this session was echoed verbatim.
    session_echo_proven: bool,
    /// Cached check of whether the current prompt line looks like a safe interactive prompt.
    prompt_ready: bool,
    /// Cached check of whether the current line looks like a password/secret prompt.
    on_secret_prompt: bool,
    /// Grid anchor `(line, col)` where user editing began on the current line;
    /// speculative Backspace never crosses left of this column into the prompt.
    line_edit_anchor: Option<(i32, usize)>,
    /// Prefix of user-typed text on the current line for sensitive-command detection.
    typed_line_buf: String,
    /// Smoothed keystroke/write RTT in microseconds (0 until first ACK).
    rtt_us: u64,
    /// Number of rollbacks performed in this session (for diagnostics/tests).
    rollbacks: u64,
}

impl Default for SpeculativeEcho {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SpeculativeEcho {
    pub fn new(generation: u64) -> Self {
        Self {
            pending: VecDeque::new(),
            cursor_line: 0,
            cursor_col: 0,
            generation,
            blocked: false,
            policy: LocalEchoMode::Auto,
            mode_supported: false,
            remote_mode: None,
            next_input_seq: 0,
            acked_input_seq: 0,
            barrier_seq: None,
            awaiting_post_enter_output: false,
            enter_origin_line: None,
            post_enter_ack_at: None,
            cautious_after_enter: false,
            adaptive_muted: false,
            cancelled_char: None,
            epoch_confirmed: false,
            session_echo_proven: false,
            prompt_ready: false,
            on_secret_prompt: false,
            line_edit_anchor: None,
            typed_line_buf: String::new(),
            rtt_us: 0,
            rollbacks: 0,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn policy(&self) -> LocalEchoMode {
        self.policy
    }

    pub fn set_policy(&mut self, policy: LocalEchoMode) {
        if self.policy != policy {
            self.policy = policy;
            if policy == LocalEchoMode::Off {
                self.invalidate();
            } else if policy == LocalEchoMode::Aggressive {
                self.adaptive_muted = false;
            }
        }
    }

    pub fn reset(&mut self, generation: u64) {
        let policy = self.policy;
        *self = Self::new(generation);
        self.policy = policy;
    }

    pub fn clear_pending(&mut self) {
        self.pending.clear();
        self.cancelled_char = None;
    }

    pub fn invalidate(&mut self) {
        if self.pending.iter().any(|p| p.painted) {
            self.rollbacks = self.rollbacks.saturating_add(1);
        }
        self.pending.clear();
        self.cancelled_char = None;
    }

    pub fn clear(&mut self) {
        self.invalidate();
        self.epoch_confirmed = false;
        self.line_edit_anchor = None;
        self.typed_line_buf.clear();
    }

    pub fn mode_supported(&self) -> bool {
        self.mode_supported
    }

    pub fn remote_mode(&self) -> Option<PtyModeState> {
        self.remote_mode
    }

    pub fn rtt_us(&self) -> u64 {
        self.rtt_us
    }

    pub fn rtt_ms(&self) -> Option<u64> {
        if self.rtt_us > 0 {
            Some((self.rtt_us + 500) / 1000)
        } else {
            None
        }
    }

    pub fn rollback_count(&self) -> u64 {
        self.rollbacks
    }

    pub fn has_painted_overlay(&self) -> bool {
        self.painted_len() > 0
    }

    /// True when the next printable keystroke is authorized to paint immediately.
    pub fn echo_ready(&self) -> bool {
        if self.policy == LocalEchoMode::Off
            || self.blocked
            || self.barrier_seq.is_some()
            || self.awaiting_post_enter_output
            || self.is_hard_noecho()
            || self.on_secret_prompt
        {
            return false;
        }
        if self.is_canonical_echo() {
            return true;
        }
        match self.policy {
            LocalEchoMode::Off => false,
            LocalEchoMode::Auto => {
                if self.cautious_after_enter || self.adaptive_muted {
                    return self.epoch_confirmed;
                }
                self.epoch_confirmed || self.prompt_ready
            }
            LocalEchoMode::Aggressive => {
                if self.cautious_after_enter {
                    return self.epoch_confirmed;
                }
                true
            }
        }
    }

    fn is_canonical_echo(&self) -> bool {
        self.mode_supported && matches!(self.remote_mode, Some(PtyModeState { echo: true, .. }))
    }

    fn is_hard_noecho(&self) -> bool {
        matches!(
            self.remote_mode,
            Some(PtyModeState {
                echo: false,
                icanon: true
            })
        )
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn painted_len(&self) -> usize {
        if !self.allows_overlay_now() {
            return 0;
        }
        self.pending.iter().filter(|p| p.painted).count()
    }

    fn allows_overlay_now(&self) -> bool {
        !(self.policy == LocalEchoMode::Off
            || self.blocked
            || self.is_hard_noecho()
            || self.on_secret_prompt)
    }

    #[cfg(test)]
    pub(super) fn pending_front(&self) -> Option<&Prediction> {
        self.pending.front()
    }

    #[cfg(test)]
    pub(super) fn pending_front_mut(&mut self) -> Option<&mut Prediction> {
        self.pending.front_mut()
    }

    pub fn sync_cursor_from_term(&mut self, term: &Term<TermHost>) {
        if self.pending.is_empty() {
            let point = term.grid().cursor.point;
            self.cursor_line = point.line.0;
            self.cursor_col = point.column.0;
        }
    }

    fn refresh_prompt_state(&mut self, term: &Term<TermHost>) {
        let pt = term.grid().cursor.point;
        let line = pt.line.0;
        let remote_col = pt.column.0;
        let check_col = match self.line_edit_anchor {
            Some((aline, acol)) if aline == line => acol.min(remote_col),
            _ => remote_col,
        };
        let prefix_at_anchor = line_text_before(term, line, check_col);
        let prefix_at_cursor = if remote_col != check_col {
            line_text_before(term, line, remote_col)
        } else {
            prefix_at_anchor.clone()
        };
        self.on_secret_prompt = line_str_looks_like_secret_prompt(&prefix_at_anchor)
            || line_str_looks_like_secret_prompt(&prefix_at_cursor);
        self.prompt_ready = !self.on_secret_prompt
            && (line_str_looks_like_interactive_prompt(&prefix_at_anchor, self.session_echo_proven)
                || line_str_looks_like_interactive_prompt(
                    &prefix_at_cursor,
                    self.session_echo_proven,
                ));
    }

    pub fn modes_safe(term: &Term<TermHost>) -> bool {
        let mode = term.mode();
        !mode.contains(TermMode::ALT_SCREEN) && !mode.contains(TermMode::INSERT)
    }

    pub fn observe_modes(&mut self, term: &Term<TermHost>) {
        let safe = Self::modes_safe(term);
        if !safe {
            if !self.blocked {
                self.clear();
            }
            self.blocked = true;
        } else if self.blocked {
            self.blocked = false;
            self.clear();
        }
    }

    /// Apply authoritative mode / input-sequence ACK / RTT updates arriving from
    /// `PtyOpen`, `PtyInput` ACK, or piggybacked `Envelope::Chunk::pty_meta`.
    /// Returns `true` if visible overlay state changed (caller should repaint).
    pub fn apply_remote_meta(
        &mut self,
        mode_supported: bool,
        mode: Option<PtyModeState>,
        input_seq_ack: Option<u64>,
        rtt_us: u64,
    ) -> bool {
        let had_painted = self.painted_len() > 0;
        if mode_supported {
            self.mode_supported = true;
        }
        if rtt_us > 0 {
            self.rtt_us = if self.rtt_us == 0 {
                rtt_us
            } else {
                self.rtt_us - (self.rtt_us >> 2) + (rtt_us >> 2)
            };
        }
        if let Some(m) = mode {
            let prev = self.remote_mode;
            self.remote_mode = Some(m);
            if m.icanon && !m.echo {
                // Hard no-echo transition (`stty -echo`, `sudo`, `passwd`, `read -s`).
                self.clear();
            } else if m.echo {
                self.adaptive_muted = false;
                self.cautious_after_enter = false;
            } else if prev != Some(m) && !m.echo {
                // Mode transitioned into non-canonical raw editor: re-check epoch.
                self.epoch_confirmed = false;
            }
        }
        if let Some(ack) = input_seq_ack {
            if ack > self.acked_input_seq {
                self.acked_input_seq = ack;
                let now = Instant::now();
                if self.barrier_seq.is_some_and(|b| ack >= b) {
                    self.barrier_seq = None;
                    if self.awaiting_post_enter_output && self.post_enter_ack_at.is_none() {
                        self.post_enter_ack_at = Some(now);
                    }
                }
                if self.cancelled_char.is_some_and(|c| ack >= c.bs_seq) {
                    self.cancelled_char = None;
                }
                for pred in &mut self.pending {
                    if pred.seq <= ack && pred.acked_at.is_none() {
                        pred.acked_at = Some(now);
                    }
                }
            }
        }
        had_painted != (self.painted_len() > 0)
    }

    /// Convenience helper for applying `PtyChunkMeta` piggybacked on PTY output.
    pub fn apply_chunk_meta(&mut self, meta: PtyChunkMeta) -> bool {
        let mode_supported = meta.mode.is_some();
        self.apply_remote_meta(mode_supported, meta.mode, meta.input_seq_ack, 0)
    }

    /// UI-frame housekeeping (post-ACK rollback + TTL expiry + post-Enter grace).
    /// Returns `true` when visible overlay state changed and UI must repaint.
    pub fn tick(&mut self, term: &Term<TermHost>) -> bool {
        let before_painted = self.painted_len();
        let before_len = self.pending.len();
        let before_waiting = self.awaiting_post_enter_output;
        self.expire_stale();
        if self.pending.is_empty() && before_len > 0 {
            self.sync_cursor_from_term(term);
            self.refresh_prompt_state(term);
        }
        before_painted != self.painted_len()
            || before_len != self.pending.len()
            || before_waiting != self.awaiting_post_enter_output
    }

    /// Exact wait duration until the next rollback / underline / TTL deadline so
    /// egui schedules a single targeted repaint instead of polling continuously.
    pub fn next_tick_in(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut soonest: Option<Duration> = None;
        if let Some(front) = self.pending.front() {
            let ttl_rem = PREDICTION_TTL.saturating_sub(now.duration_since(front.created));
            let mut s = ttl_rem;
            if let Some(acked_at) = front.acked_at {
                let ack_rem = POST_ACK_ROLLBACK_GRACE.saturating_sub(now.duration_since(acked_at));
                s = s.min(ack_rem);
            }
            if front.painted && !front.is_erase && self.rtt_us < UNDERLINE_RTT_US {
                let age = now.duration_since(front.created);
                if age < UNDERLINE_AGE {
                    s = s.min(UNDERLINE_AGE - age);
                }
            }
            soonest = Some(s);
        }
        if self.awaiting_post_enter_output {
            if let Some(ack_at) = self.post_enter_ack_at {
                let rem = POST_ENTER_OUTPUT_GRACE.saturating_sub(now.duration_since(ack_at));
                soonest = Some(match soonest {
                    Some(cur) => cur.min(rem),
                    None => rem,
                });
            }
        }
        soonest.map(|d| d.max(Duration::from_millis(16)))
    }

    /// Record outbound bytes and assign a monotonic `input_seq` for rollback ACK.
    /// Returns `(assigned_seq, overlay_changed)`.
    pub fn note_outbound_seq(&mut self, term: &Term<TermHost>, bytes: &[u8]) -> (Option<u64>, bool) {
        if bytes.is_empty() {
            return (None, false);
        }
        self.next_input_seq = self.next_input_seq.saturating_add(1);
        let seq = self.next_input_seq;
        let changed = self.note_outbound_with_seq(term, bytes, seq);
        (Some(seq), changed)
    }

    /// Record outbound bytes for expect/prediction bookkeeping.
    /// Returns `true` only when visible overlay state changed.
    pub fn note_outbound(&mut self, term: &Term<TermHost>, bytes: &[u8]) -> bool {
        self.note_outbound_seq(term, bytes).1
    }

    fn note_outbound_with_seq(&mut self, term: &Term<TermHost>, bytes: &[u8], seq: u64) -> bool {
        let had_painted = self.painted_len() > 0;
        self.expire_stale();
        self.observe_modes(term);
        if self.blocked || !Self::modes_safe(term) || self.is_hard_noecho() {
            self.clear();
            self.barrier_seq = Some(seq);
            return had_painted;
        }

        // Control signals (`^C`, `^D`, `^Z`, `^\`) or Escape (arrows/function keys)
        // always clear pending predictions and raise a barrier.
        if bytes
            .iter()
            .any(|&b| matches!(b, 0x03 | 0x04 | 0x1a | 0x1c | 0x1b))
        {
            self.clear();
            self.barrier_seq = Some(seq);
            // Ctrl+C / Ctrl+D breaks out of non-echoing / sensitive subcommands.
            if bytes.iter().any(|&b| matches!(b, 0x03 | 0x04)) {
                self.awaiting_post_enter_output = false;
                self.enter_origin_line = None;
                self.post_enter_ack_at = None;
            }
            return had_painted;
        }

        // Enter / newline submits the current command line: inspect whether the
        // command might prompt for a secret or disable echo, then raise a barrier.
        if bytes.iter().any(|&b| matches!(b, b'\r' | b'\n')) {
            if let Ok(text) = std::str::from_utf8(bytes) {
                for ch in text.chars() {
                    if ch == '\r' || ch == '\n' {
                        break;
                    }
                    if ch == '\x08' || ch == '\x7f' {
                        self.typed_line_buf.pop();
                    } else if !ch.is_control() && self.typed_line_buf.len() < MAX_TYPED_LINE_BUF {
                        self.typed_line_buf.push(ch);
                    }
                }
            }
            let submitted = self.collect_submitted_command(term);
            if command_looks_sensitive(&submitted) {
                self.cautious_after_enter = true;
            }
            self.clear();
            self.barrier_seq = Some(seq);
            self.awaiting_post_enter_output = true;
            self.enter_origin_line = Some(term.grid().cursor.point.line.0);
            self.post_enter_ack_at = None;
            return had_painted;
        }

        // Tab triggers completion / rewrite — clear overlay and raise a barrier.
        if bytes.contains(&b'\t') {
            self.clear();
            self.barrier_seq = Some(seq);
            return had_painted;
        }

        // Large pastes or bracketed paste sequences are never predicted locally.
        if bytes.len() > 64 || bytes.windows(6).any(|w| w == b"\x1b[200~") {
            self.clear();
            self.barrier_seq = Some(seq);
            return had_painted;
        }

        let Ok(text) = std::str::from_utf8(bytes) else {
            self.clear();
            self.barrier_seq = Some(seq);
            return had_painted;
        };

        // Any control character other than Backspace (`\x08` / `\x7f`) resets and barriers.
        if text
            .chars()
            .any(|c| c.is_control() && c != '\x08' && c != '\x7f')
        {
            self.clear();
            self.barrier_seq = Some(seq);
            return had_painted;
        }

        self.sync_cursor_from_term(term);
        self.ensure_line_edit_anchor(term);
        self.refresh_prompt_state(term);

        let mut any_changed = false;
        let now = Instant::now();
        let cols = term.columns();
        let rows = term.screen_lines() as i32;
        let line_wrap = term.mode().contains(TermMode::LINE_WRAP);

        for ch in text.chars() {
            if ch == '\x08' || ch == '\x7f' {
                if self.apply_speculative_backspace(term, seq, now) {
                    any_changed = true;
                } else {
                    self.invalidate();
                    return had_painted || any_changed;
                }
                continue;
            }

            if !is_predictable_char(ch) {
                self.invalidate();
                return had_painted || any_changed;
            }
            let cells = cell_width(ch);
            if cells == 0 {
                self.invalidate();
                return had_painted || any_changed;
            }
            if self.pending.len() >= MAX_PENDING {
                self.invalidate();
                return had_painted || any_changed;
            }

            if self.cursor_col + cells > cols {
                if line_wrap && self.cursor_line + 1 < rows && cells <= cols {
                    self.cursor_line += 1;
                    self.cursor_col = 0;
                } else {
                    self.invalidate();
                    return had_painted || any_changed;
                }
            }

            let paint_this = self.echo_ready();
            self.pending.push_back(Prediction {
                seq,
                line: self.cursor_line,
                col: self.cursor_col,
                ch,
                cells,
                created: now,
                acked_at: None,
                painted: paint_this,
                is_erase: false,
            });
            self.cursor_col += cells;
            if self.typed_line_buf.len() < MAX_TYPED_LINE_BUF {
                self.typed_line_buf.push(ch);
            }
            if paint_this {
                any_changed = true;
            }
        }
        any_changed || (had_painted != (self.painted_len() > 0))
    }

    fn ensure_line_edit_anchor(&mut self, term: &Term<TermHost>) {
        if self
            .line_edit_anchor
            .is_some_and(|(aline, _)| aline == self.cursor_line)
        {
            return;
        }
        let remote_pt = term.grid().cursor.point;
        let default_col = if remote_pt.line.0 == self.cursor_line {
            let line_prefix = line_text_before(term, self.cursor_line, remote_pt.column.0);
            find_prompt_end_col(&line_prefix).unwrap_or(self.cursor_col)
        } else {
            self.cursor_col
        };
        self.line_edit_anchor = Some((self.cursor_line, default_col.min(self.cursor_col)));
    }

    /// Returns `true` if the backspace was handled (speculatively or cleanly),
    /// or `false` if the caller must invalidate the overlay.
    fn apply_speculative_backspace(
        &mut self,
        term: &Term<TermHost>,
        seq: u64,
        now: Instant,
    ) -> bool {
        if let Some(last) = self.pending.back() {
            if !last.is_erase {
                let popped = self.pending.pop_back().expect("checked back");
                self.cursor_line = popped.line;
                self.cursor_col = popped.col;
                self.typed_line_buf.pop();
                self.cancelled_char = Some(CancelledChar {
                    bs_seq: seq,
                    line: popped.line,
                    col: popped.col,
                    ch: popped.ch,
                });
                return true;
            }
        }
        // Speculative erase of already-confirmed user input on the current line.
        self.sync_cursor_from_term(term);
        self.ensure_line_edit_anchor(term);
        self.refresh_prompt_state(term);
        let anchor_ok = self.line_edit_anchor.is_some_and(|(aline, acol)| {
            aline == self.cursor_line && self.cursor_col > acol
        });
        if self.echo_ready() && anchor_ok && self.pending.len() < MAX_PENDING {
            let (target_col, erase_cells) =
                prev_cell_before(term, self.cursor_line, self.cursor_col);
            if let Some((_, acol)) = self.line_edit_anchor {
                if target_col >= acol && erase_cells > 0 {
                    self.cursor_col = target_col;
                    self.typed_line_buf.pop();
                    self.pending.push_back(Prediction {
                        seq,
                        line: self.cursor_line,
                        col: target_col,
                        ch: ' ',
                        cells: erase_cells,
                        created: now,
                        acked_at: None,
                        painted: true,
                        is_erase: true,
                    });
                    return true;
                }
            }
        }
        false
    }

    fn collect_submitted_command(&self, term: &Term<TermHost>) -> String {
        let pt = term.grid().cursor.point;
        let line = pt.line.0;
        let col = pt.column.0;
        let line_prefix = line_text_before(term, line, col);
        let mut grid_cmd = if let Some((aline, acol)) = self.line_edit_anchor {
            if aline == line && acol <= col {
                line_text_slice(term, line, acol, col)
            } else {
                String::new()
            }
        } else if let Some(pcol) = find_prompt_end_col(&line_prefix) {
            line_text_slice(term, line, pcol, col)
        } else {
            line_prefix
        };
        for pred in &self.pending {
            if !pred.is_erase && pred.line == line && pred.col >= col {
                grid_cmd.push(pred.ch);
            }
        }
        let trimmed_grid = grid_cmd.trim();
        let trimmed_typed = self.typed_line_buf.trim();
        if trimmed_grid.len() >= trimmed_typed.len() {
            trimmed_grid.to_string()
        } else {
            trimmed_typed.to_string()
        }
    }

    /// Reconcile pending predictions against the remote-authoritative grid.
    ///
    /// - Matching cells pop cleanly (revealing real remote output) and confirm
    ///   the current line epoch (never promoting unpainted tail entries).
    /// - Spaces (`' '`) reconcile once the remote cursor advances past them.
    /// - Autosuggestions / ghost text ahead of the remote cursor do not trigger
    ///   spurious rollbacks or false confirmations.
    /// - Divergent cells after the cursor advances roll back immediately.
    pub fn reconcile(&mut self, term: &Term<TermHost>, remote_drove: bool) {
        self.observe_modes(term);
        if self.blocked || self.is_hard_noecho() {
            self.clear();
            return;
        }

        let cursor_point = term.grid().cursor.point;
        let now_cursor = (cursor_point.line.0, cursor_point.column.0);

        if remote_drove && self.awaiting_post_enter_output {
            let moved_line = self.enter_origin_line.is_some_and(|l| now_cursor.0 != l);
            if self.barrier_seq.is_none() || moved_line {
                self.awaiting_post_enter_output = false;
                self.enter_origin_line = None;
                self.post_enter_ack_at = None;
            }
        }

        if self.pending.is_empty() {
            if remote_drove
                && (now_cursor.0 != self.cursor_line || now_cursor.1 != self.cursor_col)
            {
                self.epoch_confirmed = false;
                if now_cursor.0 != self.cursor_line
                    || self
                        .line_edit_anchor
                        .is_some_and(|(_, acol)| now_cursor.1 < acol)
                {
                    self.line_edit_anchor = None;
                    self.typed_line_buf.clear();
                }
            }
            self.sync_cursor_from_term(term);
            self.refresh_prompt_state(term);
            return;
        }

        self.expire_stale();
        if self.pending.is_empty() {
            self.sync_cursor_from_term(term);
            self.refresh_prompt_state(term);
            return;
        }

        let cols = term.columns();

        while let Some(front) = self.pending.front() {
            let Some((ch, _wide)) = cell_at(term, front.line, front.col) else {
                self.invalidate();
                self.epoch_confirmed = false;
                self.sync_cursor_from_term(term);
                self.refresh_prompt_state(term);
                return;
            };

            if front.is_erase {
                let cursor_rewound = now_cursor.0 == front.line && now_cursor.1 <= front.col;
                if cursor_rewound && (ch == ' ' || ch == '\0') {
                    self.pending.pop_front();
                    continue;
                }
                // Handle coalesced Backspace + replacement character arriving in one chunk.
                if let Some(next) = self.pending.get(1) {
                    if !next.is_erase && next.line == front.line && next.col == front.col {
                        let next_matches = if next.ch == ' ' {
                            ch == ' ' || ch == '\0'
                        } else {
                            ch == next.ch
                        };
                        let next_past = cursor_past(
                            now_cursor,
                            next.line,
                            next.col,
                            next.cells,
                            cols,
                            next.ch != ' ' && next_matches,
                        );
                        if next_past && next_matches {
                            self.pending.pop_front();
                            continue;
                        }
                    }
                }
                // Still waiting for remote backspace echo if cursor hasn't rewound yet.
                if now_cursor.0 == front.line && now_cursor.1 >= front.col + front.cells {
                    break;
                }
                self.invalidate();
                self.epoch_confirmed = false;
                self.sync_cursor_from_term(term);
                self.refresh_prompt_state(term);
                return;
            }

            let is_space = front.ch == ' ';
            let cell_matches = if is_space {
                ch == ' ' || ch == '\0'
            } else {
                ch == front.ch
            };
            let past = cursor_past(
                now_cursor,
                front.line,
                front.col,
                front.cells,
                cols,
                !is_space && cell_matches,
            );

            if past {
                if cell_matches {
                    self.pending.pop_front();
                    // Confirmed verbatim echo on the current line establishes the epoch
                    // for future keystrokes (never promoting existing unpainted tail).
                    if self.barrier_seq.is_none() && !self.is_hard_noecho() {
                        self.epoch_confirmed = true;
                        self.session_echo_proven = true;
                        self.adaptive_muted = false;
                        self.cautious_after_enter = false;
                    }
                    continue;
                }
                // Transient echo of a character we locally backspaced before remote ACKed BS.
                if self.is_cancelled_transient(front.line, front.col, ch) {
                    break;
                }
                // Authoritative mismatch: remote wrote something different — immediate rollback!
                self.rollback_on_divergence();
                self.sync_cursor_from_term(term);
                self.refresh_prompt_state(term);
                return;
            }

            // Remote cursor has not yet advanced past `front`.
            // Allow pending-wrap right-edge cursor waiting to wrap onto `(front.line, 0)`.
            let waiting_to_wrap = front.col == 0
                && front.line == now_cursor.0 + 1
                && now_cursor.1 + 2 >= cols;
            if !waiting_to_wrap
                && (now_cursor.0 < front.line
                    || (now_cursor.0 == front.line && now_cursor.1 < front.col))
            {
                self.invalidate();
                self.epoch_confirmed = false;
                self.sync_cursor_from_term(term);
                self.refresh_prompt_state(term);
                return;
            }

            // Cursor is right at `front`'s cell: still waiting for remote echo
            // (cell may be blank or contain ghost autosuggestion / mid-line text).
            break;
        }

        if self.pending.is_empty() {
            self.sync_cursor_from_term(term);
            self.refresh_prompt_state(term);
        }
    }

    fn is_cancelled_transient(&self, line: i32, col: usize, ch: char) -> bool {
        self.cancelled_char.is_some_and(|c| {
            self.acked_input_seq < c.bs_seq && c.line == line && c.col == col && c.ch == ch
        })
    }

    fn rollback_on_divergence(&mut self) {
        let had_painted = self.pending.iter().any(|p| p.painted);
        self.invalidate();
        self.epoch_confirmed = false;
        if had_painted && self.policy == LocalEchoMode::Auto && !self.is_canonical_echo() {
            self.adaptive_muted = true;
        }
    }

    fn expire_stale(&mut self) {
        let now = Instant::now();
        if self.awaiting_post_enter_output {
            if let Some(ack_at) = self.post_enter_ack_at {
                if now.duration_since(ack_at) >= POST_ENTER_OUTPUT_GRACE {
                    self.awaiting_post_enter_output = false;
                    self.enter_origin_line = None;
                    self.post_enter_ack_at = None;
                }
            }
        }
        let should_rollback = self.pending.front().is_some_and(|p| {
            now.duration_since(p.created) > PREDICTION_TTL
                || p.acked_at
                    .is_some_and(|ack| now.duration_since(ack) > POST_ACK_ROLLBACK_GRACE)
        });
        if should_rollback {
            let had_painted = self.pending.iter().any(|p| p.painted);
            let post_ack_silence = self
                .pending
                .front()
                .is_some_and(|p| p.painted && !p.is_erase && p.acked_at.is_some());
            self.pending.clear();
            self.cancelled_char = None;
            self.epoch_confirmed = false;
            if had_painted {
                self.rollbacks = self.rollbacks.saturating_add(1);
                if post_ack_silence
                    && self.policy == LocalEchoMode::Auto
                    && !self.is_canonical_echo()
                {
                    self.adaptive_muted = true;
                }
            }
        }
    }

    /// Viewport-relative overlay cells to paint on top of the alacritty grid.
    /// Strictly empty unless overlay authorization holds.
    pub fn overlay_cells(&self, term: &Term<TermHost>) -> Vec<OverlayCell> {
        if !self.allows_overlay_now() || self.pending.is_empty() {
            return Vec::new();
        }
        let display_offset = term.grid().display_offset() as i32;
        let rows = term.screen_lines();
        let cols = term.columns();
        let now = Instant::now();
        let high_rtt = self.rtt_us >= UNDERLINE_RTT_US;

        let mut out = Vec::new();
        for pred in &self.pending {
            if !pred.painted {
                continue;
            }
            let row_i32 = pred.line + display_offset;
            if row_i32 < 0 || (row_i32 as usize) >= rows || pred.col + pred.cells > cols {
                continue;
            }
            let underlined =
                !pred.is_erase && (high_rtt || now.duration_since(pred.created) >= UNDERLINE_AGE);
            out.push(OverlayCell {
                row: row_i32 as usize,
                col: pred.col,
                ch: pred.ch,
                cells: pred.cells,
                erase: pred.is_erase,
                underlined,
            });
        }
        out
    }

    /// Speculative cursor position `(row, col)` in viewport coordinates when
    /// painted predictions have advanced or rewound the cursor ahead of remote.
    pub fn speculative_cursor(&self, term: &Term<TermHost>) -> Option<(usize, usize)> {
        if !self.allows_overlay_now() || !self.pending.iter().any(|p| p.painted) {
            return None;
        }
        let display_offset = term.grid().display_offset() as i32;
        let rows = term.screen_lines();
        let cols = term.columns();
        if rows == 0 || cols == 0 {
            return None;
        }
        let row_i32 = self.cursor_line + display_offset;
        if row_i32 < 0 || (row_i32 as usize) >= rows {
            return None;
        }
        // Hold at the last column while at pending-wrap edge instead of snapping back.
        let clamped_col = self.cursor_col.min(cols - 1);
        Some((row_i32 as usize, clamped_col))
    }
}

fn cursor_past(
    now_cursor: (i32, usize),
    line: i32,
    col: usize,
    cells: usize,
    cols: usize,
    at_right_edge_matched: bool,
) -> bool {
    if now_cursor.0 > line {
        return true;
    }
    if now_cursor.0 == line {
        if now_cursor.1 >= col + cells {
            return true;
        }
        if col + cells >= cols && now_cursor.1 >= col && at_right_edge_matched {
            return true;
        }
    }
    false
}

fn is_predictable_char(ch: char) -> bool {
    !(ch.is_control() || ch == '\u{7f}')
}

pub fn cell_width(ch: char) -> usize {
    UnicodeWidthChar::width(ch).unwrap_or(0)
}

fn prev_cell_before(term: &Term<TermHost>, line: i32, col: usize) -> (usize, usize) {
    if col == 0 {
        return (0, 0);
    }
    let grid = term.grid();
    let min_line = grid.topmost_line().0;
    let max_line = grid.bottommost_line().0;
    if line < min_line || line > max_line || col > grid.columns() {
        return (col - 1, 1);
    }
    let prev = &grid[Line(line)][Column(col - 1)];
    if prev.flags.contains(Flags::WIDE_CHAR_SPACER) && col >= 2 {
        (col - 2, 2)
    } else {
        (col - 1, 1)
    }
}

fn line_text_before(term: &Term<TermHost>, line: i32, col: usize) -> String {
    line_text_slice(term, line, 0, col)
}

fn line_text_slice(term: &Term<TermHost>, line: i32, start_col: usize, end_col: usize) -> String {
    let grid = term.grid();
    let min_line = grid.topmost_line().0;
    let max_line = grid.bottommost_line().0;
    if line < min_line || line > max_line {
        return String::new();
    }
    let cols = grid.columns();
    let start = start_col.min(cols);
    let end = end_col.min(cols);
    if start >= end {
        return String::new();
    }
    let mut text = String::with_capacity(end - start);
    for c in start..end {
        let cell = &grid[Line(line)][Column(c)];
        if !cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
            text.push(if cell.c == '\0' { ' ' } else { cell.c });
        }
    }
    text
}

/// Belt-and-suspenders check for password/secret prompts on the active line
/// before the cursor (paired with Unix `termios` `icanon && !echo`, Enter
/// barriers, and sensitive-command detection).
fn line_str_looks_like_secret_prompt(text: &str) -> bool {
    let lower = text.trim_end().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const NEEDLES: &[&str] = &[
        "password:",
        "password for ",
        "passphrase:",
        "passphrase for ",
        "enter password",
        "enter passphrase",
        "enter pin",
        "pin:",
        "sudo]",
        "verification code:",
        "otp:",
        "passcode:",
        "secret:",
        "secret key:",
        "api key:",
        "access key:",
        "private key",
        "token:",
        "keychain",
        "密码:",
        "密码：",
        "口令:",
        "口令：",
        "验证码:",
        "验证码：",
        "秘钥:",
        "秘钥：",
        "密钥:",
        "密钥：",
        "通行短语:",
        "通行短语：",
    ];
    if NEEDLES.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    lower.ends_with("password")
        || lower.ends_with("passphrase")
        || lower.ends_with("密码")
        || lower.ends_with("口令")
}

/// True when the text before the cursor looks like an interactive shell or REPL
/// prompt (`$ `, `# `, `% `, `> `, `PS C:\...> `, `C:\...> `, `❯ `, `➜ `, `>>> `,
/// `In [1]: `, `(gdb) `, etc.), excluding colon-terminated unknown input prompts.
fn line_str_looks_like_interactive_prompt(text: &str, session_echo_proven: bool) -> bool {
    if line_str_looks_like_secret_prompt(text) {
        return false;
    }
    let trimmed = text.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    // Never auto-predict on unknown `Label:` / `提示：` prompts (e.g. localized password prompts),
    // except IPython's unambiguous `In [N]: `.
    if trimmed.ends_with(':') || trimmed.ends_with('：') {
        return trimmed.starts_with("In [") && trimmed.ends_with("]:");
    }
    // Classic shell & REPL prompt terminators.
    if let Some(last) = trimmed.chars().last() {
        if matches!(
            last,
            '$' | '#' | '%' | '>' | '❯' | '➜' | '›' | '»' | 'λ' | '→' | '▶'
        ) {
            return true;
        }
    }
    // Oh-My-Zsh themes (`➜  repo git:(main) ✗ `).
    if trimmed.starts_with('➜') || trimmed.starts_with('❯') {
        return true;
    }
    // Debugger prompts such as `(gdb) `, `(pdb) `, `(lldb) ` (never `--More--(12%)`).
    if trimmed.starts_with('(')
        && trimmed.ends_with(')')
        && !trimmed.contains('%')
        && text.len() > trimmed.len()
        && trimmed.len() <= 16
    {
        return true;
    }
    // Mid-command line (e.g. after Tab completion, Up Arrow history recall, or
    // resumed prompt) when the line clearly starts with a recognized shell prompt.
    if let Some(pcol) = find_prompt_end_col(text) {
        if session_echo_proven || prefix_is_classic_shell_prompt(text, pcol) {
            return true;
        }
    }
    false
}

fn prefix_is_classic_shell_prompt(text: &str, prompt_end_col: usize) -> bool {
    let mut prefix = String::new();
    let mut col = 0usize;
    for ch in text.chars() {
        let w = cell_width(ch).max(1);
        if col + w > prompt_end_col {
            break;
        }
        prefix.push(ch);
        col += w;
    }
    let trimmed = prefix.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    if matches!(trimmed, "$" | "#" | "%" | ">" | "❯" | "➜" | ">>>" | "PS>") {
        return true;
    }
    if trimmed.starts_with("PS ") && trimmed.ends_with('>') {
        return true;
    }
    if trimmed.ends_with('>') && trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':' {
        // Windows cmd prompt like `C:\Users\dev>`
        return true;
    }
    if (trimmed.contains('@') || trimmed.starts_with('['))
        && trimmed
            .chars()
            .last()
            .is_some_and(|c| matches!(c, '$' | '#' | '%' | '>' | '❯'))
    {
        return true;
    }
    false
}

/// Locate the column immediately after a recognized shell prompt prefix on `text`
/// (e.g., `"PS C:\\foo> git"` -> `Some(11)`, `"user@host:~$ ls"` -> `Some(13)`).
fn find_prompt_end_col(text: &str) -> Option<usize> {
    if text.trim().is_empty() || line_str_looks_like_secret_prompt(text) {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut col = 0usize;
    let mut best: Option<usize> = None;
    for (idx, &ch) in chars.iter().enumerate() {
        let w = cell_width(ch).max(1);
        col += w;
        let is_delim = matches!(
            ch,
            '$' | '#' | '%' | '>' | '❯' | '➜' | '›' | '»' | 'λ' | '→' | '▶'
        );
        if is_delim {
            let next = chars.get(idx + 1).copied();
            if next == Some(' ') {
                let after_space = col + 1;
                // Prefer prompt delimiters near the start of the line (first 64 cols)
                // so a `>` redirect or `$VAR` later in a command isn't mistaken for the prompt.
                if best.is_none() && col <= 64 {
                    best = Some(after_space);
                }
            } else if next.is_none() && col <= 64 {
                best.get_or_insert(col);
            }
        }
    }
    best
}

/// Inspect a command submitted via Enter for commands known to turn off echo or
/// prompt for credentials (`sudo`, `ssh`, `passwd`, `stty -echo`, `read -s`, etc.).
fn command_looks_sensitive(cmd: &str) -> bool {
    let lower = cmd.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.contains("-echo")
        || lower.contains("assecurestring")
        || lower.contains("getpass")
        || lower.contains("read-host")
        || lower.contains("get-credential")
        || lower.contains("convertto-securestring")
    {
        return true;
    }
    let tokens: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')'))
        .filter(|s| !s.is_empty())
        .collect();
    const SENSITIVE_CMDS: &[&str] = &[
        "sudo",
        "doas",
        "su",
        "pkexec",
        "runas",
        "passwd",
        "chpasswd",
        "smbpasswd",
        "htpasswd",
        "ssh",
        "scp",
        "sftp",
        "ssh-add",
        "ssh-keygen",
        "ssh-copy-id",
        "mosh",
        "telnet",
        "ftp",
        "stty",
        "read",
        "login",
        "kinit",
        "kpasswd",
        "gpg",
        "gpg2",
        "age",
        "openssl",
        "cryptsetup",
        "vault",
        "mysql",
        "mariadb",
        "psql",
        "enter-pssession",
    ];
    for (i, raw_tok) in tokens.iter().enumerate() {
        let base = raw_tok
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(raw_tok)
            .trim_end_matches(".exe");
        if SENSITIVE_CMDS.contains(&base) {
            return true;
        }
        // Auth subcommands like `docker login`, `gh auth`, `npm login`, `aws configure`, `az login`.
        if matches!(
            base,
            "docker"
                | "podman"
                | "npm"
                | "yarn"
                | "pnpm"
                | "cargo"
                | "gh"
                | "glab"
                | "az"
                | "aws"
                | "gcloud"
                | "fly"
                | "vercel"
                | "wrangler"
                | "bw"
                | "op"
                | "hf"
                | "huggingface-cli"
        ) {
            if let Some(&sub) = tokens.get(i + 1) {
                if matches!(
                    sub,
                    "login" | "auth" | "configure" | "adduser" | "signin" | "unlock"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn cell_at(term: &Term<TermHost>, line: i32, col: usize) -> Option<(char, bool)> {
    let grid = term.grid();
    let cols = grid.columns();
    let min_line = grid.topmost_line().0;
    let max_line = grid.bottommost_line().0;
    if col >= cols || line < min_line || line > max_line {
        return None;
    }
    let cell = &grid[Line(line)][Column(col)];
    if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
        return Some((' ', false));
    }
    let wide = cell.flags.contains(Flags::WIDE_CHAR);
    Some((cell.c, wide))
}

pub fn faint_fg() -> eframe::egui::Color32 {
    super::theme::TERM_ECHO_FG
}

pub fn underline_color() -> eframe::egui::Color32 {
    super::theme::TERM_ECHO_UNDERLINE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::term::Emulator;

    // -------------------------------------------------------------------------
    // Real-world instant prediction across Windows ConPTY, Unix shells & legacy
    // -------------------------------------------------------------------------

    #[test]
    fn windows_powershell_and_cmd_predict_from_first_char_including_spaces() {
        let mut emu = Emulator::new(24, 80);
        // No `mode_supported` (Windows ConPTY / legacy node).
        emu.feed_raw(b"PS C:\\Users\\dev> ");
        assert!(emu.local_echo().echo_ready());

        // Type a full command with spaces before any remote echo arrives.
        assert!(emu.note_local_echo_outbound(b"git status"));
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov.len(), 10);
        assert_eq!(ov[0].ch, 'g');
        assert_eq!(ov[3].ch, ' ');
        assert_eq!(ov[9].ch, 's');
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 27))
        );

        // Partial remote echo (`git `) must reconcile the space cleanly without rolling back `status`!
        emu.feed_raw(b"\x1b[93mgit\x1b[m ");
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov.len(), 6, "space must reconcile and keep 'status' painted");
        assert_eq!(ov[0].ch, 's');
        assert_eq!(emu.local_echo().rollback_count(), 0);

        // Remaining echo confirms all predictions cleanly.
        emu.feed_raw(b"status");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().speculative_cursor(emu.term_ref()), None);
        assert_eq!(emu.local_echo().rollback_count(), 0);
    }

    #[test]
    fn unix_readline_and_zsh_predict_from_first_char_and_survive_autosuggestions() {
        let mut emu = Emulator::new(24, 80);
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: false,
                icanon: false,
            }),
            None,
            80_000,
        );
        emu.feed_raw(b"user@host:~$ ");
        assert!(emu.local_echo().echo_ready());

        // Type `g` — predicts immediately on char 1!
        assert!(emu.note_local_echo_outbound(b"g"));
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 1);

        // Remote echoes `g` (0-based col 13) PLUS gray autosuggestion `it status`,
        // then moves cursor back to 0-based col 14 (1-based CSI 15G)!
        emu.feed_raw(b"g\x1b[90mit status\x1b[m\x1b[15G");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.cursor_pos(), (0, 14));

        // User types `o` (diverging from ghost suggestion `i`)!
        assert!(emu.note_local_echo_outbound(b"o"));
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 1);
        // Reconciling while cursor is still at col 14 must NOT roll back against ghost `i`!
        emu.reconcile_local_echo();
        assert_eq!(
            emu.local_echo().overlay_cells(emu.term_ref()).len(),
            1,
            "ghost text ahead of remote cursor must not cause spurious rollback"
        );
        assert_eq!(emu.local_echo().rollback_count(), 0);

        // Remote echoes real `o` and moves cursor to col 15 -> reconciles cleanly!
        emu.feed_raw(b"o\x1b[K");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 0);
    }

    #[test]
    fn fast_type_backspace_retype_does_not_falsely_roll_back_on_stale_echo() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ");
        let (s1, p1) = emu.note_local_echo_outbound_seq(b"a");
        assert!(p1);
        assert_eq!(s1, Some(1));
        let (s2, p2) = emu.note_local_echo_outbound_seq(&[0x7f]);
        assert!(p2);
        assert_eq!(s2, Some(2));
        let (s3, p3) = emu.note_local_echo_outbound_seq(b"c");
        assert!(p3);
        assert_eq!(s3, Some(3));

        // Remote echoes stale `a` from seq=1 before ACK of Backspace (seq=2).
        emu.feed_raw(b"a");
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(
            ov.len(),
            1,
            "stale echo of locally backspaced char must not roll back replacement"
        );
        assert_eq!(ov[0].ch, 'c');

        // Remote processes Backspace + `c` and ACKs seq=3.
        emu.local_echo_mut().apply_remote_meta(false, None, s3, 40_000);
        emu.feed_raw(b"\x08 \x08c");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 0);
    }

    #[test]
    fn coalesced_speculative_backspace_and_replacement_reconciles_cleanly() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ab");
        emu.note_local_echo_outbound(b"\x7fx");
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov.len(), 2);
        assert!(ov[0].erase);
        assert_eq!(ov[1].ch, 'x');
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 4))
        );

        // Remote sends backspace + `x` coalesced in a single chunk.
        emu.feed_raw(b"\x08 \x08x");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 0);
    }

    #[test]
    fn enter_barrier_waits_for_post_enter_output_then_predicts_new_prompt() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"PS> ");
        assert!(emu.note_local_echo_outbound(b"ls"));
        emu.feed_raw(b"ls");
        let (enter_seq, _) = emu.note_local_echo_outbound_seq(b"\r");
        assert!(!emu.local_echo().echo_ready());

        // Even after Enter ACK, before post-Enter output arrives, type-ahead does not paint on old line.
        emu.local_echo_mut()
            .apply_remote_meta(false, None, enter_seq, 40_000);
        assert!(!emu.local_echo().echo_ready());

        // Remote outputs result + new prompt -> ready immediately from char 1!
        emu.feed_raw(b"\r\nfile.txt\r\nPS> ");
        assert!(emu.local_echo().echo_ready());
        assert!(emu.note_local_echo_outbound(b"pwd"));
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 3);
    }

    // -------------------------------------------------------------------------
    // Security, Password, Sensitive Command & Rollback Guards
    // -------------------------------------------------------------------------

    #[test]
    fn blank_screen_and_unknown_colon_prompts_do_not_auto_predict() {
        let mut emu = Emulator::new(24, 80);
        assert!(!emu.note_local_echo_outbound(b"xyz"));
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        // Localized or unknown colon prompt must never auto-predict char 1.
        let mut emu2 = Emulator::new(24, 80);
        emu2.feed_raw("请输入密令：".as_bytes());
        assert!(!emu2.note_local_echo_outbound(b"secret"));
        assert_eq!(emu2.local_echo().painted_len(), 0);
        assert!(emu2.local_echo().overlay_cells(emu2.term_ref()).is_empty());
    }

    #[test]
    fn partial_confirm_never_promotes_unpainted_tail() {
        let mut emu = Emulator::new(24, 80);
        emu.note_local_echo_outbound(b"sekrit");
        assert_eq!(emu.local_echo().pending_len(), 6);
        assert_eq!(emu.local_echo().painted_len(), 0);
        emu.feed_raw(b"s");
        assert_eq!(emu.local_echo().pending_len(), 5);
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    #[test]
    fn partial_confirm_raw_editor_never_promotes_unpainted_tail() {
        let mut emu = Emulator::new(24, 80);
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: false,
                icanon: false,
            }),
            None,
            40_000,
        );
        assert!(!emu.note_local_echo_outbound(b"sekrit"));
        assert_eq!(emu.local_echo().painted_len(), 0);
        emu.feed_raw(b"s");
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    #[test]
    fn sensitive_commands_block_prediction_even_without_termios() {
        // Legacy/Windows node (`mode_supported == false`): `stty -echo` keeps a `$ ` prompt,
        // yet cautious_after_enter prevents painting any character until echo is proven.
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"user@host:~$ ");
        assert!(emu.note_local_echo_outbound(b"stty -echo"));
        emu.feed_raw(b"stty -echo");
        let (enter_seq, _) = emu.note_local_echo_outbound_seq(b"\r");
        emu.local_echo_mut()
            .apply_remote_meta(false, None, enter_seq, 30_000);
        emu.feed_raw(b"\r\nuser@host:~$ ");
        assert!(!emu.local_echo().echo_ready());
        assert!(!emu.note_local_echo_outbound(b"topsecret"));
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    #[test]
    fn password_prompts_always_zero_paint() {
        for prompt in [
            b"Password: ".as_slice(),
            b"[sudo] password for user: ".as_slice(),
            b"Enter passphrase for key: ".as_slice(),
            "密码：".as_bytes(),
        ] {
            let mut emu = Emulator::new(24, 80);
            emu.feed_raw(b"$ ");
            emu.note_local_echo_outbound(b"whoami");
            emu.feed_raw(b"whoami");
            let (enter_seq, _) = emu.note_local_echo_outbound_seq(b"\r");
            emu.local_echo_mut()
                .apply_remote_meta(false, None, enter_seq, 25_000);
            emu.feed_raw(b"\r\n");
            emu.feed_raw(prompt);
            assert!(!emu.note_local_echo_outbound(b"hunter2"));
            assert_eq!(emu.local_echo().painted_len(), 0);
            assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        }
    }

    #[test]
    fn raw_readline_blocks_sudo_noecho_with_enter_barrier() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"user@host:~$ ");
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: false,
                icanon: false,
            }),
            None,
            45_000,
        );
        // On a normal shell prompt, even char 1 predicts immediately.
        assert!(emu.note_local_echo_outbound(b"sudo"));
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 4);
        emu.feed_raw(b"sudo");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        // Enter raises a barrier so fast type-ahead NEVER leaks a sudo password.
        let (enter_seq, _) = emu.note_local_echo_outbound_seq(b"\r");
        assert!(!emu.local_echo().echo_ready());
        assert!(!emu.note_local_echo_outbound(b"early"));
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        // Node ACKs Enter and sudo switches termios to canonical no-echo.
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: false,
                icanon: true,
            }),
            enter_seq,
            45_000,
        );
        emu.feed_raw(b"\r\n[sudo] password for user: ");
        assert!(!emu.local_echo().echo_ready());
        assert!(!emu.note_local_echo_outbound(b"hunter2"));
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    #[test]
    fn canonical_echo_predicts_immediately_and_reconciles_cleanly() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ");
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: true,
                icanon: true,
            }),
            None,
            80_000,
        );
        assert!(emu.local_echo().echo_ready());
        let (seq, painted) = emu.note_local_echo_outbound_seq(b"ls");
        assert_eq!(seq, Some(1));
        assert!(painted);
        let overlay = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(overlay.len(), 2);
        assert_eq!(overlay[0].col, 2);
        assert_eq!(overlay[0].ch, 'l');
        assert!(overlay[0].underlined, "80ms RTT should underline prediction");
        assert_eq!(overlay[1].col, 3);
        assert_eq!(overlay[1].ch, 's');
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 4))
        );

        emu.feed_raw(b"l");
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 1);
        emu.feed_raw(b"s");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().speculative_cursor(emu.term_ref()), None);
    }

    #[test]
    fn divergence_and_post_ack_silence_rollback_and_adaptively_mute() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ");
        let (seq, painted) = emu.note_local_echo_outbound_seq(b"abc");
        assert!(painted);
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 3);

        // Remote diverges by echoing `X` instead of `a` -> instant rollback + adaptive mute!
        emu.feed_raw(b"X");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 1);
        assert!(!emu.local_echo().echo_ready(), "divergence should adaptively mute");

        // Once remote echoes a probe char verbatim, adaptive mute clears.
        assert!(!emu.note_local_echo_outbound(b"y"));
        emu.feed_raw(b"y");
        assert!(emu.local_echo().echo_ready());

        // Post-ACK silence rolls back within POST_ACK_ROLLBACK_GRACE and mutes again.
        let (seq2, painted2) = emu.note_local_echo_outbound_seq(b"z");
        assert!(painted2);
        assert!(seq2 > seq);
        emu.local_echo_mut()
            .apply_remote_meta(false, None, seq2, 30_000);
        if let Some(front) = emu.local_echo_mut().pending_front_mut() {
            front.acked_at = Some(
                Instant::now()
                    .checked_sub(POST_ACK_ROLLBACK_GRACE + Duration::from_millis(20))
                    .unwrap(),
            );
        }
        assert!(emu.tick_local_echo());
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 2);
        assert!(!emu.local_echo().echo_ready());
    }

    #[test]
    fn speculative_backspace_and_wide_cjk_predict_and_reconcile() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ");
        assert!(emu.note_local_echo_outbound("中a".as_bytes()));
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov.len(), 2);
        assert_eq!((ov[0].col, ov[0].ch, ov[0].cells), (2, '中', 2));
        assert_eq!((ov[1].col, ov[1].ch, ov[1].cells), (4, 'a', 1));
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 5))
        );

        // Backspace pops unconfirmed `a` locally.
        assert!(emu.note_local_echo_outbound(&[0x7f]));
        assert_eq!(emu.local_echo().overlay_cells(emu.term_ref()).len(), 1);
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 4))
        );

        // Remote echoes `中`, confirming it.
        emu.feed_raw("中".as_bytes());
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        // Speculative backspace erases confirmed `中` (2 cells) without crossing `$ `.
        assert!(emu.note_local_echo_outbound(&[0x7f]));
        let erase_ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(erase_ov.len(), 1);
        assert!(erase_ov[0].erase);
        assert_eq!((erase_ov[0].col, erase_ov[0].cells), (2, 2));
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((0, 2))
        );

        // Remote confirms the 2-cell backspace.
        emu.feed_raw(b"\x08\x08  \x08\x08");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    #[test]
    fn alt_screen_ctrl_c_resize_and_reset_clear() {
        let mut emu = Emulator::new(24, 80);
        emu.feed_raw(b"$ ");
        assert!(emu.note_local_echo_outbound(b"ab"));
        assert_eq!(emu.local_echo().painted_len(), 2);
        emu.note_local_echo_outbound(&[0x03]);
        assert_eq!(emu.local_echo().pending_len(), 0);

        emu.local_echo_mut().apply_remote_meta(false, None, Some(2), 10_000);
        assert!(emu.note_local_echo_outbound(b"a"));
        emu.feed_raw(b"\x1b[?1049h");
        assert_eq!(emu.local_echo().pending_len(), 0);
        assert!(!emu.note_local_echo_outbound(b"vimcmd"));
        assert_eq!(emu.local_echo().painted_len(), 0);

        emu.feed_raw(b"\x1b[?1049l$ ");
        assert!(emu.resize(30, 100));
        assert_eq!(emu.local_echo().pending_len(), 0);
        emu.reset_local_echo(7);
        assert_eq!(emu.local_echo().generation(), 7);
        assert_eq!(emu.local_echo().pending_len(), 0);
    }

    #[test]
    fn off_mode_never_paints_and_aggressive_still_blocks_passwords() {
        let mut emu = Emulator::new(24, 80);
        emu.local_echo_mut().set_policy(LocalEchoMode::Off);
        emu.feed_raw(b"$ ");
        emu.local_echo_mut().apply_remote_meta(
            true,
            Some(PtyModeState {
                echo: true,
                icanon: true,
            }),
            None,
            50_000,
        );
        assert!(!emu.note_local_echo_outbound(b"hello"));
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        // Aggressive predicts even on blank lines, but still blocks Password prompts.
        let mut emu2 = Emulator::new(24, 80);
        emu2.local_echo_mut().set_policy(LocalEchoMode::Aggressive);
        assert!(emu2.note_local_echo_outbound(b"dir"));
        assert_eq!(emu2.local_echo().overlay_cells(emu2.term_ref()).len(), 3);
        emu2.feed_raw(b"dir\r\nPassword: ");
        assert!(!emu2.note_local_echo_outbound(b"secret"));
        assert!(emu2.local_echo().overlay_cells(emu2.term_ref()).is_empty());
    }

    #[test]
    fn wide_cjk_and_combining_handling() {
        assert_eq!(cell_width('中'), 2);
        assert_eq!(cell_width('\u{0301}'), 0);
        let mut emu = Emulator::new(24, 80);
        emu.note_local_echo_outbound("中".as_bytes());
        assert_eq!(emu.local_echo().pending_front().unwrap().cells, 2);
        assert!(!emu.local_echo().pending_front().unwrap().painted);
        assert!(!emu.note_local_echo_outbound("\u{0301}".as_bytes()));
    }

    #[test]
    fn cell_at_returns_none_for_out_of_bounds_without_panicking() {
        let mut emu = Emulator::new(24, 80);
        assert_eq!(cell_at(emu.term_ref(), -1, 0), None);
        assert_eq!(cell_at(emu.term_ref(), -10_000, 0), None);
        assert_eq!(cell_at(emu.term_ref(), i32::MIN, 0), None);
        assert_eq!(cell_at(emu.term_ref(), 24, 0), None);
        assert_eq!(cell_at(emu.term_ref(), 100, 0), None);
        assert_eq!(cell_at(emu.term_ref(), i32::MAX, 0), None);
        assert_eq!(cell_at(emu.term_ref(), 0, 80), None);
        assert_eq!(cell_at(emu.term_ref(), 0, 999), None);

        emu.feed_raw("A中".as_bytes());
        assert_eq!(cell_at(emu.term_ref(), 0, 0), Some(('A', false)));
        assert_eq!(cell_at(emu.term_ref(), 0, 1), Some(('中', true)));
        assert_eq!(cell_at(emu.term_ref(), 0, 2), Some((' ', false)));

        for i in 0..30 {
            emu.feed_raw(format!("line{i}\r\n").as_bytes());
        }
        let hist = emu.history_lines() as i32;
        assert!(hist > 0);
        assert!(cell_at(emu.term_ref(), -1, 0).is_some());
        assert!(cell_at(emu.term_ref(), -hist, 0).is_some());
        assert_eq!(cell_at(emu.term_ref(), -hist - 1, 0), None);
    }

    #[test]
    fn reconcile_invalidates_out_of_bounds_prediction_without_panicking() {
        let mut emu = Emulator::new(24, 80);
        emu.note_local_echo_outbound(b"x");
        assert_eq!(emu.local_echo().pending_len(), 1);
        if let Some(front) = emu.local_echo_mut().pending_front_mut() {
            front.line = -500;
            front.col = 500;
        }
        emu.reconcile_local_echo();
        assert_eq!(emu.local_echo().pending_len(), 0);
    }

    #[test]
    fn soft_line_wrap_predicts_across_row_boundary_and_reconciles() {
        let mut emu = Emulator::new(24, 10);
        emu.feed_raw(b"$ 123456"); // cols 0..8, cursor at (0, 8)
        assert!(emu.note_local_echo_outbound(b"abcd"));
        let ov = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov.len(), 4);
        assert_eq!((ov[0].row, ov[0].col, ov[0].ch), (0, 8, 'a'));
        assert_eq!((ov[1].row, ov[1].col, ov[1].ch), (0, 9, 'b'));
        assert_eq!((ov[2].row, ov[2].col, ov[2].ch), (1, 0, 'c'));
        assert_eq!((ov[3].row, ov[3].col, ov[3].ch), (1, 1, 'd'));
        assert_eq!(
            emu.local_echo().speculative_cursor(emu.term_ref()),
            Some((1, 2))
        );

        // Remote echoes `ab` (cursor stays at (0, 9) pending wrap) then `cd`.
        emu.feed_raw(b"ab");
        let ov2 = emu.local_echo().overlay_cells(emu.term_ref());
        assert_eq!(ov2.len(), 2);
        assert_eq!((ov2[0].row, ov2[0].col, ov2[0].ch), (1, 0, 'c'));
        emu.feed_raw(b"cd");
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        assert_eq!(emu.local_echo().rollback_count(), 0);
    }
}

/// Isolated local PTY via Python's `pty` + `stty -echo`. Typed stand-in glyphs
/// on a blank no-echo PTY must keep the overlay empty even when the PTY stays silent.
#[cfg(all(test, unix, not(target_env = "musl")))]
mod pty_stty_echo_off_tests {
    use crate::controller::term::Emulator;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn local_pty_stty_echo_off_zero_unconfirmed_overlay() {
        let python = which("python3").or_else(|| which("python"));
        let Some(python) = python else {
            eprintln!("skipping: python not on PATH");
            return;
        };
        let mut child = Command::new(python) // no-window-reviewed: unix-only test
            .arg("-u")
            .arg("-c")
            .arg(
                r#"
import os, pty, sys, termios, tty
pid, fd = pty.fork()
if pid == 0:
    attrs = termios.tcgetattr(0)
    attrs[3] = attrs[3] & ~termios.ECHO
    termios.tcsetattr(0, termios.TCSANOW, attrs)
    data = os.read(0, 4)
    os.write(1, b"ACK:" + data)
    os._exit(0)
import time
time.sleep(0.05)
os.write(fd, b"xxxx")
deadline = time.time() + 2.0
out = b""
while time.time() < deadline:
    import select
    r, _, _ = select.select([fd], [], [], 0.05)
    if not r:
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            break
        continue
    chunk = os.read(fd, 256)
    if not chunk:
        break
    out += chunk
    if b"ACK:" in out:
        break
os.close(fd)
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
"#,
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python pty helper");

        let mut emu = Emulator::new(24, 80);
        assert!(!emu.note_local_echo_outbound(b"xxxx"));
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());

        let mut stdout = child.stdout.take().expect("stdout");
        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let mut tmp = [0u8; 128];
            match stdout.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    emu.feed_raw(&tmp[..n]);
                    assert_eq!(emu.local_echo().painted_len(), 0);
                    assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
                    if buf.windows(4).any(|w| w == b"ACK:") {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        let status = child.wait().expect("wait python pty helper");
        assert!(
            status.success() || buf.windows(4).any(|w| w == b"ACK:"),
            "pty helper failed; status={status:?} out={buf:?}"
        );
        assert_eq!(emu.local_echo().painted_len(), 0);
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
        if !buf.is_empty() {
            emu.feed_raw(&buf);
        }
        assert!(emu.local_echo().overlay_cells(emu.term_ref()).is_empty());
    }

    fn which(bin: &str) -> Option<std::path::PathBuf> {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
}
