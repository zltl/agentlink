//! Account, shell, files, and desktop session on one client runtime.
//!
//! Signaling uses [`agentlink_view::Viewer`], the same offerer the Android
//! app uses. The window thread only receives events and pictures.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agentlink_core::client::{login_user, maintain_session_skew};
use agentlink_core::{
    apply_relay_defaults, fetch_relay_ice_servers, parse_access, turn_servers_from_env, Client,
    ClientSettings, DirEntry, Identity, NodeInfo, Op, PtyChunkMeta, PtyEvent, PtyModeState,
    PtySession, RelayTrust, PHASE2_INJECT_INPUT, PHASE2_SCREENSHOT, PHASE3_WEBRTC_SIGNAL,
};
use agentlink_view::{is_screenshot_fallback, IceFault, LiveOptions, Signal, Viewer};
use base64::Engine;
use serde_json::{json, Value};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::Notify;

use super::decode::{annex_b_has_idr, decode_image, DecodeOutcome, H264Decoder};
use super::diagnostics::{self, DiagEvent};
use super::indicator::SharedEguiCtx;
use super::model::{
    enroll_commands, inspect_file_for_editor, LoadedFile, MAX_EDITABLE_FILE_BYTES,
};
use super::ordered_send::{
    should_extension_fallback, ControlKind, EnqueueError, OrderedControlQueue,
};

fn identity_fp_for(config_dir: &std::path::Path) -> Option<String> {
    static CACHE: OnceLock<Mutex<HashMap<std::path::PathBuf, Option<String>>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some(cached) = guard.get(config_dir) {
            return cached.clone();
        }
    }
    let loaded = Identity::load(&config_dir.join("identity.json"))
        .ok()
        .map(|id| diagnostics::identity_fingerprint(id.public_hex()));
    if loaded.is_some() {
        if let Ok(mut guard) = map.lock() {
            guard.insert(config_dir.to_path_buf(), loaded.clone());
        }
    }
    loaded
}

fn diag_client(
    config_dir: &std::path::Path,
    stage: &'static str,
    cmd: Option<&'static str>,
    client: Option<&Client>,
    rebootstrap: Option<bool>,
) {
    diag_with_closure(
        config_dir,
        stage,
        cmd,
        client,
        client.map(Client::transport_status),
        rebootstrap,
    );
}

fn diag_with_closure(
    config_dir: &std::path::Path,
    stage: &'static str,
    cmd: Option<&'static str>,
    client: Option<&Client>,
    closure: Option<agentlink_core::TransportStatus>,
    rebootstrap: Option<bool>,
) {
    diagnostics::emit_lossy(DiagEvent {
        stage,
        cmd,
        config_dir: config_dir.to_path_buf(),
        identity_fp: identity_fp_for(config_dir),
        client_alive: client.map(Client::is_alive),
        closure,
        rebootstrap,
    });
}

/// Persist first transport closure as it happens (idle GUI / crash before next
/// Cmd). Sink must not run under the core observer mutex (core guarantees that).
fn attach_closure_sink(client: &Client, config_dir: &std::path::Path) {
    let config_dir = config_dir.to_path_buf();
    let identity_fp = identity_fp_for(&config_dir);
    client.set_transport_sink(Some(std::sync::Arc::new(move |status| {
        if status.category == agentlink_core::ClosureCategory::None {
            return;
        }
        diagnostics::emit_lossy(DiagEvent {
            stage: "first_closure",
            cmd: None,
            config_dir: config_dir.clone(),
            identity_fp: identity_fp.clone(),
            client_alive: Some(false),
            closure: Some(status),
            rebootstrap: None,
        });
    })));
}

#[derive(Clone, Debug)]
pub struct Picture {
    pub rgba: Vec<u8>,
    pub width: usize,
    pub height: usize,
    pub kind: String,
    pub path: String,
    pub seq: u64,
}

#[derive(Clone, Debug)]
pub struct MonitorEntry {
    pub index: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
    /// Absent on old nodes → treat as capturable.
    pub capturable: Option<bool>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct LiveHud {
    pub path: String,
    pub kind: String,
    pub width: u32,
    pub height: u32,
    pub latency_ms: i64,
    pub fps: f32,
    pub bitrate_kbps: u32,
    pub encoder: String,
    pub hardware: bool,
    pub frames_dropped: u64,
    /// Human-readable path explanation (not a candidate inventory).
    pub path_note: String,
    /// WebRTC handshake / negotiation stage. Independent of the painted media path.
    pub handshake: String,
    /// Negotiated cursor presentation (`legacy` default / `metadata`).
    pub cursor_presentation: String,
    /// True content height before encode pad (0 ⇒ use `height`).
    pub src_width: u32,
    pub src_height: u32,
}

/// Latest remote cursor sprite metadata from the `cursor` data channel.
#[derive(Clone, Debug)]
pub struct DeskCursor {
    pub shape: String,
    pub visible: bool,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub bitmap_w: u32,
    pub bitmap_h: u32,
    pub bitmap_rgba: Option<Vec<u8>>,
    /// Monotonic revision bumped on each cursor update so the UI only
    /// re-uploads the GPU cursor texture when the bitmap actually changes.
    pub rev: u64,
}

impl Default for DeskCursor {
    fn default() -> Self {
        Self {
            shape: String::new(),
            // Default visible so the pointer is never hidden before the first
            // cursor metadata packet arrives from the node (`DESK-11`).
            visible: true,
            hotspot_x: 0,
            hotspot_y: 0,
            bitmap_w: 0,
            bitmap_h: 0,
            bitmap_rgba: None,
            rev: 0,
        }
    }
}

/// Sliding client-side timing samples (microseconds / counts) for `--perf-log` and debug `state`.
#[derive(Default)]
pub struct ClientPerf {
    pub decode_us_ema: AtomicU64,
    pub present_us_ema: AtomicU64,
    pub recv_gap_us_ema: AtomicU64,
    pub recv_gap_p95_us: AtomicU64,
    pub fps_window_x100: AtomicU64,
    pub input_rtt_us_ema: AtomicU64,
    pub stalls: AtomicU64,
    pub frames: AtomicU64,
    /// Last mouse-move send unix ms for approximate input RTT.
    pub last_move_unix_ms: AtomicI64,
}

impl ClientPerf {
    pub fn note_decode_us(&self, us: u64) {
        update_ema(&self.decode_us_ema, us);
    }

    pub fn note_present_us(&self, us: u64) {
        update_ema(&self.present_us_ema, us);
    }

    pub fn note_recv_gap_us(&self, us: u64) {
        update_ema(&self.recv_gap_us_ema, us);
        // Cheap p95 proxy: keep the max of recent samples decaying toward EMA.
        let prev = self.recv_gap_p95_us.load(Ordering::Relaxed);
        let next = if us > prev {
            us
        } else {
            prev - (prev >> 4) + (us >> 4)
        };
        self.recv_gap_p95_us.store(next, Ordering::Relaxed);
    }

    pub fn note_fps(&self, fps: f32) {
        self.fps_window_x100
            .store((fps * 100.0).round().max(0.0) as u64, Ordering::Relaxed);
    }

    pub fn note_input_rtt_us(&self, us: u64) {
        update_ema(&self.input_rtt_us_ema, us);
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "recv_gap_p95_ms": self.recv_gap_p95_us.load(Ordering::Relaxed) as f64 / 1000.0,
            "decode_ms": self.decode_us_ema.load(Ordering::Relaxed) as f64 / 1000.0,
            "present_ms": self.present_us_ema.load(Ordering::Relaxed) as f64 / 1000.0,
            "fps_window": self.fps_window_x100.load(Ordering::Relaxed) as f64 / 100.0,
            "input_rtt_ms": self.input_rtt_us_ema.load(Ordering::Relaxed) as f64 / 1000.0,
            "stalls": self.stalls.load(Ordering::Relaxed),
            "frames": self.frames.load(Ordering::Relaxed),
        })
    }
}

fn update_ema(slot: &AtomicU64, sample: u64) {
    let prev = slot.load(Ordering::Relaxed);
    let next = if prev == 0 {
        sample
    } else {
        prev - (prev >> 3) + (sample >> 3)
    };
    slot.store(next, Ordering::Relaxed);
}

pub enum UiEvent {
    Ready {
        user: Option<String>,
    },
    Nodes(Vec<NodeInfo>),
    Failed(String),
    TotpRequired(String),
    Notice(String),
    Pty {
        gen: u64,
        bytes: Vec<u8>,
        pty_meta: Option<PtyChunkMeta>,
    },
    PtyMeta {
        gen: u64,
        mode_supported: bool,
        mode: Option<PtyModeState>,
        input_seq_ack: Option<u64>,
        rtt_us: u64,
    },
    PtyExited {
        gen: u64,
        code: i32,
    },
    PtyFailed {
        gen: u64,
        message: String,
    },
    PtyDone {
        gen: u64,
    },
    Dir {
        session: u64,
        path: String,
        entries: Vec<DirEntry>,
    },
    File {
        session: u64,
        file: LoadedFile,
    },
    FilesFailed {
        session: u64,
        message: String,
    },
    FilesNotice {
        session: u64,
        message: String,
    },
    Enrolled {
        unix: String,
        powershell: String,
        token: String,
    },
    Link {
        session: u64,
        label: String,
    },
    Pins(Vec<String>),
    Monitors {
        session: u64,
        monitors: Vec<MonitorEntry>,
    },
    Hud {
        session: u64,
        hud: LiveHud,
    },
    /// Handshake/negotiation stage only; must not change the painted media path.
    Handshake {
        session: u64,
        stage: String,
    },
    DesktopFailed {
        session: u64,
        message: String,
    },
    DesktopNotice {
        session: u64,
        message: String,
    },
}

pub enum Cmd {
    Bootstrap,
    Login {
        username: String,
        password: String,
        totp: String,
        relay: String,
        pin: String,
        trust: String,
    },
    Logout,
    Refresh,
    PtyOpen {
        node: String,
        rows: u16,
        cols: u16,
        gen: u64,
    },
    /// Switch the active PTY target without closing other open shells.
    PtySelect {
        gen: u64,
    },
    /// Close a specific PTY generation without disturbing other open shells.
    PtyCloseGen {
        gen: u64,
    },
    PtyWrite {
        data: Vec<u8>,
    },
    PtyWriteGen {
        gen: u64,
        data: Vec<u8>,
        input_seq: Option<u64>,
    },
    PtyResize {
        rows: u16,
        cols: u16,
    },
    PtyResizeGen {
        gen: u64,
        rows: u16,
        cols: u16,
    },
    PtyProbe,
    PtyProbeGen {
        gen: u64,
    },
    PtyClose,
    PtyCloseAll,
    List {
        session: u64,
        node: String,
        path: String,
    },
    Read {
        session: u64,
        node: String,
        path: String,
        size_hint: Option<u64>,
    },
    Write {
        session: u64,
        node: String,
        path: String,
        text: String,
    },
    Upload {
        session: u64,
        node: String,
        local_path: std::path::PathBuf,
        remote_path: String,
    },
    Download {
        session: u64,
        node: String,
        remote_path: String,
        local_path: std::path::PathBuf,
    },
    Mkdir {
        session: u64,
        node: String,
        path: String,
    },
    Remove {
        session: u64,
        node: String,
        path: String,
    },
    /// Start or restart a live session. Offer carries `monitor`; `quality`
    /// maps to bitrate when `max_fps` is zero. `scale` downscales capture.
    Live {
        session: u64,
        node: String,
        control: bool,
        monitor: u32,
        quality: u32,
        scale: f32,
        /// When non-zero, overrides the quality-derived fps cap.
        max_fps: u32,
        /// True when sent from desktop Retry (vs first View open).
        retry: bool,
    },
    /// Stop a single desktop session by tab id.
    LiveStopSession {
        session: u64,
    },
    /// Stop all live desktop sessions.
    LiveStop,
    /// Toggle automatic bidirectional clipboard sync for desktop sessions (`DESK-18`).
    ClipboardSync {
        enabled: bool,
    },
    Input {
        session: u64,
        node: String,
        live: String,
        inject: String,
        /// Barrier events must stay on one ordered live route (no Extension
        /// fallback on saturation). Moves may drop/coalesce.
        barrier: bool,
    },
    Monitors {
        session: u64,
        node: String,
        /// True when sent from desktop Retry (vs first View open).
        retry: bool,
    },
    Clipboard {
        session: u64,
        node: String,
        text: String,
    },
    Shot {
        session: u64,
        node: String,
        path: String,
        monitor: Option<u32>,
    },
    Enroll {
        name: String,
        access: String,
        minutes: u64,
    },
}

enum PtyCmd {
    Write(Vec<u8>, Option<u64>),
    Resize(u16, u16),
    Probe,
    Close(Option<tokio::sync::oneshot::Sender<()>>),
}

struct DesktopSlot {
    picture: Mutex<Option<Picture>>,
    cursor: Mutex<DeskCursor>,
    live_gen: AtomicU64,
    terminal_handshake: AtomicBool,
    has_any_frame: AtomicBool,
    last_frame_at: Mutex<Option<Instant>>,
}

impl DesktopSlot {
    fn new() -> Self {
        Self {
            picture: Mutex::new(None),
            cursor: Mutex::new(DeskCursor::default()),
            live_gen: AtomicU64::new(0),
            terminal_handshake: AtomicBool::new(false),
            has_any_frame: AtomicBool::new(false),
            last_frame_at: Mutex::new(None),
        }
    }
}

pub struct Shared {
    events: Mutex<Vec<UiEvent>>,
    desktop_slots: Mutex<HashMap<u64, Arc<DesktopSlot>>>,
    active_desktop_session: AtomicU64,
    global_live_epoch: AtomicU64,
    rgba_pool: Mutex<Vec<Vec<u8>>>,
    cursor_rev: AtomicU64,
    seq: AtomicU64,
    egui_ctx: SharedEguiCtx,
    pub perf: ClientPerf,
}

impl Shared {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            desktop_slots: Mutex::new(HashMap::new()),
            active_desktop_session: AtomicU64::new(0),
            global_live_epoch: AtomicU64::new(0),
            rgba_pool: Mutex::new(Vec::new()),
            cursor_rev: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            egui_ctx: Arc::new(OnceLock::new()),
            perf: ClientPerf::default(),
        }
    }

    fn slot(&self, session: u64) -> Arc<DesktopSlot> {
        let mut map = self
            .desktop_slots
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        Arc::clone(
            map.entry(session)
                .or_insert_with(|| Arc::new(DesktopSlot::new())),
        )
    }

    pub fn set_active_desktop_session(&self, session: u64) {
        self.active_desktop_session.store(session, Ordering::Relaxed);
    }

    pub fn remove_desktop_slot(&self, session: u64) {
        let removed = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&session));
        if let Some(slot) = removed {
            let old = slot.picture.lock().ok().and_then(|mut p| p.take());
            if let Some(old) = old {
                self.recycle_rgba(old.rgba);
            }
        }
    }

    pub fn clear_all_desktop_slots(&self) {
        self.global_live_epoch.fetch_add(1, Ordering::AcqRel);
        let drained: Vec<Arc<DesktopSlot>> = self
            .desktop_slots
            .lock()
            .ok()
            .map(|mut map| map.drain().map(|(_, s)| s).collect())
            .unwrap_or_default();
        for slot in drained {
            slot.live_gen.fetch_add(1, Ordering::AcqRel);
            let old = slot.picture.lock().ok().and_then(|mut p| p.take());
            if let Some(old) = old {
                self.recycle_rgba(old.rgba);
            }
        }
    }

    pub fn current_global_live_epoch(&self) -> u64 {
        self.global_live_epoch.load(Ordering::Acquire)
    }

    pub fn set_egui_ctx(&self, ctx: eframe::egui::Context) {
        let _ = self.egui_ctx.set(ctx);
    }

    pub fn egui_ctx_slot(&self) -> SharedEguiCtx {
        Arc::clone(&self.egui_ctx)
    }

    pub fn request_repaint(&self) {
        if let Some(ctx) = self.egui_ctx.get() {
            ctx.request_repaint();
        }
    }

    pub fn bump_live_gen_for(&self, session: u64) -> u64 {
        let slot = self.slot(session);
        slot.has_any_frame.store(false, Ordering::Relaxed);
        if let Ok(mut at) = slot.last_frame_at.lock() {
            *at = None;
        }
        slot.live_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current_live_gen_for(&self, session: u64) -> u64 {
        self.desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).map(|s| s.live_gen.load(Ordering::Acquire)))
            .unwrap_or(0)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn bump_live_gen(&self) -> u64 {
        self.bump_live_gen_for(0)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn current_live_gen(&self) -> u64 {
        self.current_live_gen_for(0)
    }

    pub fn push(&self, event: UiEvent) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
        }
        self.request_repaint();
    }

    pub fn drain(&self) -> Vec<UiEvent> {
        self.events
            .lock()
            .map(|mut events| std::mem::take(&mut *events))
            .unwrap_or_default()
    }

    pub fn take_rgba_buf(&self) -> Option<Vec<u8>> {
        self.rgba_pool.lock().ok().and_then(|mut pool| pool.pop())
    }

    pub fn recycle_rgba(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 {
            return;
        }
        buf.clear();
        if let Ok(mut pool) = self.rgba_pool.lock() {
            if pool.len() < 4 {
                pool.push(buf);
            }
        }
    }

    pub fn set_picture_for(
        &self,
        session: u64,
        rgba: Vec<u8>,
        width: usize,
        height: usize,
        kind: &str,
        path: &str,
    ) {
        if rgba.len() != width.saturating_mul(height).saturating_mul(4) || width == 0 {
            return;
        }
        let slot = self.slot(session);
        let was_first = !slot.has_any_frame.swap(true, Ordering::AcqRel);
        if let Ok(mut at) = slot.last_frame_at.lock() {
            *at = Some(Instant::now());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let replaced = if let Ok(mut pic_slot) = slot.picture.lock() {
            pic_slot.replace(Picture {
                rgba,
                width,
                height,
                kind: kind.to_string(),
                path: path.to_string(),
                seq,
            })
        } else {
            None
        };
        if let Some(old) = replaced {
            self.recycle_rgba(old.rgba);
        }
        if session == 0
            || session == self.active_desktop_session.load(Ordering::Relaxed)
            || was_first
        {
            self.request_repaint();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_picture(&self, rgba: Vec<u8>, width: usize, height: usize, kind: &str, path: &str) {
        self.set_picture_for(0, rgba, width, height, kind, path);
    }

    pub fn latest_picture_for(&self, session: u64) -> Option<Picture> {
        let slot = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).cloned())?;
        slot.picture.lock().ok().and_then(|mut pic| pic.take())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn latest_picture(&self) -> Option<Picture> {
        self.latest_picture_for(0)
    }

    pub fn last_frame_at_for(&self, session: u64) -> Option<Instant> {
        let slot = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).cloned())?;
        slot.last_frame_at.lock().ok().and_then(|at| *at)
    }

    pub fn clear_picture_for(&self, session: u64) {
        let Some(slot) = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).cloned())
        else {
            return;
        };
        if let Ok(mut at) = slot.last_frame_at.lock() {
            *at = None;
        }
        slot.has_any_frame.store(false, Ordering::Relaxed);
        let old = slot.picture.lock().ok().and_then(|mut p| p.take());
        if let Some(old) = old {
            self.recycle_rgba(old.rgba);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_picture(&self) {
        self.clear_picture_for(0);
    }

    pub fn set_hud_for(&self, session: u64, hud: LiveHud) {
        self.push(UiEvent::Hud { session, hud });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_hud(&self, hud: LiveHud) {
        self.set_hud_for(0, hud);
    }

    pub fn set_cursor_for(&self, session: u64, mut cursor: DeskCursor) {
        cursor.rev = self.cursor_rev.fetch_add(1, Ordering::Relaxed) + 1;
        let slot = self.slot(session);
        if let Ok(mut c) = slot.cursor.lock() {
            *c = cursor;
        }
        if session == 0 || session == self.active_desktop_session.load(Ordering::Relaxed) {
            self.request_repaint();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_cursor(&self, cursor: DeskCursor) {
        self.set_cursor_for(0, cursor);
    }

    pub fn reset_cursor_for(&self, session: u64) {
        let rev = self.cursor_rev.fetch_add(1, Ordering::Relaxed) + 1;
        let slot = self.slot(session);
        if let Ok(mut c) = slot.cursor.lock() {
            *c = DeskCursor {
                rev,
                ..DeskCursor::default()
            };
        };
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_cursor(&self) {
        self.reset_cursor_for(0);
    }

    pub fn latest_cursor_for(&self, session: u64) -> DeskCursor {
        let Some(slot) = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).cloned())
        else {
            return DeskCursor::default();
        };
        slot.cursor
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Return the cursor metadata only if its revision differs from `seen_rev`,
    /// avoiding per-frame RGBA bitmap clones while hovering the desktop canvas.
    pub fn latest_cursor_if_changed_for(&self, session: u64, seen_rev: u64) -> Option<DeskCursor> {
        let slot = self
            .desktop_slots
            .lock()
            .ok()
            .and_then(|map| map.get(&session).cloned())?;
        let guard = slot.cursor.lock().ok()?;
        if guard.rev == seen_rev {
            None
        } else {
            Some(guard.clone())
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn latest_cursor(&self) -> DeskCursor {
        self.latest_cursor_for(0)
    }

    /// Start a new live attempt: later progress stages may update the HUD again.
    pub fn begin_handshake_for(&self, session: u64) {
        self.slot(session)
            .terminal_handshake
            .store(false, Ordering::Relaxed);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn begin_handshake(&self) {
        self.begin_handshake_for(0);
    }

    /// Progress stage. Ignored after a terminal reason has been recorded.
    pub fn set_handshake_for(&self, session: u64, stage: impl Into<String>) {
        let stage = stage.into();
        if handshake_is_cleanup(&stage) {
            return;
        }
        if self
            .slot(session)
            .terminal_handshake
            .load(Ordering::Relaxed)
        {
            return;
        }
        self.push(UiEvent::Handshake { session, stage });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_handshake(&self, stage: impl Into<String>) {
        self.set_handshake_for(0, stage);
    }

    /// Terminal negotiation result. Survives cleanup/close until the next attempt.
    pub fn set_handshake_terminal_for(&self, session: u64, stage: impl Into<String>) {
        self.slot(session)
            .terminal_handshake
            .store(true, Ordering::Relaxed);
        self.push(UiEvent::Handshake {
            session,
            stage: stage.into(),
        });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_handshake_terminal(&self, stage: impl Into<String>) {
        self.set_handshake_terminal_for(0, stage);
    }
}

/// Close/cleanup and routine trickle/keyframe acks belong in the log, not
/// the stats handshake line. Matches the 0910 GUI sequence where
/// `signal close ok 1098ms` overwrote the negotiation failure.
pub fn handshake_is_cleanup(msg: &str) -> bool {
    let lower = msg.trim().to_ascii_lowercase();
    if lower.contains("signal close") {
        return true;
    }
    let routine = lower.starts_with("signal ice") || lower.starts_with("signal keyframe");
    routine && !lower.contains("error") && !lower.contains("fallback")
}

/// Stills refresh rate from actual JPEG publish times.
///
/// Needs at least two samples spanning 20ms. Otherwise `None` so the
/// Session stats popover can show `stills  n/a` instead of a fake `fps  0.0`.
pub fn stills_rate_hz(times: &[Instant]) -> Option<f32> {
    let (first, last) = match (times.first(), times.last()) {
        (Some(first), Some(last)) if times.len() >= 2 => (*first, *last),
        _ => return None,
    };
    let span = last.saturating_duration_since(first);
    if span < Duration::from_millis(20) {
        return None;
    }
    Some((times.len() - 1) as f32 / span.as_secs_f32())
}

/// Bounded renegotiation after a soft WebRTC miss.
///
/// JPEG stills stay on the relay the whole time (the analogue of
/// Tailscale starting on DERP and upgrading). This is not a media
/// TURN/DERP substitute and does not claim hard-NAT traversal.
/// Production uses three attempts, 12s ICE wait each, then 3s and 6s
/// backoffs, with a session offer budget so a flapping path cannot
/// hammer a node.
#[derive(Clone, Debug)]
pub struct LiveSchedule {
    pub attempt_max: u32,
    pub ice_wait: Duration,
    pub backoff: Vec<Duration>,
    pub offer_budget: u32,
}

impl Default for LiveSchedule {
    fn default() -> Self {
        Self {
            attempt_max: 3,
            ice_wait: Duration::from_secs(12),
            backoff: vec![Duration::from_secs(3), Duration::from_secs(6)],
            offer_budget: 6,
        }
    }
}

impl LiveSchedule {
    /// Single attempt, same 12s wait as 0938/0951. Used by older
    /// one-shot harness tests so they do not grow to 3×12s.
    pub fn once() -> Self {
        Self {
            attempt_max: 1,
            ice_wait: Duration::from_secs(12),
            backoff: Vec::new(),
            offer_budget: 1,
        }
    }
}

/// Backoff after `failed_in_streak` soft failures (1-based). `None`
/// means the streak is exhausted and retries must stop.
pub fn live_retry_backoff(schedule: &LiveSchedule, failed_in_streak: u32) -> Option<Duration> {
    if failed_in_streak == 0 || failed_in_streak >= schedule.attempt_max {
        return None;
    }
    schedule
        .backoff
        .get((failed_in_streak - 1) as usize)
        .copied()
}

fn wait_interruptible(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let slice = Duration::from_millis(50);
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        std::thread::sleep(slice.min(remain));
    }
    !stop.load(Ordering::Relaxed)
}

struct TracingSignal {
    inner: Arc<dyn Signal>,
    on_stage: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Signal for TracingSignal {
    fn signal(&self, payload: &Value) -> Result<Value, String> {
        let action = payload
            .get("action")
            .and_then(|value| value.as_str())
            .unwrap_or("signal");
        let sdp_len = payload
            .get("sdp")
            .and_then(|value| value.as_str())
            .map(str::len);
        let extra = match sdp_len {
            Some(n) => format!(" sdp_len={n}"),
            None => String::new(),
        };
        let sent = format!("signal {action} sent{extra}");
        eprintln!("agentlink live-webrtc: {sent}");
        (self.on_stage)(&sent);
        let started = Instant::now();
        let result = self.inner.signal(payload);
        let ms = started.elapsed().as_millis();
        match &result {
            Ok(value) if is_screenshot_fallback(value) => {
                let msg = format!("signal {action} screenshot-fallback {ms}ms");
                eprintln!("agentlink live-webrtc: {msg}");
                (self.on_stage)(&msg);
            }
            Ok(value) => {
                let answer_sdp = value
                    .get("sdp")
                    .and_then(|item| item.as_str())
                    .map(str::len);
                let session_len = value
                    .get("session_id")
                    .and_then(|item| item.as_str())
                    .map(str::len)
                    .unwrap_or(0);
                let detail = match answer_sdp {
                    Some(n) => format!(" sdp_len={n} session_len={session_len}"),
                    None => String::new(),
                };
                let msg = format!("signal {action} ok {ms}ms{detail}");
                eprintln!("agentlink live-webrtc: {msg}");
                (self.on_stage)(&msg);
            }
            Err(err) => {
                let msg = format!("signal {action} error {ms}ms: {err}");
                eprintln!("agentlink live-webrtc: {msg}");
                (self.on_stage)(&msg);
            }
        }
        result
    }
}

struct ClientSignal {
    client: Arc<Client>,
    handle: tokio::runtime::Handle,
    node: String,
}

impl Signal for ClientSignal {
    fn signal(&self, payload: &Value) -> Result<Value, String> {
        let client = Arc::clone(&self.client);
        let node = self.node.clone();
        let payload = payload.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.handle.spawn(async move {
            let result = tokio::time::timeout(
                Duration::from_secs(25),
                client.call_op(
                    &node,
                    Op::Extension {
                        name: PHASE3_WEBRTC_SIGNAL.to_string(),
                        payload,
                    },
                ),
            )
            .await;
            let mapped = match result {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err("webrtc_signal timed out".into()),
            };
            let _ = tx.send(mapped);
        });
        rx.recv()
            .map_err(|_| "client runtime stopped".to_string())?
    }
}

struct Live {
    stop: Arc<AtomicBool>,
    viewer: Arc<Mutex<Option<Arc<Viewer>>>>,
    /// True once the WebRTC `input` DataChannel has accepted at least one message.
    /// Before this flips true (during ICE connect while JPEG stills are live),
    /// input routes via relay `inject_input` fallback (`DESK-12`). Once true,
    /// `should_extension_fallback(true, ..)` prevents route-switch reordering.
    dc_ready: Arc<AtomicBool>,
}

type ClientSlot = Arc<tokio::sync::Mutex<Option<Arc<Client>>>>;
type LiveHolder = Arc<Mutex<HashMap<u64, (Option<Live>, Option<tokio::task::JoinHandle<()>>)>>>;

enum PtyEntry {
    Opening {
        pending_writes: Vec<(Vec<u8>, Option<u64>)>,
        pending_resize: Option<(u16, u16)>,
    },
    Live(UnboundedSender<PtyCmd>),
}

#[derive(Default)]
struct PtyHub {
    active_gen: u64,
    sessions: HashMap<u64, PtyEntry>,
}

impl PtyHub {
    fn close_all(&mut self) -> Vec<UnboundedSender<PtyCmd>> {
        self.active_gen = 0;
        let drained: Vec<_> = self.sessions.drain().collect();
        drained
            .into_iter()
            .filter_map(|(_, entry)| match entry {
                PtyEntry::Live(tx) => Some(tx),
                PtyEntry::Opening { .. } => None,
            })
            .collect()
    }
}

struct QueuedInput {
    session: u64,
    node: String,
    live: String,
    inject: String,
    barrier: bool,
}

#[derive(Default)]
struct SessionInputQueues {
    closed: bool,
    queues: HashMap<u64, OrderedControlQueue<QueuedInput>>,
    cursor: usize,
}

impl SessionInputQueues {
    fn enqueue(&mut self, session: u64, kind: ControlKind, item: QueuedInput) {
        if self.closed {
            return;
        }
        let q = self
            .queues
            .entry(session)
            .or_insert_with(|| OrderedControlQueue::new(256));
        let _ = q.enqueue(kind, item);
    }

    fn pop(&mut self) -> Option<(ControlKind, QueuedInput)> {
        let keys: Vec<u64> = self.queues.keys().copied().collect();
        if keys.is_empty() {
            return None;
        }
        for offset in 0..keys.len() {
            let idx = (self.cursor + offset) % keys.len();
            let key = keys[idx];
            if let Some(q) = self.queues.get_mut(&key) {
                if let Some(item) = q.pop() {
                    self.cursor = (idx + 1) % keys.len();
                    return Some(item);
                }
            }
        }
        None
    }

    fn close(&mut self) {
        self.closed = true;
        for q in self.queues.values_mut() {
            q.close();
        }
    }
}

fn close_live_pair(pair: (Option<Live>, Option<tokio::task::JoinHandle<()>>)) {
    let (live, shots) = pair;
    if let Some(session) = live {
        session.stop.store(true, Ordering::Relaxed);
        if let Ok(slot) = session.viewer.lock() {
            if let Some(viewer) = slot.as_ref().cloned() {
                drop(slot);
                tokio::spawn(async move {
                    viewer.close_async().await;
                });
            }
        }
    }
    if let Some(task) = shots {
        task.abort();
    }
}

fn stop_live_session(holder: &LiveHolder, shared: &Shared, session: u64) {
    shared.bump_live_gen_for(session);
    shared.clear_picture_for(session);
    let removed = holder
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&session));
    if let Some(pair) = removed {
        close_live_pair(pair);
    }
}

fn stop_all_live_sessions(holder: &LiveHolder, shared: &Shared) {
    shared.clear_all_desktop_slots();
    let drained: Vec<_> = holder
        .lock()
        .map(|mut map| map.drain().map(|(_, pair)| pair).collect())
        .unwrap_or_default();
    for pair in drained {
        close_live_pair(pair);
    }
}

fn pty_write_for(
    pty_hub: &Arc<Mutex<PtyHub>>,
    shared: &Shared,
    gen: Option<u64>,
    data: Vec<u8>,
    input_seq: Option<u64>,
) {
    let mut closed_gen = None;
    if let Ok(mut hub) = pty_hub.lock() {
        let target_gen = gen.unwrap_or(hub.active_gen);
        if let Some(entry) = hub.sessions.get_mut(&target_gen) {
            match entry {
                PtyEntry::Opening { pending_writes, .. } => {
                    if pending_writes.len() < 256 {
                        pending_writes.push((data, input_seq));
                    }
                }
                PtyEntry::Live(tx) => {
                    if tx.send(PtyCmd::Write(data, input_seq)).is_err() {
                        hub.sessions.remove(&target_gen);
                        if hub.active_gen == target_gen {
                            hub.active_gen = 0;
                        }
                        if target_gen != 0 {
                            closed_gen = Some(target_gen);
                        }
                    }
                }
            }
        }
    }
    if let Some(gen) = closed_gen {
        shared.push(UiEvent::PtyFailed {
            gen,
            message: "Shell session is no longer active; reopen shell to continue.".into(),
        });
        shared.push(UiEvent::PtyDone { gen });
    }
}

fn pty_resize_for(pty_hub: &Arc<Mutex<PtyHub>>, gen: Option<u64>, rows: u16, cols: u16) {
    if let Ok(mut hub) = pty_hub.lock() {
        let target_gen = gen.unwrap_or(hub.active_gen);
        if let Some(entry) = hub.sessions.get_mut(&target_gen) {
            match entry {
                PtyEntry::Opening { pending_resize, .. } => {
                    *pending_resize = Some((rows, cols));
                }
                PtyEntry::Live(tx) => {
                    let _ = tx.send(PtyCmd::Resize(rows, cols));
                }
            }
        }
    }
}

fn pty_probe_for(pty_hub: &Arc<Mutex<PtyHub>>, gen: Option<u64>) {
    if let Ok(hub) = pty_hub.lock() {
        let target_gen = gen.unwrap_or(hub.active_gen);
        if let Some(PtyEntry::Live(tx)) = hub.sessions.get(&target_gen) {
            let _ = tx.send(PtyCmd::Probe);
        }
    }
}

fn pty_close_gen(pty_hub: &Arc<Mutex<PtyHub>>, gen: Option<u64>) {
    let removed = pty_hub.lock().ok().and_then(|mut hub| {
        let target_gen = gen.unwrap_or(hub.active_gen);
        if hub.active_gen == target_gen {
            hub.active_gen = 0;
        }
        match hub.sessions.remove(&target_gen) {
            Some(PtyEntry::Live(tx)) => Some(tx),
            _ => None,
        }
    });
    if let Some(tx) = removed {
        tokio::spawn(async move {
            let mut slot = Some(tx);
            close_pty(&mut slot).await;
        });
    }
}

async fn slot_ensure_client(
    slot: &ClientSlot,
    config_dir: &std::path::Path,
    force: bool,
) -> Result<Arc<Client>, String> {
    let mut guard = slot.lock().await;
    ensure_worker_client(&mut guard, config_dir, force).await
}

async fn slot_clear_if_same(slot: &ClientSlot, dead: &Arc<Client>) {
    let mut guard = slot.lock().await;
    if let Some(current) = guard.as_ref() {
        if Arc::ptr_eq(current, dead) {
            *guard = None;
        }
    }
}

async fn slot_run_idempotent<T, OpFn>(
    slot: &ClientSlot,
    config_dir: &std::path::Path,
    mut op: OpFn,
) -> Result<(T, bool), String>
where
    OpFn: FnMut(
        Arc<Client>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send>>,
{
    let current = slot_ensure_client(slot, config_dir, false).await?;
    match op(Arc::clone(&current)).await {
        Ok(value) => Ok((value, false)),
        Err(err) if super::model::session_needs_rebootstrap(&err) => {
            slot_clear_if_same(slot, &current).await;
            let next = slot_ensure_client(slot, config_dir, true).await?;
            let value = op(next).await?;
            Ok((value, true))
        }
        Err(err) => Err(err),
    }
}

async fn slot_run_non_idempotent<T, OpFn>(
    slot: &ClientSlot,
    config_dir: &std::path::Path,
    action_label: &'static str,
    op: OpFn,
) -> Result<T, String>
where
    OpFn: FnOnce(
        Arc<Client>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send>>,
{
    let current = slot_ensure_client(slot, config_dir, false).await?;
    match op(Arc::clone(&current)).await {
        Ok(value) => Ok(value),
        Err(err) => {
            let dead_after = !current.is_alive();
            let transport_lost = super::model::session_needs_rebootstrap(&err)
                || (dead_after && err.to_ascii_lowercase().contains("session expired"));
            if dead_after || super::model::session_needs_rebootstrap(&err) {
                slot_clear_if_same(slot, &current).await;
            }
            if transport_lost {
                Err(format!(
                    "Connection closed before confirming {action_label} ({err}); outcome is unknown and was not automatically retried to avoid duplicate execution."
                ))
            } else {
                Err(err)
            }
        }
    }
}

async fn refresh_with_rebootstrap(
    slot: &ClientSlot,
    config_dir: &std::path::Path,
    shared: &Shared,
) {
    match slot_run_idempotent(slot, config_dir, |current| {
        Box::pin(async move {
            let mut nodes = current.list_nodes().await.map_err(|err| err.to_string())?;
            nodes.sort_by(|left, right| {
                right
                    .online
                    .cmp(&left.online)
                    .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            });
            let pins = current.node_pin_warnings();
            Ok((nodes, pins))
        })
    })
    .await
    {
        Ok(((nodes, pins), _)) => {
            if !pins.is_empty() {
                shared.push(UiEvent::Pins(pins));
            }
            shared.push(UiEvent::Nodes(nodes));
        }
        Err(err) => shared.push(UiEvent::Failed(err)),
    }
}

pub fn run(mut rx: UnboundedReceiver<Cmd>, shared: Arc<Shared>, config_dir: std::path::PathBuf) {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("agentlink-controller")
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            shared.push(UiEvent::Failed(err.to_string()));
            return;
        }
    };
    runtime.block_on(async move {
        let client_slot: ClientSlot = Arc::new(tokio::sync::Mutex::new(None));
        let pty_hub: Arc<Mutex<PtyHub>> = Arc::new(Mutex::new(PtyHub::default()));
        let live_holder: LiveHolder = Arc::new(Mutex::new(HashMap::new()));
        let clipboard_sync_enabled = Arc::new(AtomicBool::new(false));

        // Dedicated fast-lane ordered input consumer (`DESK-11`, `DESK-12`, `ordered_send`).
        let input_queue: Arc<Mutex<SessionInputQueues>> =
            Arc::new(Mutex::new(SessionInputQueues::default()));
        let input_notify = Arc::new(Notify::new());
        let input_closed = Arc::new(AtomicBool::new(false));
        let input_task = {
            let input_queue = Arc::clone(&input_queue);
            let input_notify = Arc::clone(&input_notify);
            let input_closed = Arc::clone(&input_closed);
            let live_holder = Arc::clone(&live_holder);
            let client_slot = Arc::clone(&client_slot);
            let config_dir = config_dir.clone();
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                loop {
                    let notified = input_notify.notified();
                    let next = {
                        let mut q = input_queue.lock().unwrap_or_else(|e| e.into_inner());
                        q.pop()
                    };
                    let Some((_kind, item)) = next else {
                        if input_closed.load(Ordering::Acquire) {
                            break;
                        }
                        notified.await;
                        continue;
                    };
                    let live_pair = live_holder.lock().ok().and_then(|map| {
                        let session = map.get(&item.session)?.0.as_ref()?;
                        let viewer = session.viewer.lock().ok()?.clone()?;
                        Some((viewer, Arc::clone(&session.dc_ready)))
                    });
                    let mut use_extension = true;
                    if let Some((viewer, dc_ready)) = live_pair {
                        let already_open = dc_ready.load(Ordering::Acquire);
                        let sent = if item.barrier {
                            viewer.send_control_barrier(&item.live).await
                        } else {
                            viewer.send_control_move(&item.live)
                        };
                        if sent {
                            if !already_open {
                                dc_ready.store(true, Ordering::Release);
                            }
                            use_extension = false;
                        } else {
                            // Once the WebRTC DataChannel has opened, never switch back
                            // to relay Extension on saturation (reordering barrier).
                            // While ICE is still connecting (!already_open) and JPEG stills
                            // are live, fall back to relay inject_input (`DESK-12`).
                            let err = if already_open {
                                EnqueueError::BarrierBlocked
                            } else {
                                EnqueueError::Closed
                            };
                            use_extension = should_extension_fallback(already_open, &err);
                        }
                    }
                    if use_extension {
                        let payload = serde_json::from_str(&item.inject).unwrap_or(json!({}));
                        let node_arg = item.node;
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "sending input",
                            |current| {
                                let node = node_arg.clone();
                                let payload = payload.clone();
                                Box::pin(async move {
                                    current
                                        .call_op(
                                            &node,
                                            Op::Extension {
                                                name: PHASE2_INJECT_INPUT.to_string(),
                                                payload,
                                            },
                                        )
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(_) => {}
                            Err(err) if err == "Sign in first." => {}
                            Err(err) => shared.push(UiEvent::DesktopFailed {
                                session: item.session,
                                message: err,
                            }),
                        }
                    }
                }
            })
        };

        loop {
            let Some(cmd) = rx.recv().await else {
                break;
            };
            match cmd {
                Cmd::Bootstrap => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        diag_client(
                            &config_dir,
                            "bootstrap_begin",
                            Some("Bootstrap"),
                            None,
                            None,
                        );
                        let mut guard = client_slot.lock().await;
                        match saved_client(&config_dir).await {
                            Ok(Some((next, user))) => {
                                diag_client(
                                    &config_dir,
                                    "bootstrap_ok",
                                    Some("Bootstrap"),
                                    Some(next.as_ref()),
                                    None,
                                );
                                *guard = Some(next);
                                drop(guard);
                                shared.push(UiEvent::Ready { user: Some(user) });
                                refresh_with_rebootstrap(&client_slot, &config_dir, &shared).await;
                            }
                            Ok(None) => {
                                drop(guard);
                                diag_client(
                                    &config_dir,
                                    "bootstrap_none",
                                    Some("Bootstrap"),
                                    None,
                                    None,
                                );
                                shared.push(UiEvent::Ready { user: None });
                            }
                            Err(err) => {
                                drop(guard);
                                shared.push(UiEvent::Ready { user: None });
                                shared.push(UiEvent::Failed(err));
                            }
                        }
                    });
                }
                Cmd::Login {
                    username,
                    password,
                    totp,
                    relay,
                    pin,
                    trust,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let mut guard = client_slot.lock().await;
                        match sign_in(
                            &config_dir,
                            &username,
                            &password,
                            &totp,
                            &relay,
                            &pin,
                            &trust,
                        )
                        .await
                        {
                            Ok((next, user)) => {
                                *guard = Some(next);
                                drop(guard);
                                shared.push(UiEvent::Ready {
                                    user: Some(user.clone()),
                                });
                                shared.push(UiEvent::Notice(format!("Signed in as {user}")));
                                refresh_with_rebootstrap(&client_slot, &config_dir, &shared).await;
                            }
                            Err(err) => {
                                drop(guard);
                                if super::model::asks_for_totp(&err) {
                                    shared.push(UiEvent::TotpRequired(err));
                                } else {
                                    shared.push(UiEvent::Failed(err));
                                }
                            }
                        }
                    });
                }
                Cmd::Logout => {
                    // Immediate local teardown — never blocked by slow RPCs.
                    stop_all_live_sessions(&live_holder, &shared);
                    let to_close = pty_hub
                        .lock()
                        .map(|mut hub| hub.close_all())
                        .unwrap_or_default();
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        for tx in to_close {
                            let mut slot = Some(tx);
                            close_pty(&mut slot).await;
                        }
                        {
                            let mut guard = client_slot.lock().await;
                            *guard = None;
                        }
                        if let Err(err) = crate::tray::sign_out(&config_dir).await {
                            shared.push(UiEvent::Failed(err.to_string()));
                        }
                        shared.push(UiEvent::Ready { user: None });
                        shared.push(UiEvent::Notice("Signed out".into()));
                    });
                }
                Cmd::Refresh => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        refresh_with_rebootstrap(&client_slot, &config_dir, &shared).await;
                    });
                }
                Cmd::PtyOpen {
                    node,
                    rows,
                    cols,
                    gen,
                } => {
                    // Register Opening slot synchronously so immediate PtyWrite commands
                    // buffer instead of dropping while `open_pty` is in flight (`TERM-08`).
                    if let Ok(mut hub) = pty_hub.lock() {
                        hub.active_gen = gen;
                        hub.sessions.insert(
                            gen,
                            PtyEntry::Opening {
                                pending_writes: Vec::new(),
                                pending_resize: None,
                            },
                        );
                    }
                    let client_slot = Arc::clone(&client_slot);
                    let pty_hub = Arc::clone(&pty_hub);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "opening terminal session",
                            |current| {
                                let node = node_arg.clone();
                                Box::pin(async move {
                                    current
                                        .open_pty(&node, None, None, rows, cols)
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(session) => {
                                let pending = pty_hub.lock().ok().and_then(|mut hub| {
                                    match hub.sessions.get(&gen) {
                                        Some(PtyEntry::Opening { .. }) => {
                                            match hub.sessions.remove(&gen) {
                                                Some(PtyEntry::Opening {
                                                    pending_writes,
                                                    pending_resize,
                                                }) => Some((pending_writes, pending_resize)),
                                                _ => None,
                                            }
                                        }
                                        _ => None,
                                    }
                                });
                                let Some((pending_writes, pending_resize)) = pending else {
                                    let _ = session.close().await;
                                    return;
                                };
                                let tx = spawn_pty(
                                    session,
                                    Arc::clone(&shared),
                                    gen,
                                    (rows, cols),
                                );
                                if let Some((r, c)) = pending_resize {
                                    let _ = tx.send(PtyCmd::Resize(r, c));
                                }
                                for (chunk, seq) in pending_writes {
                                    let _ = tx.send(PtyCmd::Write(chunk, seq));
                                }
                                if let Ok(mut hub) = pty_hub.lock() {
                                    hub.sessions.insert(gen, PtyEntry::Live(tx));
                                }
                            }
                            Err(err) => {
                                if let Ok(mut hub) = pty_hub.lock() {
                                    hub.sessions.remove(&gen);
                                }
                                shared.push(UiEvent::PtyFailed { gen, message: err });
                                shared.push(UiEvent::PtyDone { gen });
                            }
                        }
                    });
                }
                Cmd::PtySelect { gen } => {
                    if let Ok(mut hub) = pty_hub.lock() {
                        hub.active_gen = gen;
                    }
                }
                Cmd::PtyCloseGen { gen } => {
                    pty_close_gen(&pty_hub, Some(gen));
                }
                Cmd::PtyWrite { data } => {
                    pty_write_for(&pty_hub, &shared, None, data, None);
                }
                Cmd::PtyWriteGen {
                    gen,
                    data,
                    input_seq,
                } => {
                    pty_write_for(&pty_hub, &shared, Some(gen), data, input_seq);
                }
                Cmd::PtyResize { rows, cols } => {
                    pty_resize_for(&pty_hub, None, rows, cols);
                }
                Cmd::PtyResizeGen { gen, rows, cols } => {
                    pty_resize_for(&pty_hub, Some(gen), rows, cols);
                }
                Cmd::PtyProbe => {
                    pty_probe_for(&pty_hub, None);
                }
                Cmd::PtyProbeGen { gen } => {
                    pty_probe_for(&pty_hub, Some(gen));
                }
                Cmd::PtyClose => {
                    pty_close_gen(&pty_hub, None);
                }
                Cmd::PtyCloseAll => {
                    let to_close = pty_hub
                        .lock()
                        .map(|mut hub| hub.close_all())
                        .unwrap_or_default();
                    if !to_close.is_empty() {
                        tokio::spawn(async move {
                            for tx in to_close {
                                let mut slot = Some(tx);
                                close_pty(&mut slot).await;
                            }
                        });
                    }
                }
                Cmd::List {
                    session,
                    node,
                    path,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        let path_arg = path.clone();
                        match slot_run_idempotent(&client_slot, &config_dir, |current| {
                            let node = node_arg.clone();
                            let path = path_arg.clone();
                            Box::pin(async move {
                                current
                                    .list_dir(&node, &path)
                                    .await
                                    .map_err(|err| err.to_string())
                            })
                        })
                        .await
                        {
                            Ok((entries, _)) => shared.push(UiEvent::Dir {
                                session,
                                path,
                                entries,
                            }),
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Read {
                    session,
                    node,
                    path,
                    size_hint,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        let path_arg = path.clone();
                        // Read up to 256 KiB + 1 byte so oversized files are always detected
                        // even when `size_hint` was unavailable (`DESK-02`).
                        let max_probe = (MAX_EDITABLE_FILE_BYTES + 1) as u32;
                        match slot_run_idempotent(&client_slot, &config_dir, |current| {
                            let node = node_arg.clone();
                            let path = path_arg.clone();
                            Box::pin(async move {
                                let total = match size_hint {
                                    Some(sz) => Some(sz),
                                    None => current.stat(&node, &path).await.ok().map(|s| s.size),
                                };
                                let bytes = current
                                    .read_file(&node, &path, 0, max_probe)
                                    .await
                                    .map_err(|err| err.to_string())?;
                                Ok((bytes, total))
                            })
                        })
                        .await
                        {
                            Ok(((bytes, total_size), _)) => {
                                let loaded = inspect_file_for_editor(path, &bytes, total_size);
                                shared.push(UiEvent::File {
                                    session,
                                    file: loaded,
                                });
                            }
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Write {
                    session,
                    node,
                    path,
                    text,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        let path_arg = path.clone();
                        let text_arg = text.clone();
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "saving file",
                            |current| {
                                let node = node_arg.clone();
                                let path = path_arg.clone();
                                let text = text_arg.clone();
                                Box::pin(async move {
                                    current
                                        .write_file(&node, &path, text.as_bytes())
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(()) => {
                                let len = text.len() as u64;
                                shared.push(UiEvent::FilesNotice {
                                    session,
                                    message: format!("Saved {path}"),
                                });
                                shared.push(UiEvent::File {
                                    session,
                                    file: LoadedFile {
                                        path,
                                        text,
                                        read_only: false,
                                        read_only_reason: None,
                                        total_size: Some(len),
                                    },
                                });
                            }
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Upload {
                    session,
                    node,
                    local_path,
                    remote_path,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let parent = super::model::parent_path(&remote_path);
                        let node_arg = node.clone();
                        let local_arg = local_path.clone();
                        let remote_arg = remote_path.clone();
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "uploading file",
                            |current| {
                                let node = node_arg.clone();
                                let local = local_arg.clone();
                                let remote = remote_arg.clone();
                                Box::pin(async move {
                                    let file = std::fs::File::open(&local)
                                        .map_err(|err| format!("open {}: {err}", local.display()))?;
                                    current
                                        .write_file_from(&node, &remote, file)
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(bytes) => {
                                shared.push(UiEvent::FilesNotice {
                                    session,
                                    message: format!("Uploaded {remote_path} ({bytes} bytes)"),
                                });
                                let parent_arg = parent.clone();
                                if let Ok((entries, _)) =
                                    slot_run_idempotent(&client_slot, &config_dir, |current| {
                                        let node = node.clone();
                                        let parent = parent_arg.clone();
                                        Box::pin(async move {
                                            current
                                                .list_dir(&node, &parent)
                                                .await
                                                .map_err(|err| err.to_string())
                                        })
                                    })
                                    .await
                                {
                                    shared.push(UiEvent::Dir {
                                        session,
                                        path: parent,
                                        entries,
                                    });
                                }
                            }
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Download {
                    session,
                    node,
                    remote_path,
                    local_path,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        let remote_arg = remote_path.clone();
                        let local_arg = local_path.clone();
                        match slot_run_idempotent(&client_slot, &config_dir, |current| {
                            let node = node_arg.clone();
                            let remote = remote_arg.clone();
                            let local = local_arg.clone();
                            Box::pin(async move {
                                if let Some(parent) = local.parent() {
                                    if !parent.as_os_str().is_empty() {
                                        std::fs::create_dir_all(parent)
                                            .map_err(|err| err.to_string())?;
                                    }
                                }
                                let file = std::fs::File::create(&local)
                                    .map_err(|err| format!("create {}: {err}", local.display()))?;
                                current
                                    .read_file_to(&node, &remote, file)
                                    .await
                                    .map_err(|err| err.to_string())
                            })
                        })
                        .await
                        {
                            Ok((bytes, _)) => shared.push(UiEvent::FilesNotice {
                                session,
                                message: format!(
                                    "Downloaded {} ({bytes} bytes)",
                                    local_path.display()
                                ),
                            }),
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Mkdir {
                    session,
                    node,
                    path,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let parent = super::model::parent_path(&path);
                        let node_arg = node.clone();
                        let path_arg = path;
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "creating folder",
                            |current| {
                                let node = node_arg.clone();
                                let path = path_arg.clone();
                                Box::pin(async move {
                                    current
                                        .mkdir(&node, &path, true)
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(()) => {
                                let parent_arg = parent.clone();
                                match slot_run_idempotent(&client_slot, &config_dir, |current| {
                                    let node = node.clone();
                                    let parent = parent_arg.clone();
                                    Box::pin(async move {
                                        current
                                            .list_dir(&node, &parent)
                                            .await
                                            .map_err(|err| err.to_string())
                                    })
                                })
                                .await
                                {
                                    Ok((entries, _)) => shared.push(UiEvent::Dir {
                                        session,
                                        path: parent,
                                        entries,
                                    }),
                                    Err(err) => shared.push(UiEvent::FilesFailed {
                                        session,
                                        message: err,
                                    }),
                                }
                            }
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Remove {
                    session,
                    node,
                    path,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let parent = super::model::parent_path(&path);
                        let node_arg = node.clone();
                        let path_arg = path;
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "removing path",
                            |current| {
                                let node = node_arg.clone();
                                let path = path_arg.clone();
                                Box::pin(async move {
                                    current
                                        .remove(&node, &path, false)
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(()) => {
                                let parent_arg = parent.clone();
                                match slot_run_idempotent(&client_slot, &config_dir, |current| {
                                    let node = node.clone();
                                    let parent = parent_arg.clone();
                                    Box::pin(async move {
                                        current
                                            .list_dir(&node, &parent)
                                            .await
                                            .map_err(|err| err.to_string())
                                    })
                                })
                                .await
                                {
                                    Ok((entries, _)) => shared.push(UiEvent::Dir {
                                        session,
                                        path: parent,
                                        entries,
                                    }),
                                    Err(err) => shared.push(UiEvent::FilesFailed {
                                        session,
                                        message: err,
                                    }),
                                }
                            }
                            Err(err) => shared.push(UiEvent::FilesFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Live {
                    session,
                    node,
                    control,
                    monitor,
                    quality,
                    scale,
                    max_fps,
                    retry,
                } => {
                    stop_live_session(&live_holder, &shared, session);
                    let live_gen = shared.current_live_gen_for(session);
                    let global_epoch = shared.current_global_live_epoch();
                    let client_slot = Arc::clone(&client_slot);
                    let live_holder = Arc::clone(&live_holder);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    let clipboard_sync_enabled = Arc::clone(&clipboard_sync_enabled);
                    tokio::spawn(async move {
                        let current = match slot_ensure_client(&client_slot, &config_dir, false)
                            .await
                        {
                            Ok(current) => current,
                            Err(err) => {
                                diag_client(&config_dir, "live_ensure_err", Some("Live"), None, None);
                                if shared.current_live_gen_for(session) == live_gen
                                    && shared.current_global_live_epoch() == global_epoch
                                {
                                    shared.push(UiEvent::DesktopFailed {
                                        session,
                                        message: err,
                                    });
                                }
                                return;
                            }
                        };
                        if shared.current_live_gen_for(session) != live_gen
                            || shared.current_global_live_epoch() != global_epoch
                        {
                            return;
                        }
                        diag_client(
                            &config_dir,
                            if retry { "retry" } else { "live_ensure_ok" },
                            Some("Live"),
                            Some(current.as_ref()),
                            None,
                        );
                        shared.push(UiEvent::Link {
                            session,
                            label: if control {
                                "connecting · control".into()
                            } else {
                                "connecting · view".into()
                            },
                        });
                        let started = start_live_with_config(
                            current,
                            config_dir,
                            node,
                            control,
                            monitor,
                            quality,
                            scale,
                            max_fps,
                            Arc::clone(&shared),
                            session,
                            live_gen,
                            clipboard_sync_enabled,
                        );
                        if shared.current_live_gen_for(session) != live_gen
                            || shared.current_global_live_epoch() != global_epoch
                        {
                            started.live.stop.store(true, Ordering::Relaxed);
                            started.shots.abort();
                            return;
                        }
                        if let Ok(mut map) = live_holder.lock() {
                            map.insert(session, (Some(started.live), Some(started.shots)));
                        }
                    });
                }
                Cmd::LiveStopSession { session } => {
                    stop_live_session(&live_holder, &shared, session);
                    shared.remove_desktop_slot(session);
                    if let Ok(mut q) = input_queue.lock() {
                        q.queues.remove(&session);
                    }
                    shared.set_hud_for(session, LiveHud::default());
                    shared.push(UiEvent::Link {
                        session,
                        label: "disconnected".into(),
                    });
                }
                Cmd::LiveStop => {
                    stop_all_live_sessions(&live_holder, &shared);
                    if let Ok(mut q) = input_queue.lock() {
                        q.queues.clear();
                    }
                    shared.push(UiEvent::Link {
                        session: 0,
                        label: "relay".into(),
                    });
                }
                Cmd::ClipboardSync { enabled } => {
                    clipboard_sync_enabled.store(enabled, Ordering::Relaxed);
                }
                Cmd::Input {
                    session,
                    node,
                    live: body,
                    inject,
                    barrier,
                } => {
                    let kind = if barrier {
                        ControlKind::Barrier
                    } else {
                        ControlKind::Move
                    };
                    if let Ok(mut q) = input_queue.lock() {
                        q.enqueue(
                            session,
                            kind,
                            QueuedInput {
                                session,
                                node,
                                live: body,
                                inject,
                                barrier,
                            },
                        );
                    }
                    input_notify.notify_one();
                }
                Cmd::Monitors {
                    session,
                    node,
                    retry,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        diag_client(
                            &config_dir,
                            if retry { "retry" } else { "cmd" },
                            Some("Monitors"),
                            None,
                            None,
                        );
                        match slot_run_idempotent(&client_slot, &config_dir, |current| {
                            let node = node.clone();
                            Box::pin(async move { list_monitors(&current, &node).await })
                        })
                        .await
                        {
                            Ok((monitors, reconnected)) => {
                                diag_client(
                                    &config_dir,
                                    "monitors_ok",
                                    Some("Monitors"),
                                    None,
                                    Some(reconnected),
                                );
                                if reconnected {
                                    shared.push(UiEvent::DesktopNotice {
                                        session,
                                        message: "Reconnected after a closed relay session.".into(),
                                    });
                                }
                                shared.push(UiEvent::Monitors { session, monitors });
                            }
                            Err(err) => {
                                diag_client(
                                    &config_dir,
                                    "monitors_err",
                                    Some("Monitors"),
                                    None,
                                    None,
                                );
                                shared.push(UiEvent::DesktopFailed {
                                    session,
                                    message: err,
                                });
                            }
                        }
                    });
                }
                Cmd::Clipboard {
                    session,
                    node,
                    text,
                } => {
                    let live_holder = Arc::clone(&live_holder);
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let body = json!({"type": "clipboard", "text": text}).to_string();
                        let viewer = live_holder.lock().ok().and_then(|map| {
                            map.get(&session)
                                .and_then(|pair| pair.0.as_ref())
                                .and_then(|live| live.viewer.lock().ok())
                                .and_then(|v| v.clone())
                        });
                        let sent_rtc = match viewer {
                            Some(viewer) => viewer.send_control_barrier(&body).await,
                            None => false,
                        };
                        if sent_rtc {
                            shared.push(UiEvent::DesktopNotice {
                                session,
                                message: "Clipboard sent to the machine.".into(),
                            });
                            return;
                        }
                        // Fallback to relay inject_input clipboard in JPEG mode (`DESK-18`).
                        let payload = json!({"action": "clipboard", "text": text});
                        match slot_run_non_idempotent(
                            &client_slot,
                            &config_dir,
                            "sending clipboard",
                            |current| {
                                let node = node.clone();
                                let payload = payload.clone();
                                Box::pin(async move {
                                    current
                                        .call_op(
                                            &node,
                                            Op::Extension {
                                                name: PHASE2_INJECT_INPUT.to_string(),
                                                payload,
                                            },
                                        )
                                        .await
                                        .map_err(|err| err.to_string())
                                })
                            },
                        )
                        .await
                        {
                            Ok(_) => shared.push(UiEvent::DesktopNotice {
                                session,
                                message: "Clipboard sent to the machine.".into(),
                            }),
                            Err(err) => shared.push(UiEvent::DesktopFailed {
                                session,
                                message: format!("Clipboard send failed: {err}"),
                            }),
                        }
                    });
                }
                Cmd::Shot {
                    session,
                    node,
                    path,
                    monitor,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        let node_arg = node;
                        let path_arg = path;
                        match slot_run_idempotent(&client_slot, &config_dir, |current| {
                            let node = node_arg.clone();
                            let path = path_arg.clone();
                            Box::pin(async move {
                                save_screenshot(&current, &node, &path, monitor).await
                            })
                        })
                        .await
                        {
                            Ok((saved, _)) => shared.push(UiEvent::DesktopNotice {
                                session,
                                message: format!("Saved {saved}"),
                            }),
                            Err(err) => shared.push(UiEvent::DesktopFailed {
                                session,
                                message: err,
                            }),
                        }
                    });
                }
                Cmd::Enroll {
                    name,
                    access,
                    minutes,
                } => {
                    let client_slot = Arc::clone(&client_slot);
                    let shared = Arc::clone(&shared);
                    let config_dir = config_dir.clone();
                    tokio::spawn(async move {
                        match parse_access(&access) {
                            Ok(policy) => {
                                let ttl = minutes.clamp(1, 7 * 24 * 60) * 60;
                                let name_arg = name.clone();
                                match slot_run_non_idempotent(
                                    &client_slot,
                                    &config_dir,
                                    "creating enrollment token",
                                    |current| {
                                        let name = name_arg.clone();
                                        Box::pin(async move {
                                            current
                                                .create_enrollment_token(&name, policy, ttl, 1)
                                                .await
                                                .map_err(|err| err.to_string())
                                        })
                                    },
                                )
                                .await
                                {
                                    Ok(info) => {
                                        let cfg = agentlink_core::config::load_file(&config_dir)
                                            .unwrap_or_default();
                                        let relay_url = cfg.relay.unwrap_or_default();
                                        let pin = cfg.fingerprint.unwrap_or_default();
                                        let trust = cfg.trust.unwrap_or_default();
                                        let (unix, powershell) = enroll_commands(
                                            &relay_url,
                                            &pin,
                                            &trust,
                                            &info.token,
                                            &name,
                                            &access,
                                        );
                                        shared.push(UiEvent::Enrolled {
                                            unix,
                                            powershell,
                                            token: info.token,
                                        });
                                    }
                                    Err(err) => shared.push(UiEvent::Failed(err)),
                                }
                            }
                            Err(err) => shared.push(UiEvent::Failed(err.to_string())),
                        }
                    });
                }
            }
        }
        // Teardown: close ordered input queue, stop live sessions, and close all PTYs.
        input_closed.store(true, Ordering::Release);
        if let Ok(mut q) = input_queue.lock() {
            q.close();
        }
        input_notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(1), input_task).await;
        let to_close = pty_hub
            .lock()
            .map(|mut hub| hub.close_all())
            .unwrap_or_default();
        for tx in to_close {
            let mut slot = Some(tx);
            close_pty(&mut slot).await;
        }
        stop_all_live_sessions(&live_holder, &shared);
    });
}

struct Started {
    live: Live,
    shots: tokio::task::JoinHandle<()>,
}

fn quality_offer(quality: u32) -> (u32, u32) {
    let q = quality.clamp(1, 100);
    if q >= 85 {
        (60, 6_000_000)
    } else if q >= 60 {
        (30, 2_500_000)
    } else if q >= 35 {
        (24, 1_500_000)
    } else {
        (15, 800_000)
    }
}

fn live_path_for_hud(viewer: &Viewer) -> (String, String) {
    let snap = viewer.transport();
    let info = viewer.info();
    let raw = if let Some(ref snap) = snap {
        snap.path.clone()
    } else if info.path != "connecting" && !info.path.is_empty() {
        info.path.clone()
    } else {
        "unknown".into()
    };
    let path = super::model::connection_label(&raw).to_string();
    let note = if let Some(ref snap) = snap {
        if !snap.note.is_empty() {
            snap.note.clone()
        } else {
            super::model::connection_path_hint("h264", &path).to_string()
        }
    } else {
        super::model::connection_path_hint("h264", &path).to_string()
    };
    (path, note)
}

enum JpegSource {
    Client {
        client: Arc<Client>,
        node: String,
        monitor: u32,
        quality: u32,
    },
    Injected(Arc<dyn Fn() -> Result<Vec<u8>, String> + Send + Sync>),
}

fn build_ice_refresh_cb(
    config_dir: std::path::PathBuf,
    handle: tokio::runtime::Handle,
) -> Arc<dyn Fn() -> Vec<Value> + Send + Sync> {
    Arc::new(move || {
        let cfg = agentlink_core::config::load_file(&config_dir).unwrap_or_default();
        let env_fallback = || -> Vec<Value> {
            let env_servers = turn_servers_from_env();
            if env_servers.is_empty() {
                return Vec::new();
            }
            agentlink_core::RelayIceConfig {
                ice_servers: env_servers,
                ttl_secs: 0,
            }
            .to_json_servers()
        };
        let Some(settings) = settings_of(&cfg) else {
            return env_fallback();
        };
        let Ok(trust) = RelayTrust::parse(&settings.fingerprint, settings.trust.as_deref()) else {
            return env_fallback();
        };
        let relay = settings.relay.clone();
        let token = settings.token.clone();
        // `agentlink-view` invokes `ice_refresh` from inside
        // `tokio::task::spawn_blocking`, which runs with a Tokio runtime
        // context entered. Calling `handle.block_on(...)` there panics with
        // "Cannot start a runtime from within a runtime". Dispatch onto
        // `handle` via `spawn` and wait on a plain `std::sync::mpsc` channel.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        handle.spawn(async move {
            let res = tokio::time::timeout(
                Duration::from_secs(5),
                fetch_relay_ice_servers(&relay, &trust, &token),
            )
            .await;
            let _ = tx.send(res);
        });
        let fetched = match rx.recv_timeout(Duration::from_secs(6)) {
            Ok(res) => res,
            Err(_) => {
                tracing::debug!(
                    "relay /api/ice channel wait timed out or disconnected; falling back to env/STUN"
                );
                return env_fallback();
            }
        };
        match fetched {
            Ok(Ok(ice_cfg)) => {
                let servers = ice_cfg.to_json_servers();
                if servers.is_empty() {
                    env_fallback()
                } else {
                    servers
                }
            }
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "relay /api/ice fetch failed; falling back to env/STUN");
                env_fallback()
            }
            Err(_) => {
                tracing::debug!("relay /api/ice fetch timed out; falling back to env/STUN");
                env_fallback()
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn start_live_with_config(
    client: Arc<Client>,
    config_dir: std::path::PathBuf,
    node: String,
    control: bool,
    monitor: u32,
    quality: u32,
    scale: f32,
    max_fps_override: u32,
    shared: Arc<Shared>,
    session: u64,
    live_gen: u64,
    clipboard_sync_enabled: Arc<AtomicBool>,
) -> Started {
    let handle = tokio::runtime::Handle::current();
    let ice_refresh = build_ice_refresh_cb(config_dir, handle.clone());
    start_live_with_options(
        Arc::new(ClientSignal {
            client: Arc::clone(&client),
            handle,
            node: node.clone(),
        }),
        JpegSource::Client {
            client,
            node,
            monitor,
            quality: quality.clamp(40, 95),
        },
        control,
        monitor,
        quality,
        scale,
        max_fps_override,
        shared,
        Duration::from_millis(800),
        LiveSchedule::default(),
        Arc::new(|_| IceFault::None),
        Some(ice_refresh),
        session,
        live_gen,
        clipboard_sync_enabled,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn start_live_from(
    signal: Arc<dyn Signal>,
    jpeg: JpegSource,
    control: bool,
    monitor: u32,
    quality: u32,
    scale: f32,
    max_fps_override: u32,
    shared: Arc<Shared>,
    shot_interval: Duration,
    schedule: LiveSchedule,
    ice_fault_for: Arc<dyn Fn(u32) -> IceFault + Send + Sync>,
) -> Started {
    let session = 0;
    let live_gen = shared.current_live_gen_for(session);
    start_live_with_options(
        signal,
        jpeg,
        control,
        monitor,
        quality,
        scale,
        max_fps_override,
        shared,
        shot_interval,
        schedule,
        ice_fault_for,
        None,
        session,
        live_gen,
        Arc::new(AtomicBool::new(false)),
    )
}

#[allow(clippy::too_many_arguments)]
fn start_live_with_options(
    signal: Arc<dyn Signal>,
    jpeg: JpegSource,
    control: bool,
    monitor: u32,
    quality: u32,
    scale: f32,
    max_fps_override: u32,
    shared: Arc<Shared>,
    shot_interval: Duration,
    schedule: LiveSchedule,
    ice_fault_for: Arc<dyn Fn(u32) -> IceFault + Send + Sync>,
    ice_refresh: Option<Arc<dyn Fn() -> Vec<Value> + Send + Sync>>,
    session: u64,
    live_gen: u64,
    clipboard_sync_enabled: Arc<AtomicBool>,
) -> Started {
    let stop = Arc::new(AtomicBool::new(false));
    let h264 = Arc::new(AtomicBool::new(false));
    let viewer = Arc::new(Mutex::new(None));
    let dc_ready = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_h264 = Arc::clone(&h264);
    let thread_viewer = Arc::clone(&viewer);
    let thread_dc_ready = Arc::clone(&dc_ready);
    let thread_shared = Arc::clone(&shared);
    let thread_clip_enabled = Arc::clone(&clipboard_sync_enabled);
    let (quality_fps, bitrate) = quality_offer(quality);
    let max_fps = if max_fps_override > 0 {
        max_fps_override.min(60)
    } else {
        quality_fps
    };
    let scale = scale.clamp(0.05, 1.0);
    std::thread::Builder::new()
        .name("agentlink-desktop-view".into())
        .spawn(move || {
            const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
            let is_stale = |shared: &Shared, stop: &AtomicBool| -> bool {
                stop.load(Ordering::Relaxed) || shared.current_live_gen_for(session) != live_gen
            };
            let last_stage = Arc::new(Mutex::new("starting".to_string()));
            let on_stage: Arc<dyn Fn(&str) + Send + Sync> = {
                let last_stage = Arc::clone(&last_stage);
                let events = Arc::clone(&thread_shared);
                let stop_check = Arc::clone(&thread_stop);
                Arc::new(move |msg: &str| {
                    if stop_check.load(Ordering::Relaxed)
                        || events.current_live_gen_for(session) != live_gen
                    {
                        return;
                    }
                    if let Ok(mut slot) = last_stage.lock() {
                        *slot = msg.to_string();
                    }
                    events.set_handshake_for(session, msg);
                })
            };
            let traced: Arc<dyn Signal> = Arc::new(TracingSignal {
                inner: signal,
                on_stage: Arc::clone(&on_stage),
            });
            let wait_label = if schedule.ice_wait.as_secs() >= 1
                && schedule.ice_wait.subsec_millis() == 0
            {
                format!("{}s", schedule.ice_wait.as_secs())
            } else {
                format!("{}ms", schedule.ice_wait.as_millis())
            };
            let mut offers_sent = 0u32;
            let mut streak = 0u32;
            let mut last_soft: Option<String> = None;

            'live: loop {
                if is_stale(&thread_shared, &thread_stop) {
                    break;
                }
                if offers_sent >= schedule.offer_budget || streak >= schedule.attempt_max {
                    break;
                }
                offers_sent += 1;
                streak += 1;
                let ice_fault = ice_fault_for(offers_sent);
                if let Ok(mut slot) = last_stage.lock() {
                    *slot = "starting".to_string();
                }
                thread_shared.begin_handshake_for(session);
                if offers_sent == 1 {
                    thread_shared.set_handshake_for(session, "webrtc: starting");
                } else {
                    thread_shared.set_handshake_for(
                        session,
                        format!("webrtc: starting attempt {offers_sent} (JPEG stills remain)"),
                    );
                }
                let opts = LiveOptions {
                    viewer: "desktop".into(),
                    control,
                    monitor,
                    max_fps,
                    bitrate,
                    scale,
                    ice_fault,
                    on_stage: Some(Arc::clone(&on_stage)),
                    ice_refresh: ice_refresh.clone(),
                    ..LiveOptions::default()
                };
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                let connect_traced = Arc::clone(&traced);
                let connect_stop = Arc::clone(&thread_stop);
                let connect_shared = Arc::clone(&thread_shared);
                let spawn_ok = std::thread::Builder::new()
                    .name("agentlink-desktop-connect".into())
                    .spawn(move || {
                        let res = Viewer::connect(connect_traced, opts);
                        if connect_stop.load(Ordering::Relaxed)
                            || connect_shared.current_live_gen_for(session) != live_gen
                        {
                            if let Ok(v) = res {
                                v.close();
                            }
                            return;
                        }
                        let _ = tx.send(res);
                    })
                    .is_ok();
                // Interruptible wait: poll in 100ms slices so LiveStop or node switch
                // cancels immediately instead of blocking 60s (`DESK-11`).
                let connected = if !spawn_ok {
                    Err("failed to start WebRTC connect thread".into())
                } else {
                    let deadline = Instant::now() + CONNECT_TIMEOUT;
                    loop {
                        if is_stale(&thread_shared, &thread_stop) {
                            break 'live;
                        }
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            let stage = last_stage
                                .lock()
                                .ok()
                                .map(|slot| slot.clone())
                                .unwrap_or_else(|| "unknown".into());
                            break Err(format!(
                                "WebRTC connect timed out after {}s during {stage}",
                                CONNECT_TIMEOUT.as_secs()
                            ));
                        }
                        match rx.recv_timeout(rem.min(Duration::from_millis(100))) {
                            Ok(result) => break result,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                if is_stale(&thread_shared, &thread_stop) {
                                    break 'live;
                                }
                                break Err("WebRTC connect thread terminated".into());
                            }
                        }
                    }
                };
                let viewer = match connected {
                    Ok(viewer) => Arc::new(viewer),
                    Err(err) => {
                        if is_stale(&thread_shared, &thread_stop) {
                            return;
                        }
                        if super::model::webrtc_connect_is_hard_reject(&err) {
                            thread_shared.set_handshake_terminal_for(
                                session,
                                format!("webrtc: failed ({err})"),
                            );
                            thread_stop.store(true, Ordering::Relaxed);
                            thread_shared.push(UiEvent::DesktopFailed {
                                session,
                                message: err,
                            });
                            let _ = control;
                            return;
                        }
                        last_soft = Some(format!("webrtc: failed ({err})"));
                        thread_shared.push(UiEvent::DesktopNotice {
                            session,
                            message: format!(
                                "Live video is not up ({err}). Showing JPEG over the relay."
                            ),
                        });
                        thread_shared.push(UiEvent::Link {
                            session,
                            label: "jpeg · relay".into(),
                        });
                        if let Some(delay) = live_retry_backoff(&schedule, streak) {
                            thread_shared.set_handshake_for(
                                session,
                                format!(
                                    "webrtc: retry in {}s after connect failure (attempt {offers_sent}; JPEG stills remain)",
                                    delay.as_secs().max(1)
                                ),
                            );
                            if !wait_interruptible(&thread_stop, delay)
                                || thread_shared.current_live_gen_for(session) != live_gen
                            {
                                break 'live;
                            }
                            continue;
                        }
                        break 'live;
                    }
                };
                if is_stale(&thread_shared, &thread_stop) {
                    viewer.close();
                    return;
                }
                thread_dc_ready.store(false, Ordering::Release);
                if let Ok(mut slot) = thread_viewer.lock() {
                    *slot = Some(Arc::clone(&viewer));
                }
                let info = viewer.info();
                if agentlink_desktop::share_allowed(control, info.control) {
                    spawn_session_clipboard(
                        Arc::clone(&viewer),
                        Arc::clone(&thread_stop),
                        Arc::clone(&thread_clip_enabled),
                    );
                }
                let encoder = if info.encoder.is_empty() {
                    if info.hardware {
                        "h264_hw".into()
                    } else {
                        "minih264".into()
                    }
                } else {
                    info.encoder.clone()
                };
                thread_shared.set_handshake_for(
                    session,
                    "webrtc: signaling complete, waiting for ICE pair / video".to_string(),
                );
                let ice_deadline = Instant::now() + schedule.ice_wait;
                let mut decoder = H264Decoder::new();
                if !decoder.available() {
                    thread_shared.push(UiEvent::DesktopNotice {
                        session,
                        message: "H.264 frames are arriving, but this build could not open a decoder. JPEG stays on.".into(),
                    });
                }
                let mut window_start = Instant::now();
                let mut window_frames = 0u32;
                let mut saw_frame = false;
                let mut awaiting_idr = false;
                let mut last_idr_req = Instant::now() - Duration::from_secs(5);
                let mut last_recv = Instant::now();
                let mut last_frame_at = Instant::now();
                let mut last_decoded_at = Instant::now();
                let mut cached_path = live_path_for_hud(&viewer);
                let frame_budget_us = (1_000_000u64 / max_fps.max(15) as u64).max(16_000);
                let mut soft: Option<String> = None;
                let mut hard = false;
                while !is_stale(&thread_shared, &thread_stop) {
                    // Always pick up cursor shape/bitmap updates promptly, even on
                    // completely static screens when no new H.264 frame arrives.
                    if let Some(cursor) = viewer.take_cursor() {
                        thread_shared.set_cursor_for(
                            session,
                            DeskCursor {
                                shape: cursor.shape,
                                visible: cursor.visible,
                                hotspot_x: cursor.hotspot_x,
                                hotspot_y: cursor.hotspot_y,
                                bitmap_w: cursor.bitmap_w,
                                bitmap_h: cursor.bitmap_h,
                                bitmap_rgba: cursor.bitmap_rgba,
                                rev: 0,
                            },
                        );
                    }
                    let Some(frame) = viewer.poll_frame(Duration::from_millis(25)) else {
                        if viewer.failed() {
                            if super::model::webrtc_loss_keeps_jpeg(saw_frame) {
                                thread_h264.store(false, Ordering::Relaxed);
                                soft = Some(
                                    "webrtc: connection lost; JPEG stills remain".to_string(),
                                );
                                thread_shared.push(UiEvent::DesktopNotice {
                                    session,
                                    message: "WebRTC live video is not up. Showing JPEG over the relay.".into(),
                                });
                                thread_shared.push(UiEvent::Link {
                                    session,
                                    label: "jpeg · relay".into(),
                                });
                                break;
                            }
                            thread_shared.push(UiEvent::DesktopFailed {
                                session,
                                message: "WebRTC connection failed".into(),
                            });
                            hard = true;
                            break;
                        }
                        if !saw_frame && Instant::now() >= ice_deadline {
                            let has_pair = viewer.transport().is_some();
                            let reason = if has_pair {
                                format!(
                                    "webrtc: no H.264 frame within {wait_label} after a selected ICE pair; JPEG stills remain"
                                )
                            } else {
                                format!(
                                    "webrtc: no selected ICE pair within {wait_label}; JPEG stills remain"
                                )
                            };
                            let checks = viewer.ice_checks();
                            if !checks.is_empty() {
                                eprintln!("agentlink live-ice: timeout snapshot {checks}");
                            }
                            thread_h264.store(false, Ordering::Relaxed);
                            thread_shared.push(UiEvent::DesktopNotice {
                                session,
                                message: "WebRTC live video is not up. Showing JPEG over the relay.".into(),
                            });
                            thread_shared.push(UiEvent::Link {
                                session,
                                label: "jpeg · relay".into(),
                            });
                            soft = Some(reason);
                            break;
                        }
                        if saw_frame && last_decoded_at.elapsed() > Duration::from_secs(8) {
                            if super::model::webrtc_loss_keeps_jpeg(saw_frame) {
                                thread_h264.store(false, Ordering::Relaxed);
                                soft = Some(
                                    "webrtc: no H.264 frame for 8s after takeover; JPEG stills remain"
                                        .to_string(),
                                );
                                thread_shared.push(UiEvent::DesktopNotice {
                                    session,
                                    message: "WebRTC live video is not up. Showing JPEG over the relay.".into(),
                                });
                                thread_shared.push(UiEvent::Link {
                                    session,
                                    label: "jpeg · relay".into(),
                                });
                                break;
                            }
                        }
                        if saw_frame && last_frame_at.elapsed() > Duration::from_millis(200) {
                            thread_shared.perf.stalls.fetch_add(1, Ordering::Relaxed);
                            last_frame_at = Instant::now();
                        }
                        continue;
                    };
                    let gap_us = last_recv.elapsed().as_micros() as u64;
                    last_recv = Instant::now();
                    if saw_frame {
                        thread_shared.perf.note_recv_gap_us(gap_us);
                    }
                    // After any decode error or skipped P-frame, drop orphaned P-frames
                    // until an IDR arrives instead of feeding corrupted DPB refs (`DESK-14`).
                    if awaiting_idr {
                        if !frame.keyframe && !annex_b_has_idr(&frame.annex_b) {
                            if last_idr_req.elapsed() >= Duration::from_secs(1) {
                                viewer.request_keyframe();
                                last_idr_req = Instant::now();
                            }
                            continue;
                        }
                        awaiting_idr = false;
                    }
                    let decode_started = Instant::now();
                    let decoded = decoder.decode_into(&frame.annex_b, thread_shared.take_rgba_buf());
                    let decode_us = decode_started.elapsed().as_micros() as u64;
                    thread_shared.perf.note_decode_us(decode_us);
                    let mut final_outcome = decoded;
                    if matches!(final_outcome, DecodeOutcome::Error) {
                        awaiting_idr = true;
                        if last_idr_req.elapsed() >= Duration::from_secs(1) {
                            viewer.request_keyframe();
                            last_idr_req = Instant::now();
                        }
                        continue;
                    }
                    // Only drain backlog when decode overran the stream's frame budget
                    // AND multiple frames have actually piled up behind the decoder.
                    // Never discard a single valid P-frame or force spurious IDR stalls.
                    if decode_us > frame_budget_us && viewer.queued_frames() > 1 {
                        if let Some(newer) = viewer.drain_keep_latest() {
                            if let DecodeOutcome::Frame { rgba, .. } = final_outcome {
                                thread_shared.recycle_rgba(rgba);
                            }
                            let again_started = Instant::now();
                            final_outcome = decoder
                                .decode_into(&newer.annex_b, thread_shared.take_rgba_buf());
                            thread_shared
                                .perf
                                .note_decode_us(again_started.elapsed().as_micros() as u64);
                            if matches!(final_outcome, DecodeOutcome::Error) {
                                awaiting_idr = true;
                                viewer.request_keyframe();
                                last_idr_req = Instant::now();
                                continue;
                            }
                        } else {
                            // Multiple P-frames were dropped without an IDR; wait for the
                            // requested keyframe cleanly instead of corrupting the DPB.
                            awaiting_idr = true;
                            last_idr_req = Instant::now();
                        }
                    }
                    if let DecodeOutcome::Frame {
                        rgba,
                        width,
                        height,
                    } = final_outcome
                    {
                        if is_stale(&thread_shared, &thread_stop) {
                            thread_shared.recycle_rgba(rgba);
                            break;
                        }
                        let first_h264 = !saw_frame;
                        saw_frame = true;
                        last_frame_at = Instant::now();
                        last_decoded_at = last_frame_at;
                        thread_h264.store(true, Ordering::Relaxed);
                        if first_h264 {
                            streak = 0;
                            cached_path = live_path_for_hud(&viewer);
                            thread_shared.set_handshake_terminal_for(session, "webrtc: receiving video");
                        }
                        // Consume each mouse-move timestamp once so static ages do not
                        // poison the EMA across subsequent frames.
                        let move_ms = thread_shared
                            .perf
                            .last_move_unix_ms
                            .swap(0, Ordering::Relaxed);
                        if move_ms > 0 {
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_millis() as i64)
                                .unwrap_or(0);
                            let rtt = now_ms.saturating_sub(move_ms).max(0) as u64 * 1000;
                            if rtt > 0 && rtt < 5_000_000 {
                                thread_shared.perf.note_input_rtt_us(rtt);
                            }
                        }
                        thread_shared.perf.frames.fetch_add(1, Ordering::Relaxed);
                        thread_shared.set_picture_for(
                            session,
                            rgba,
                            width,
                            height,
                            "h264",
                            &cached_path.0,
                        );
                        if let Some(cursor) = viewer.take_cursor() {
                            thread_shared.set_cursor_for(
                                session,
                                DeskCursor {
                                    shape: cursor.shape,
                                    visible: cursor.visible,
                                    hotspot_x: cursor.hotspot_x,
                                    hotspot_y: cursor.hotspot_y,
                                    bitmap_w: cursor.bitmap_w,
                                    bitmap_h: cursor.bitmap_h,
                                    bitmap_rgba: cursor.bitmap_rgba,
                                    rev: 0,
                                },
                            );
                        }
                        window_frames += 1;
                        let elapsed = window_start.elapsed();
                        if elapsed >= Duration::from_millis(500) || first_h264 {
                            cached_path = live_path_for_hud(&viewer);
                            let fps = if elapsed >= Duration::from_millis(500) {
                                let measured = window_frames as f32 / elapsed.as_secs_f32().max(0.001);
                                thread_shared.perf.note_fps(measured);
                                measured
                            } else {
                                0.0
                            };
                            let stats = viewer.stats();
                            thread_shared.set_hud_for(
                                session,
                                LiveHud {
                                    path: cached_path.0.clone(),
                                    kind: "h264".into(),
                                    width: width as u32,
                                    height: height as u32,
                                    latency_ms: stats.latency_ms,
                                    fps,
                                    bitrate_kbps: (bitrate / 1000).max(1),
                                    encoder: encoder.clone(),
                                    hardware: info.hardware,
                                    frames_dropped: stats.frames_dropped,
                                    path_note: cached_path.1.clone(),
                                    handshake: "webrtc: receiving video".into(),
                                    cursor_presentation: info.cursor_presentation.clone(),
                                    src_width: info.src_width,
                                    src_height: info.src_height,
                                },
                            );
                            window_start = Instant::now();
                            window_frames = 0;
                        }
                    }
                }
                viewer.close();
                thread_dc_ready.store(false, Ordering::Release);
                if let Ok(mut slot) = thread_viewer.lock() {
                    *slot = None;
                }
                if hard || is_stale(&thread_shared, &thread_stop) {
                    let _ = control;
                    return;
                }
                if let Some(reason) = soft {
                    last_soft = Some(reason);
                    if let Some(delay) = live_retry_backoff(&schedule, streak) {
                        thread_shared.set_handshake_for(
                            session,
                            format!(
                                "webrtc: retry in {}s ({}); JPEG stills remain",
                                if delay.as_secs() >= 1 {
                                    delay.as_secs().to_string()
                                } else {
                                    format!("{:.1}", delay.as_secs_f32())
                                },
                                last_soft.as_deref().unwrap_or("soft failure")
                            ),
                        );
                        if !wait_interruptible(&thread_stop, delay)
                            || thread_shared.current_live_gen_for(session) != live_gen
                        {
                            break 'live;
                        }
                        continue;
                    }
                }
                break;
            }

            if !is_stale(&thread_shared, &thread_stop) {
                if let Some(reason) = last_soft {
                    let terminal = if offers_sent > 1 {
                        format!("{reason} (stopped after {offers_sent} attempts)")
                    } else {
                        reason
                    };
                    thread_shared.set_handshake_terminal_for(session, terminal);
                    thread_shared.push(UiEvent::DesktopNotice {
                        session,
                        message: "WebRTC live video is not up. Showing JPEG over the relay.".into(),
                    });
                    thread_shared.push(UiEvent::Link {
                        session,
                        label: "jpeg · relay".into(),
                    });
                }
            }
            let _ = control;
        })
        .ok();

    let shot_stop = Arc::clone(&stop);
    let shot_h264 = Arc::clone(&h264);
    let shots = tokio::spawn(async move {
        let mut tick = tokio::time::interval(shot_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut still_times: Vec<Instant> = Vec::new();
        loop {
            tick.tick().await;
            if shot_stop.load(Ordering::Relaxed)
                || shared.current_live_gen_for(session) != live_gen
            {
                break;
            }
            if shot_h264.load(Ordering::Relaxed) {
                continue;
            }
            let grabbed = match &jpeg {
                JpegSource::Injected(grab) => grab(),
                JpegSource::Client {
                    client,
                    node,
                    monitor,
                    quality,
                } => client_jpeg(client, node, *monitor, *quality).await,
            };
            match grabbed {
                Ok(bytes) => {
                    if shot_h264.load(Ordering::Relaxed)
                        || shot_stop.load(Ordering::Relaxed)
                        || shared.current_live_gen_for(session) != live_gen
                    {
                        continue;
                    }
                    // Decode JPEG off the Tokio async worker pool (`DESK-11`).
                    let decoded = tokio::task::spawn_blocking(move || decode_image(&bytes))
                        .await
                        .ok()
                        .flatten();
                    if let Some((rgba, width, height)) = decoded {
                        if shot_h264.load(Ordering::Relaxed)
                            || shot_stop.load(Ordering::Relaxed)
                            || shared.current_live_gen_for(session) != live_gen
                        {
                            shared.recycle_rgba(rgba);
                            continue;
                        }
                        shared.set_picture_for(session, rgba, width, height, "jpeg", "relay");
                        let now = Instant::now();
                        still_times.push(now);
                        still_times.retain(|t| {
                            now.saturating_duration_since(*t) <= Duration::from_secs(5)
                        });
                        let stills_hz = stills_rate_hz(&still_times).unwrap_or(0.0);
                        shared.set_hud_for(
                            session,
                            LiveHud {
                                path: "relay".into(),
                                kind: "jpeg".into(),
                                width: width as u32,
                                height: height as u32,
                                fps: stills_hz,
                                encoder: "jpeg".into(),
                                path_note: super::model::connection_path_hint("jpeg", "relay")
                                    .into(),
                                ..LiveHud::default()
                            },
                        );
                    }
                }
                Err(err) => {
                    if shot_stop.load(Ordering::Relaxed)
                        || shared.current_live_gen_for(session) != live_gen
                    {
                        break;
                    }
                    if super::model::webrtc_connect_is_hard_reject(&err) {
                        shared.push(UiEvent::DesktopFailed {
                            session,
                            message: err,
                        });
                        break;
                    }
                    shared.push(UiEvent::DesktopNotice {
                        session,
                        message: format!("JPEG still failed ({err})"),
                    });
                }
            }
        }
    });
    Started {
        live: Live {
            stop,
            viewer,
            dc_ready,
        },
        shots,
    }
}

async fn client_jpeg(
    client: &Client,
    node: &str,
    monitor: u32,
    quality: u32,
) -> Result<Vec<u8>, String> {
    match client
        .call_op(
            node,
            Op::Extension {
                name: PHASE2_SCREENSHOT.to_string(),
                payload: json!({
                    "target": "monitor",
                    "monitor": monitor,
                    "format": "jpeg",
                    "quality": quality
                }),
            },
        )
        .await
    {
        Ok(value) => screenshot_bytes(&value).ok_or_else(|| "screenshot missing data".into()),
        Err(err) => {
            let value = client
                .call_op(
                    node,
                    Op::Extension {
                        name: PHASE2_SCREENSHOT.to_string(),
                        payload: json!({
                            "target": "screen",
                            "format": "jpeg",
                            "quality": quality
                        }),
                    },
                )
                .await
                .map_err(|inner| inner.to_string())?;
            screenshot_bytes(&value).ok_or_else(|| err.to_string())
        }
    }
}

async fn list_monitors(client: &Client, node: &str) -> Result<Vec<MonitorEntry>, String> {
    let signal = client
        .call_op(
            node,
            Op::Extension {
                name: PHASE3_WEBRTC_SIGNAL.to_string(),
                payload: json!({"action": "list_monitors"}),
            },
        )
        .await;
    let value = match signal {
        Ok(value) => value,
        Err(_) => client
            .call_op(
                node,
                Op::Extension {
                    name: PHASE2_SCREENSHOT.to_string(),
                    payload: json!({"target": "monitors"}),
                },
            )
            .await
            .map_err(|err| err.to_string())?,
    };
    Ok(parse_monitors(&value))
}

fn parse_monitors(value: &Value) -> Vec<MonitorEntry> {
    let Some(items) = value.get("monitors").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let index = item.get("index").and_then(Value::as_u64)? as u32;
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Display")
                .to_string();
            let width = item.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
            let height = item.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
            let primary = item
                .get("primary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let capturable = item.get("capturable").and_then(Value::as_bool);
            let reason = item
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    value
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            Some(MonitorEntry {
                index,
                name,
                width,
                height,
                primary,
                capturable,
                reason,
            })
        })
        .collect()
}

async fn save_screenshot(
    client: &Client,
    node: &str,
    path: &str,
    monitor: Option<u32>,
) -> Result<String, String> {
    let value = if let Some(mon) = monitor {
        match client
            .call_op(
                node,
                Op::Extension {
                    name: PHASE2_SCREENSHOT.to_string(),
                    payload: json!({
                        "target": "monitor",
                        "monitor": mon,
                        "format": "png",
                        "quality": 90
                    }),
                },
            )
            .await
        {
            Ok(v) => v,
            Err(_) => client
                .call_op(
                    node,
                    Op::Extension {
                        name: PHASE2_SCREENSHOT.to_string(),
                        payload: json!({
                            "target": "screen",
                            "format": "png",
                            "quality": 90
                        }),
                    },
                )
                .await
                .map_err(|err| err.to_string())?,
        }
    } else {
        client
            .call_op(
                node,
                Op::Extension {
                    name: PHASE2_SCREENSHOT.to_string(),
                    payload: json!({
                        "target": "screen",
                        "format": "png",
                        "quality": 90
                    }),
                },
            )
            .await
            .map_err(|err| err.to_string())?
    };
    let bytes =
        screenshot_bytes(&value).ok_or_else(|| "screenshot response has no image".to_string())?;
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
    }
    std::fs::write(path, bytes).map_err(|err| err.to_string())?;
    Ok(path.to_string())
}

fn spawn_session_clipboard(
    viewer: Arc<Viewer>,
    stop: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
) {
    let _ = std::thread::Builder::new()
        .name("agentlink-clipboard-share".into())
        .spawn(move || {
            // Seed from current local clipboard on connect so pre-existing
            // secrets (passwords/OTPs/SSH keys) are NEVER pushed (`DESK-18`).
            let mut state = agentlink_desktop::ClipboardWatchState::seeded();
            let mut was_enabled = enabled.load(Ordering::Relaxed);
            while !stop.load(Ordering::Relaxed) && !viewer.is_closed() {
                std::thread::sleep(agentlink_desktop::CLIPBOARD_POLL_INTERVAL);
                if stop.load(Ordering::Relaxed) || viewer.is_closed() {
                    break;
                }
                let is_enabled = enabled.load(Ordering::Relaxed);
                if !is_enabled {
                    // Drain any queued incoming clipboard while disabled so
                    // toggling back on doesn't replay stale data.
                    let _ = viewer.poll_clipboard();
                    was_enabled = false;
                    continue;
                }
                if !was_enabled {
                    // Re-seed baseline whenever the user enables sync so items
                    // copied while sync was off aren't retroactively pushed.
                    state.seed_from_os();
                    was_enabled = true;
                }
                if let Some(incoming) = viewer.poll_clipboard() {
                    if agentlink_desktop::write_clipboard(&incoming.text).is_ok() {
                        state.note_applied(&incoming.text);
                    }
                }
                if let Some(clip) = state.poll_outgoing() {
                    let body = agentlink_desktop::set_payload(&clip).to_string();
                    let mut sent = false;
                    for _ in 0..20 {
                        if stop.load(Ordering::Relaxed)
                            || viewer.is_closed()
                            || !enabled.load(Ordering::Relaxed)
                        {
                            break;
                        }
                        if viewer.send_control(&body) {
                            sent = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    if !sent {
                        state.send_failed();
                    }
                }
            }
        });
}

fn screenshot_bytes(value: &Value) -> Option<Vec<u8>> {
    let text = value.get("data_b64")?.as_str()?;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

async fn close_pty(pty: &mut Option<UnboundedSender<PtyCmd>>) {
    let Some(tx) = pty.take() else {
        return;
    };
    let (done, done_rx) = tokio::sync::oneshot::channel();
    if tx.send(PtyCmd::Close(Some(done))).is_err() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), done_rx).await;
}

// =============================================================================
// Local PTY drive loop (J-06 fairness)
//
// Responsibility: bridge `PtySession` output to UI events and apply local
// PtyCmd (write/resize/probe/close). The biased select MUST poll `rx` (local
// commands) before `session.recv()` so Ctrl+C/Close stay responsive under an
// always-ready remote flood (`yes`). See `pty_fairness_tests`.
// =============================================================================
const PTY_WRITE_COALESCE_CAP: usize = 16 * 1024;
const PTY_SOCKET_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const PTY_IDLE_PROBE_INTERVAL: Duration = Duration::from_secs(300);
const PTY_SILENT_WRITE_HEAL_DELAY: Duration = Duration::from_millis(450);
const PTY_REBIND_COOLDOWN: Duration = Duration::from_secs(10);
const PTY_MANUAL_PROBE_COOLDOWN: Duration = Duration::from_secs(2);
const PTY_RESIZE_DEBOUNCE: Duration = Duration::from_millis(80);

fn spawn_pty(
    mut session: PtySession,
    shared: Arc<Shared>,
    gen: u64,
    initial_size: (u16, u16),
) -> UnboundedSender<PtyCmd> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        // Advertise initial authoritative PTY mode (Unix termios) and WS RTT immediately.
        let init_supported = session.initial_mode_supported();
        let init_mode = session.initial_mode();
        let init_rtt = session.ws_rtt_us();
        if init_supported || init_mode.is_some() || init_rtt > 0 {
            shared.push(UiEvent::PtyMeta {
                gen,
                mode_supported: init_supported,
                mode: init_mode,
                input_seq_ack: None,
                rtt_us: init_rtt,
            });
        }

        // Decouple outbound PTY writes onto a dedicated ordered task so awaiting
        // each `Op::PtyInput` ACK (1 RTT) never blocks `session.recv_with_meta()`.
        let writer = session.writer();
        let (write_tx, mut write_rx) =
            tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, Option<u64>)>();
        let (write_err_tx, mut write_err_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let writer_shared = Arc::clone(&shared);
        let writer_task = tokio::spawn(async move {
            while let Some((mut bytes, mut max_seq)) = write_rx.recv().await {
                while bytes.len() < PTY_WRITE_COALESCE_CAP {
                    match write_rx.try_recv() {
                        Ok((more, seq)) => {
                            bytes.extend_from_slice(&more);
                            if let Some(s) = seq {
                                max_seq = Some(max_seq.map_or(s, |cur| cur.max(s)));
                            }
                        }
                        Err(_) => break,
                    }
                }
                match writer.write_seq(&bytes, max_seq).await {
                    Ok(ack) => {
                        if ack.input_seq.is_some()
                            || ack.mode_supported
                            || ack.mode.is_some()
                            || ack.rtt_us > 0
                        {
                            writer_shared.push(UiEvent::PtyMeta {
                                gen,
                                mode_supported: ack.mode_supported,
                                mode: ack.mode,
                                input_seq_ack: ack.input_seq,
                                rtt_us: ack.rtt_us,
                            });
                        }
                    }
                    Err(err) => {
                        let _ = write_err_tx.send(err.to_string());
                        break;
                    }
                }
            }
        });

        let mut cur_size = (initial_size.0.max(1), initial_size.1.max(1));
        let mut last_sent_size = cur_size;
        let mut pending_resize_at: Option<tokio::time::Instant> = None;
        let mut last_sock_gen = session.socket_generation();
        let mut last_verified_at = Instant::now();
        let mut last_rebind_at: Option<Instant> = None;
        let mut last_probe_at: Option<Instant> = None;
        let mut echo_heal_at: Option<tokio::time::Instant> = None;
        let mut buffered_cmd: Option<PtyCmd> = None;
        let mut watch_tick = tokio::time::interval(PTY_SOCKET_CHECK_INTERVAL);
        watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        watch_tick.tick().await;

        loop {
            let next_cmd = if let Some(ready) = buffered_cmd.take() {
                Some(ready)
            } else {
                let heal_sleep = async {
                    match echo_heal_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let resize_sleep = async {
                    match pending_resize_at {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                // Prefer local commands (Ctrl+C / Close / resize) over a flood
                // of remote PTY chunks so interrupt stays responsive under `yes`.
                tokio::select! {
                    biased;
                    cmd = rx.recv() => cmd,
                    Some(err_msg) = write_err_rx.recv() => {
                        shared.push(UiEvent::PtyFailed {
                            gen,
                            message: err_msg,
                        });
                        shared.push(UiEvent::PtyDone { gen });
                        break;
                    }
                    event = session.recv_with_meta() => {
                        match event {
                            Ok((PtyEvent::Data(bytes), pty_meta)) => {
                                last_verified_at = Instant::now();
                                echo_heal_at = None;
                                shared.push(UiEvent::Pty {
                                    gen,
                                    bytes,
                                    pty_meta,
                                });
                            }
                            Ok((PtyEvent::Exit(code), _)) => {
                                shared.push(UiEvent::PtyExited { gen, code });
                                shared.push(UiEvent::PtyDone { gen });
                                break;
                            }
                            Ok((PtyEvent::Error(message), _)) => {
                                shared.push(UiEvent::PtyFailed { gen, message });
                                shared.push(UiEvent::PtyDone { gen });
                                break;
                            }
                            Err(err) => {
                                shared.push(UiEvent::PtyFailed {
                                    gen,
                                    message: err.to_string(),
                                });
                                shared.push(UiEvent::PtyDone { gen });
                                break;
                            }
                        }
                        continue;
                    }
                    _ = resize_sleep => {
                        pending_resize_at = None;
                        if cur_size != last_sent_size {
                            if let Err(err) = session.resize(cur_size.0, cur_size.1).await {
                                if !session.is_client_alive()
                                    || pty_error_means_session_dead(&err.to_string())
                                {
                                    shared.push(UiEvent::PtyFailed {
                                        gen,
                                        message: err.to_string(),
                                    });
                                    shared.push(UiEvent::PtyDone { gen });
                                    break;
                                }
                            } else {
                                last_sent_size = cur_size;
                                last_verified_at = Instant::now();
                            }
                        }
                        continue;
                    }
                    _ = heal_sleep => {
                        echo_heal_at = None;
                        if last_rebind_at
                            .map(|t| t.elapsed() >= PTY_REBIND_COOLDOWN)
                            .unwrap_or(true)
                        {
                            last_rebind_at = Some(Instant::now());
                            // Re-announce the stream route without firing `probe_alive`
                            // (`SIGWINCH`), which previously interrupted silent password
                            // prompts (`sudo` / `stty -echo`) (`DESK-23`).
                            if let Err(err) = session.rebind_stream().await {
                                shared.push(UiEvent::PtyFailed {
                                    gen,
                                    message: err.to_string(),
                                });
                                shared.push(UiEvent::PtyDone { gen });
                                break;
                            }
                        }
                        continue;
                    }
                    _ = watch_tick.tick() => {
                        if !session.is_client_alive() {
                            shared.push(UiEvent::PtyFailed {
                                gen,
                                message:
                                    "Terminal connection closed; reopen shell to start a new session."
                                        .into(),
                            });
                            shared.push(UiEvent::PtyDone { gen });
                            break;
                        }
                        let now_gen = session.socket_generation();
                        let rotated = now_gen != last_sock_gen;
                        if rotated {
                            last_sock_gen = now_gen;
                            // Give `run_socket`'s `resend_inflight` a brief moment to
                            // re-announce the stream before probing session liveness.
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                        if rotated || last_verified_at.elapsed() >= PTY_IDLE_PROBE_INTERVAL {
                            if let Err(err) = session.probe_alive(cur_size.0, cur_size.1).await {
                                shared.push(UiEvent::PtyFailed {
                                    gen,
                                    message: err.to_string(),
                                });
                                shared.push(UiEvent::PtyDone { gen });
                                break;
                            }
                            last_verified_at = Instant::now();
                            last_probe_at = Some(Instant::now());
                        }
                        continue;
                    }
                }
            };

            match next_cmd {
                Some(PtyCmd::Write(mut bytes, mut max_seq)) => {
                    while bytes.len() < PTY_WRITE_COALESCE_CAP {
                        match rx.try_recv() {
                            Ok(PtyCmd::Write(more, seq)) => {
                                bytes.extend_from_slice(&more);
                                if let Some(s) = seq {
                                    max_seq = Some(max_seq.map_or(s, |cur| cur.max(s)));
                                }
                            }
                            Ok(other) => {
                                buffered_cmd = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    if write_tx.send((bytes, max_seq)).is_err() {
                        shared.push(UiEvent::PtyFailed {
                            gen,
                            message: "Terminal write pipeline closed.".into(),
                        });
                        shared.push(UiEvent::PtyDone { gen });
                        break;
                    }
                    if echo_heal_at.is_none() {
                        echo_heal_at = Some(tokio::time::Instant::now() + PTY_SILENT_WRITE_HEAL_DELAY);
                    }
                }
                Some(PtyCmd::Resize(mut rows, mut cols)) => {
                    // Coalesce burst resize events during window drag and debounce
                    // the wire RPC (`DESK-23`).
                    loop {
                        match rx.try_recv() {
                            Ok(PtyCmd::Resize(r, c)) => {
                                rows = r;
                                cols = c;
                            }
                            Ok(other) => {
                                buffered_cmd = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    cur_size = (rows.max(1), cols.max(1));
                    if cur_size != last_sent_size {
                        pending_resize_at = Some(tokio::time::Instant::now() + PTY_RESIZE_DEBOUNCE);
                    }
                }
                Some(PtyCmd::Probe) => {
                    if last_probe_at
                        .map(|t| t.elapsed() >= PTY_MANUAL_PROBE_COOLDOWN)
                        .unwrap_or(true)
                    {
                        last_probe_at = Some(Instant::now());
                        last_rebind_at = Some(Instant::now());
                        if let Err(err) = session.rebind_stream().await {
                            shared.push(UiEvent::PtyFailed {
                                gen,
                                message: err.to_string(),
                            });
                            shared.push(UiEvent::PtyDone { gen });
                            break;
                        }
                        if let Err(err) = session.probe_alive(cur_size.0, cur_size.1).await {
                            shared.push(UiEvent::PtyFailed {
                                gen,
                                message: err.to_string(),
                            });
                            shared.push(UiEvent::PtyDone { gen });
                            break;
                        }
                        last_verified_at = Instant::now();
                    }
                }
                Some(PtyCmd::Close(ack)) => {
                    drop(write_tx);
                    writer_task.abort();
                    let _ = session.close().await;
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                    break;
                }
                None => {
                    drop(write_tx);
                    writer_task.abort();
                    let _ = session.close().await;
                    break;
                }
            }
        }
        writer_task.abort();
    });
    tx
}

fn pty_error_means_session_dead(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("pty session")
        || lower.contains("grant")
        || lower.contains("revoked")
        || lower.contains("expired")
        || lower.contains("connection closed")
        || lower.contains("replay slot")
}

/// Result of `Cmd::Monitors` after at most one transport rebootstrap.
#[cfg(test)]
#[derive(Debug)]
struct MonitorsOutcome {
    monitors: Vec<MonitorEntry>,
    reconnected: bool,
}

/// Reuse a worker handle when it is still alive; otherwise clear the slot so
/// the caller can rebuild. `force` drops a still-held handle after transport
/// `connection closed` so Retry cannot stick on a drained session.
fn replace_worker_client_slot<C>(
    client: &mut Option<Arc<C>>,
    force: bool,
    is_alive: impl FnOnce(&C) -> bool,
) -> Option<Arc<C>> {
    if !force {
        if let Some(current) = client.as_ref() {
            if is_alive(current) {
                return Some(Arc::clone(current));
            }
        }
    }
    *client = None;
    None
}

/// Monitors with one forced Client recreate on transport death.
///
/// Grant / owner / revoke denials stay immediate failures via
/// [`super::model::session_needs_rebootstrap`]. The bootstrap closure runs at
/// most twice (initial ensure + one force), never in a loop.
#[cfg(test)]
async fn list_monitors_with_once_rebootstrap<C, Ensure, List>(
    client: &mut Option<Arc<C>>,
    node: &str,
    mut ensure: Ensure,
    mut list: List,
) -> Result<MonitorsOutcome, String>
where
    C: 'static,
    Ensure: for<'a> FnMut(
        &'a mut Option<Arc<C>>,
        bool,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<C>, String>> + 'a>,
    >,
    List: FnMut(
        Arc<C>,
        String,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<MonitorEntry>, String>>>,
    >,
{
    let current = ensure(client, false).await?;
    match list(Arc::clone(&current), node.to_string()).await {
        Ok(monitors) => Ok(MonitorsOutcome {
            monitors,
            reconnected: false,
        }),
        Err(err) if super::model::session_needs_rebootstrap(&err) => {
            // Dead/drained Client: recreate once (grants still load from disk
            // on the next call_op).
            let current = ensure(client, true).await?;
            let monitors = list(current, node.to_string()).await?;
            Ok(MonitorsOutcome {
                monitors,
                reconnected: true,
            })
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
async fn run_mutation_at_most_once_inner<C, T, Ensure, OpFn>(
    client: &mut Option<Arc<C>>,
    action_label: &'static str,
    is_alive: impl Fn(&C) -> bool,
    mut ensure: Ensure,
    op: OpFn,
) -> Result<T, String>
where
    C: 'static,
    Ensure: for<'a> FnMut(
        &'a mut Option<Arc<C>>,
        bool,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<C>, String>> + 'a>,
    >,
    OpFn: FnOnce(
        Arc<C>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send>>,
{
    let current = ensure(client, false).await?;
    match op(Arc::clone(&current)).await {
        Ok(value) => Ok(value),
        Err(err) => {
            let dead_after = !is_alive(&current);
            let transport_lost = super::model::session_needs_rebootstrap(&err)
                || (dead_after && err.to_ascii_lowercase().contains("session expired"));
            if dead_after || super::model::session_needs_rebootstrap(&err) {
                *client = None;
            }
            if transport_lost {
                Err(format!(
                    "Connection closed before confirming {action_label} ({err}); outcome is unknown and was not automatically retried to avoid duplicate execution."
                ))
            } else {
                Err(err)
            }
        }
    }
}

/// Reuse the worker `Client` when it is still alive; otherwise rebuild it the
/// same way Bootstrap does (`maintain_session` + `connect_identity` +
/// `remember_grants`). `force` drops a still-held handle after a transport
/// `connection closed` so Retry cannot stick on a drained session.
async fn ensure_worker_client(
    client: &mut Option<Arc<Client>>,
    config_dir: &std::path::Path,
    force: bool,
) -> Result<Arc<Client>, String> {
    if let Some(current) = replace_worker_client_slot(client, force, Client::is_alive) {
        if force {
            diag_client(
                config_dir,
                "ensure_reuse_forced_alive",
                None,
                Some(current.as_ref()),
                Some(true),
            );
        }
        return Ok(current);
    }
    diag_client(
        config_dir,
        if force {
            "ensure_rebootstrap"
        } else {
            "ensure_bootstrap"
        },
        None,
        None,
        Some(force),
    );
    match saved_client(config_dir).await {
        Ok(Some((next, _user))) => {
            diag_client(
                config_dir,
                "ensure_ok",
                None,
                Some(next.as_ref()),
                Some(force),
            );
            *client = Some(Arc::clone(&next));
            Ok(next)
        }
        Ok(None) => Err("Sign in first.".into()),
        Err(err) => Err(err),
    }
}

async fn saved_client(
    config_dir: &std::path::Path,
) -> Result<Option<(Arc<Client>, String)>, String> {
    let identity = Identity::load_or_create(&config_dir.join("identity.json")).map_err(|err| {
        diag_client(config_dir, "bootstrap_err", Some("Bootstrap"), None, None);
        err.to_string()
    })?;
    // Refresh if the stored 15m access token already spent >3m so opening the
    // GUI never starts on an aged token that expires a few minutes later.
    if let Err(err) = maintain_session_skew(config_dir, &identity, 12 * 60).await {
        diag_client(config_dir, "bootstrap_err", Some("Bootstrap"), None, None);
        return Err(err.to_string());
    }
    let file = agentlink_core::config::load_file(config_dir).unwrap_or_default();
    let Some(settings) = settings_of(&file) else {
        return Ok(None);
    };
    let user = file.user.clone().filter(|user| !user.is_empty());
    let client = match Client::connect_identity_observed(&settings, identity, true).await {
        Ok(client) => client,
        Err(obs) => {
            // Typed category survives even when no Client handle is returned.
            diag_with_closure(
                config_dir,
                "bootstrap_err",
                Some("Bootstrap"),
                None,
                Some(obs.status),
                None,
            );
            return Err(obs.error.to_string());
        }
    };
    attach_closure_sink(&client, config_dir);
    client.remember_node_pins(config_dir);
    client.remember_grants(config_dir);
    client.remember_session(config_dir);
    Ok(Some((
        Arc::new(client),
        user.unwrap_or_else(|| "signed in".into()),
    )))
}

async fn sign_in(
    config_dir: &std::path::Path,
    username: &str,
    password: &str,
    totp: &str,
    relay: &str,
    pin: &str,
    trust: &str,
) -> Result<(Arc<Client>, String), String> {
    let identity = Identity::load_or_create(&config_dir.join("identity.json"))
        .map_err(|err| err.to_string())?;
    let mut relay = relay.trim().to_string();
    if relay.is_empty() {
        return Err("relay URL missing (enter a relay or set AGENTLINK_RELAY)".into());
    }
    let pin = pin.trim();
    let mut trust = if trust.trim().is_empty() {
        None
    } else {
        Some(trust.trim().to_string())
    };
    apply_relay_defaults(&mut relay, pin, &mut trust);
    let parsed = RelayTrust::parse(pin, trust.as_deref()).map_err(|err| err.to_string())?;
    let totp = {
        let code = totp.trim();
        if code.is_empty() {
            None
        } else {
            Some(code)
        }
    };
    let session = login_user(
        &relay,
        &parsed.fingerprint_value(),
        parsed.trust_value().as_deref(),
        &identity,
        username.trim(),
        password,
        totp,
        "desktop",
    )
    .await
    .map_err(|err| err.to_string())?;
    let settings = ClientSettings {
        relay,
        token: session.access_token.clone(),
        fingerprint: parsed.fingerprint_value(),
        trust: parsed.trust_value(),
    };
    agentlink_core::config::save_session(
        config_dir,
        &settings,
        &session.user,
        &session.refresh_token,
        session.access_expires_unix,
    )
    .map_err(|err| err.to_string())?;
    let client = match Client::connect_identity_observed(&settings, identity, true).await {
        Ok(client) => client,
        Err(obs) => {
            diag_with_closure(
                config_dir,
                "bootstrap_err",
                Some("Bootstrap"),
                None,
                Some(obs.status),
                None,
            );
            return Err(obs.error.to_string());
        }
    };
    attach_closure_sink(&client, config_dir);
    client.remember_node_pins(config_dir);
    client.remember_grants(config_dir);
    client.remember_session(config_dir);
    Ok((Arc::new(client), session.user))
}

fn settings_of(file: &agentlink_core::config::FileConfig) -> Option<ClientSettings> {
    let token = file.token.clone().filter(|token| !token.is_empty())?;
    let mut relay = file.relay.clone().unwrap_or_default();
    let fingerprint = file.fingerprint.clone().unwrap_or_default();
    let mut trust = file.trust.clone();
    apply_relay_defaults(&mut relay, &fingerprint, &mut trust);
    if relay.is_empty() {
        return None;
    }
    Some(ClientSettings {
        relay,
        token,
        fingerprint,
        trust,
    })
}

#[cfg(test)]
mod live_pipeline_tests {
    use super::*;
    use agentlink_core::{NodeExtension, NodePolicy};
    use agentlink_desktop::{ConsentMode, Desktop, StreamHandler, StreamSettings};
    use agentlink_view::IceFault;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
    use std::thread;
    use std::time::{Duration, Instant};

    struct NodeSignal {
        handler: Arc<StreamHandler>,
    }

    impl Signal for NodeSignal {
        fn signal(&self, payload: &Value) -> Result<Value, String> {
            self.handler.handle_peer(payload, "desktop-test")
        }
    }

    struct DenySignal;

    impl Signal for DenySignal {
        fn signal(&self, _payload: &Value) -> Result<Value, String> {
            Err("not allowed: missing grant".into())
        }
    }

    fn encode_jpeg(seq: u32) -> Vec<u8> {
        let mut img = image::RgbImage::new(16, 16);
        let v = (seq % 200 + 20) as u8;
        for px in img.pixels_mut() {
            *px = image::Rgb([v, 40, 80]);
        }
        let mut out = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 70);
        enc.encode(img.as_raw(), 16, 16, image::ExtendedColorType::Rgb8)
            .expect("jpeg encode");
        out
    }

    fn jpeg_source() -> (
        Arc<dyn Fn() -> Result<Vec<u8>, String> + Send + Sync>,
        Arc<AtomicU32>,
    ) {
        let seq = Arc::new(AtomicU32::new(0));
        let tick = Arc::clone(&seq);
        let grab = Arc::new(move || {
            let n = tick.fetch_add(1, AtomicOrdering::Relaxed) + 1;
            Ok(encode_jpeg(n))
        });
        (grab, seq)
    }

    fn mock_handler() -> Arc<StreamHandler> {
        let handler = Arc::new(StreamHandler::new(Desktop::mock()));
        handler.configure(StreamSettings {
            policy: NodePolicy::remote_view(),
            audit_path: std::env::temp_dir().join("agentlink-t449-live-harness.log"),
            consent: ConsentMode::Auto,
            on_audit: None,

            grant_active: None,
        });
        handler
    }

    #[derive(Debug)]
    struct HudSnap {
        kind: String,
        path: String,
        note: String,
        fps: f32,
    }

    struct Harness {
        runtime: tokio::runtime::Runtime,
        shared: Arc<Shared>,
        started: Option<Started>,
        last: Option<Picture>,
        last_hud: Option<HudSnap>,
        hud_history: Vec<(String, String, f32)>,
        notices: Vec<String>,
        failed: Vec<String>,
        links: Vec<String>,
        handshakes: Vec<String>,
    }

    impl Harness {
        fn start(
            signal: Arc<dyn Signal>,
            jpeg: Arc<dyn Fn() -> Result<Vec<u8>, String> + Send + Sync>,
            ice_fault: IceFault,
        ) -> Self {
            Self::start_scheduled(signal, jpeg, LiveSchedule::once(), {
                let fault = ice_fault;
                Arc::new(move |_| fault.clone())
            })
        }

        fn start_scheduled(
            signal: Arc<dyn Signal>,
            jpeg: Arc<dyn Fn() -> Result<Vec<u8>, String> + Send + Sync>,
            schedule: LiveSchedule,
            ice_fault_for: Arc<dyn Fn(u32) -> IceFault + Send + Sync>,
        ) -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("t449-live-harness")
                .build()
                .expect("runtime");
            let _enter = runtime.enter();
            let shared = Arc::new(Shared::new());
            let started = start_live_from(
                signal,
                JpegSource::Injected(jpeg),
                false,
                0,
                60,
                1.0,
                15,
                Arc::clone(&shared),
                Duration::from_millis(50),
                schedule,
                ice_fault_for,
            );
            Self {
                runtime,
                shared,
                started: Some(started),
                last: None,
                last_hud: None,
                hud_history: Vec::new(),
                notices: Vec::new(),
                failed: Vec::new(),
                links: Vec::new(),
                handshakes: Vec::new(),
            }
        }

        fn pump(&mut self) {
            if let Some(pic) = self.shared.latest_picture() {
                self.last = Some(pic);
            }
            for ev in self.shared.drain() {
                match ev {
                    UiEvent::Hud { hud, .. } => {
                        self.hud_history
                            .push((hud.kind.clone(), hud.path.clone(), hud.fps));
                        self.last_hud = Some(HudSnap {
                            kind: hud.kind.clone(),
                            path: hud.path.clone(),
                            note: hud.path_note.clone(),
                            fps: hud.fps,
                        });
                    }
                    UiEvent::Handshake { stage: text, .. } => self.handshakes.push(text),
                    UiEvent::Notice(text) | UiEvent::DesktopNotice { message: text, .. } => {
                        self.notices.push(text)
                    }
                    UiEvent::Failed(text) | UiEvent::DesktopFailed { message: text, .. } => {
                        self.failed.push(text)
                    }
                    UiEvent::Link { label: text, .. } => self.links.push(text),
                    _ => {}
                }
            }
        }

        fn wait_picture(&mut self, kind: &str, timeout: Duration) -> Picture {
            let deadline = Instant::now() + timeout;
            loop {
                self.pump();
                if let Some(pic) = self.last.clone() {
                    if pic.kind == kind {
                        return pic;
                    }
                }
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for {kind} picture (last={:?} hud={:?} notices={:?} failed={:?} links={:?})",
                        self.last.as_ref().map(|p| format!("{} · {} #{}", p.kind, p.path, p.seq)),
                        self.last_hud,
                        self.notices,
                        self.failed,
                        self.links
                    );
                }
                thread::sleep(Duration::from_millis(20));
            }
        }

        fn wait_hud(&mut self, kind: &str, path: &str, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            loop {
                self.pump();
                if let Some(hud) = &self.last_hud {
                    if hud.kind == kind && hud.path == path {
                        return;
                    }
                }
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for hud {kind} · {path} (hud={:?} last={:?} notices={:?} failed={:?})",
                        self.last_hud,
                        self.last.as_ref().map(|p| format!("{} · {}", p.kind, p.path)),
                        self.notices,
                        self.failed
                    );
                }
                thread::sleep(Duration::from_millis(20));
            }
        }

        fn close_node(&self, handler: &StreamHandler) {
            let session_id = self
                .started
                .as_ref()
                .and_then(|s| s.live.viewer.lock().ok())
                .and_then(|slot| slot.as_ref().map(|v| v.info().session_id.clone()))
                .unwrap_or_default();
            if !session_id.is_empty() {
                let _ = handler.handle_peer(
                    &json!({"action": "close", "session_id": session_id}),
                    "desktop-test",
                );
            }
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            if let Some(started) = self.started.take() {
                let _enter = self.runtime.enter();
                started.live.stop.store(true, AtomicOrdering::Relaxed);
                started.shots.abort();
            }
        }
    }

    #[test]
    fn jpeg_stays_visible_when_ice_cannot_connect() {
        let (jpeg, seq) = jpeg_source();
        let mut h = Harness::start(
            Arc::new(NodeSignal {
                handler: mock_handler(),
            }),
            jpeg,
            IceFault::RelayPolicyWithoutTurn,
        );
        let first = h.wait_picture("jpeg", Duration::from_secs(4));
        assert_eq!(first.path, "relay");
        h.wait_hud("jpeg", "relay", Duration::from_secs(2));
        // Real JPEG payload: decoded pixels match the encoder's marker.
        assert_eq!(first.width, 16);
        assert_eq!(first.height, 16);
        assert!(first.rgba.len() == 16 * 16 * 4);
        let first_seq = first.seq;
        // Connect can take several seconds, then the 12s no-pair deadline
        // has to fire before the explicit terminal reason is published.
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut later = first.clone();
        let mut saw_webrtc_fail = false;
        while Instant::now() < deadline {
            h.pump();
            if let Some(pic) = h.last.clone() {
                later = pic;
            }
            if h.notices
                .iter()
                .any(|n| n.contains("JPEG over the relay") || n.contains("Live video is not up"))
                || h.links.iter().any(|l| l == "jpeg · relay")
            {
                saw_webrtc_fail = true;
            }
            if later.seq > first_seq && later.kind == "jpeg" && saw_webrtc_fail {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        assert_eq!(
            later.kind, "jpeg",
            "fallback picture must stay jpeg, got {:?}",
            later
        );
        assert_eq!(later.path, "relay");
        assert!(
            later.seq > first_seq,
            "JPEG frames must keep refreshing after ICE cannot connect (first={} later={})",
            first_seq,
            later.seq
        );
        assert!(
            saw_webrtc_fail,
            "expected a recorded WebRTC/ICE failure notice, got notices={:?} links={:?}",
            h.notices, h.links
        );
        if let Some(hud) = &h.last_hud {
            assert_eq!(hud.path, "relay");
            assert!(hud.note.contains("not WebRTC P2P"), "{}", hud.note);
            assert!(
                hud.fps > 0.05,
                "refreshing JPEG stills must report a measured stills rate, got fps={}",
                hud.fps
            );
            let rate = super::super::chrome::session_stats_rate_line("jpeg", hud.fps);
            assert!(
                rate.starts_with("stills  ") && rate.ends_with(" Hz"),
                "0938-style popover must not show fps  0.0 for refreshing stills, got {rate}"
            );
            assert_ne!(rate, "fps  0.0");
        } else {
            panic!("expected a JPEG HUD after stills kept refreshing");
        }
        assert!(
            h.failed.is_empty(),
            "soft ICE failure must not hard-fail: {:?}",
            h.failed
        );
        assert!(seq.load(AtomicOrdering::Relaxed) >= 2);
        assert!(
            !h.hud_history
                .iter()
                .any(|(k, p, _)| k == "h264" || p == "connecting"),
            "handshake must not pollute the painted media path: {:?}",
            h.hud_history
        );
        assert!(
            h.links.iter().all(|l| l != "h264 · connecting"),
            "link must not be set to h264 · connecting before a decoded frame: {:?}",
            h.links
        );
        assert!(
            !h.handshakes.is_empty(),
            "expected visible webrtc handshake stages, got none"
        );
        let last_hs = h.handshakes.last().cloned().unwrap_or_default();
        assert!(
            last_hs.contains("no selected ICE pair")
                || last_hs.contains("no H.264 frame")
                || last_hs.contains("connection lost")
                || last_hs.contains("webrtc: failed"),
            "terminal handshake must state the failure, not a cleanup ack: {last_hs:?} all={:?}",
            h.handshakes
        );
        assert!(
            h.handshakes.iter().all(|hs| !hs.contains("signal close")),
            "cleanup must not occupy handshake: {:?}",
            h.handshakes
        );
        // Same-host ICE fail is not public NAT evidence.
        eprintln!(
            "t449 harness ice-fail: jpeg seq {} -> {}, hud={:?}, notices={:?}, handshakes={:?}",
            first_seq, later.seq, h.last_hud, h.notices, h.handshakes
        );
    }

    #[test]
    fn jpeg_resumes_after_h264_endpoint_disconnect() {
        let (jpeg, _) = jpeg_source();
        let handler = mock_handler();
        let mut h = Harness::start(
            Arc::new(NodeSignal {
                handler: Arc::clone(&handler),
            }),
            jpeg,
            IceFault::None,
        );
        let jpeg1 = h.wait_picture("jpeg", Duration::from_secs(4));
        assert_eq!(jpeg1.path, "relay");
        h.pump();
        assert!(
            !h.hud_history
                .iter()
                .any(|(k, p, _)| k == "h264" || p == "connecting"),
            "must not publish h264 · connecting over a rendered JPEG path: {:?} handshakes={:?}",
            h.hud_history,
            h.handshakes
        );
        let mut video = h.wait_picture("h264", Duration::from_secs(20));
        // First decoded frame may precede the selected-pair observation
        // (`unknown`). Wait briefly for a classified path; do not require
        // the first frame's path to already be settled.
        let settle = Instant::now() + Duration::from_secs(5);
        while Instant::now() < settle
            && !matches!(
                video.path.as_str(),
                "loopback" | "private" | "host" | "stun"
            )
        {
            h.pump();
            if let Some(pic) = h.last.clone() {
                if pic.kind == "h264" {
                    video = pic;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            matches!(
                video.path.as_str(),
                "loopback" | "private" | "host" | "stun"
            ),
            "unexpected h264 path {} (hud={:?} handshakes={:?})",
            video.path,
            h.last_hud,
            h.handshakes
        );
        assert_ne!(
            video.path, "relay",
            "h264 must not be labeled as websocket relay"
        );
        assert_ne!(video.path, "tailscale");
        h.wait_hud("h264", &video.path, Duration::from_secs(3));
        let before_drop = video.seq;
        h.close_node(&handler);
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut resumed = None;
        while Instant::now() < deadline {
            h.pump();
            if let Some(pic) = &h.last {
                if pic.kind == "jpeg" && pic.path == "relay" && pic.seq > before_drop {
                    resumed = Some(pic.clone());
                    break;
                }
            }
            thread::sleep(Duration::from_millis(40));
        }
        let resumed = resumed.expect(&format!(
            "JPEG must refresh after H.264 endpoint disconnect (before={before_drop} last={:?} hud={:?} notices={:?} failed={:?})",
            h.last.as_ref().map(|p| format!("{} · {} #{}", p.kind, p.path, p.seq)),
            h.last_hud,
            h.notices,
            h.failed
        ));
        h.wait_hud("jpeg", "relay", Duration::from_secs(2));
        if let Some(hud) = &h.last_hud {
            assert!(hud.note.contains("not WebRTC P2P"), "{}", hud.note);
        }
        assert!(h
            .notices
            .iter()
            .any(|n| n.contains("JPEG over the relay") || n.contains("Live video is not up")));
        assert!(
            h.failed.is_empty(),
            "disconnect fallback must not hard-fail: {:?}",
            h.failed
        );
        eprintln!(
            "t449 harness h264-then-jpeg: h264 {} · {} #{}, resumed jpeg #{}",
            video.kind, video.path, video.seq, resumed.seq
        );
    }

    #[test]
    fn missing_grant_is_rejected_and_does_not_show_p2p() {
        let jpeg = Arc::new(|| Err("not allowed: missing grant".to_string()));
        let mut h = Harness::start(Arc::new(DenySignal), jpeg, IceFault::None);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && h.failed.is_empty() {
            h.pump();
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            h.failed
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("not allowed")),
            "missing grant must fail, got {:?}",
            h.failed
        );
        if let Some(pic) = &h.last {
            panic!("no-grant session published a picture: {pic:?}");
        }
        if let Some(hud) = &h.last_hud {
            assert_ne!(hud.path, "host");
            assert_ne!(hud.path, "private");
            assert_ne!(hud.kind, "h264");
        }
        eprintln!("t449 harness no-grant: failed={:?}", h.failed);
    }

    #[test]
    fn jpeg_stills_rate_is_measured_from_a_real_sequence() {
        let (jpeg, seq) = jpeg_source();
        let mut h = Harness::start(
            Arc::new(NodeSignal {
                handler: mock_handler(),
            }),
            jpeg,
            IceFault::RelayPolicyWithoutTurn,
        );
        let first = h.wait_picture("jpeg", Duration::from_secs(4));
        assert_eq!(first.kind, "jpeg");
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut later = first.clone();
        while Instant::now() < deadline {
            h.pump();
            if let Some(pic) = h.last.clone() {
                later = pic;
            }
            if later.seq >= first.seq + 4 {
                if let Some(hud) = &h.last_hud {
                    if hud.kind == "jpeg" && hud.fps > 0.05 {
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            later.seq >= first.seq + 4,
            "need a real stills sequence, first={} later={}",
            first.seq,
            later.seq
        );
        let hud = h.last_hud.as_ref().expect("JPEG HUD after stills sequence");
        assert_eq!(hud.kind, "jpeg");
        assert_eq!(hud.path, "relay");
        assert!(
            hud.fps > 0.05,
            "measured stills rate must be > 0 after several JPEGs, got {}",
            hud.fps
        );
        // Harness injects stills every 50ms (~20 Hz). Allow jitter, but
        // reject a zero / near-zero that would display as fps  0.0.
        assert!(
            hud.fps >= 5.0 && hud.fps <= 40.0,
            "stills rate should track the 50ms inject interval, got {} Hz (seq {} -> {}, grabs={})",
            hud.fps,
            first.seq,
            later.seq,
            seq.load(AtomicOrdering::Relaxed)
        );
        let rate = super::super::chrome::session_stats_rate_line("jpeg", hud.fps);
        assert!(
            rate.starts_with("stills  ") && rate.ends_with(" Hz"),
            "popover must show a stills Hz, not fps  0.0: {rate}"
        );
        assert_ne!(rate, "fps  0.0");
        assert_eq!(
            super::super::chrome::session_stats_bitrate_line("jpeg", 0),
            "bitrate  n/a"
        );
        assert_eq!(
            super::super::chrome::session_stats_latency_line("jpeg", 0),
            "latency  n/a"
        );
        eprintln!(
            "t449 harness stills-rate: seq {} -> {}, hud fps={:.1}, line={rate}",
            first.seq, later.seq, hud.fps
        );
    }

    #[test]
    fn negotiation_hud_stays_jpeg_through_offer_answer_wait_timeout_and_close() {
        // 0938 GUI path: JPEG already on screen, offer/answer complete,
        // waiting for a pair, 12s no-pair timeout, then close. The painted
        // path must stay jpeg · relay the whole time; stats must not say
        // H.264 or P2P, and must not show fps  0.0 once stills are measured.
        let (jpeg, _) = jpeg_source();
        let mut h = Harness::start(
            Arc::new(NodeSignal {
                handler: mock_handler(),
            }),
            jpeg,
            IceFault::NoPairAfterSignaling,
        );
        let first = h.wait_picture("jpeg", Duration::from_secs(4));
        assert_eq!(first.path, "relay");
        h.wait_hud("jpeg", "relay", Duration::from_secs(2));

        let mut saw_offer = false;
        let mut saw_answer = false;
        let mut saw_waiting = false;
        let mut saw_timeout = false;
        // Connect + 12s no-pair deadline, plus slack for logging/close.
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            h.pump();
            for hs in &h.handshakes {
                let lower = hs.to_ascii_lowercase();
                if lower.contains("sending webrtc offer")
                    || lower.contains("signal offer")
                    || lower.contains("local offer")
                {
                    saw_offer = true;
                }
                if lower.contains("offer answered") || lower.contains("applying remote answer") {
                    saw_answer = true;
                }
                if lower.contains("waiting for ice pair") {
                    saw_waiting = true;
                }
                if lower.contains("no selected ice pair") {
                    saw_timeout = true;
                }
            }
            if saw_timeout {
                break;
            }
            // Mid-negotiation: already-rendered JPEG must not be overwritten
            // by a speculative h264 / connecting / P2P HUD.
            assert!(
                !h.hud_history
                    .iter()
                    .any(|(k, p, _)| k == "h264" || p == "connecting"),
                "HUD must stay off h264/connecting during negotiation: {:?} handshakes={:?}",
                h.hud_history,
                h.handshakes
            );
            assert!(
                h.links
                    .iter()
                    .all(|l| l != "h264 · connecting" && !l.to_ascii_lowercase().contains("h264")),
                "link must not claim H.264 before a decoded frame: {:?}",
                h.links
            );
            if let Some(pic) = &h.last {
                assert_eq!(
                    pic.kind, "jpeg",
                    "picture flipped off JPEG mid-negotiation: {pic:?}"
                );
                assert_eq!(pic.path, "relay");
            }
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            saw_offer,
            "expected an offer stage, handshakes={:?}",
            h.handshakes
        );
        assert!(
            saw_answer,
            "expected an answered offer, handshakes={:?}",
            h.handshakes
        );
        assert!(
            saw_waiting,
            "expected waiting for ICE pair / video, handshakes={:?}",
            h.handshakes
        );
        assert!(
            saw_timeout,
            "expected 12s no-selected-pair terminal reason, handshakes={:?}",
            h.handshakes
        );
        let last_hs = h.handshakes.last().cloned().unwrap_or_default();
        assert!(
            last_hs.contains("no selected ICE pair"),
            "terminal handshake must keep the no-pair reason: {last_hs:?} all={:?}",
            h.handshakes
        );
        assert!(
            h.handshakes.iter().all(|hs| !hs.contains("signal close")),
            "cleanup must not occupy handshake: {:?}",
            h.handshakes
        );
        let hud = h.last_hud.as_ref().expect("HUD after timeout");
        assert_eq!(hud.kind, "jpeg");
        assert_eq!(hud.path, "relay");
        assert!(hud.note.contains("not WebRTC P2P"), "{}", hud.note);
        assert!(
            hud.fps > 0.05,
            "stills were refreshing through the timeout; rate must be measured, got {}",
            hud.fps
        );
        let rate = super::super::chrome::session_stats_rate_line("jpeg", hud.fps);
        assert_ne!(rate, "fps  0.0");
        assert!(rate.starts_with("stills  "), "{rate}");

        // Close the live session the same way the controller does on exit.
        if let Some(started) = h.started.take() {
            let _enter = h.runtime.enter();
            started.live.stop.store(true, AtomicOrdering::Relaxed);
            started.shots.abort();
            if let Ok(slot) = started.live.viewer.lock() {
                if let Some(viewer) = slot.as_ref() {
                    viewer.close();
                }
            }
        }
        // Allow close acks to drain; handshake must stay on the terminal reason.
        let settle = Instant::now() + Duration::from_secs(2);
        while Instant::now() < settle {
            h.pump();
            thread::sleep(Duration::from_millis(20));
        }
        let last_hs = h.handshakes.last().cloned().unwrap_or_default();
        assert!(
            last_hs.contains("no selected ICE pair"),
            "close must not overwrite the terminal no-pair reason: {last_hs:?} all={:?}",
            h.handshakes
        );
        assert!(
            !h.hud_history
                .iter()
                .any(|(k, p, _)| k == "h264" || p == "connecting"),
            "close must not publish h264/connecting: {:?}",
            h.hud_history
        );
        if let Some(pic) = &h.last {
            assert_eq!(pic.kind, "jpeg");
            assert_eq!(pic.path, "relay");
        }
        eprintln!(
            "t449 harness negotiation-lifecycle: last_hs={last_hs:?} hud={:?} fps={:.1} stills_line={rate} pictures={} notices={:?}",
            h.last_hud.as_ref().map(|h| format!("{} · {}", h.kind, h.path)),
            h.last_hud.as_ref().map(|h| h.fps).unwrap_or(0.0),
            h.last.as_ref().map(|p| p.seq).unwrap_or(0),
            h.notices
        );
    }

    fn short_retry_schedule() -> LiveSchedule {
        LiveSchedule {
            attempt_max: 3,
            ice_wait: Duration::from_millis(800),
            backoff: vec![Duration::from_millis(80), Duration::from_millis(80)],
            offer_budget: 3,
        }
    }

    fn offer_sent_count(h: &Harness) -> usize {
        h.handshakes
            .iter()
            .filter(|hs| hs.contains("sending webrtc offer"))
            .count()
    }

    #[test]
    fn jpeg_retries_then_recovers_h264_without_claiming_p2p_early() {
        let (jpeg, _) = jpeg_source();
        let mut h = Harness::start_scheduled(
            Arc::new(NodeSignal {
                handler: mock_handler(),
            }),
            jpeg,
            short_retry_schedule(),
            Arc::new(|n| {
                if n < 3 {
                    IceFault::NoPairAfterSignaling
                } else {
                    IceFault::None
                }
            }),
        );
        let first = h.wait_picture("jpeg", Duration::from_secs(4));
        assert_eq!(first.path, "relay");
        // Wait through two short no-pair attempts and a third real connect.
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut video = None;
        while Instant::now() < deadline {
            h.pump();
            if let Some(pic) = &h.last {
                if pic.kind == "h264" {
                    video = Some(pic.clone());
                    break;
                }
            }
            // Mid-retry the painted path must stay JPEG / not a fake P2P claim.
            if video.is_none() {
                if let Some(pic) = &h.last {
                    assert_eq!(
                        pic.kind, "jpeg",
                        "must keep JPEG until a real frame: {pic:?}"
                    );
                    assert_eq!(pic.path, "relay");
                }
                assert!(
                    !h.hud_history
                        .iter()
                        .any(|(k, p, _)| k == "h264" || p == "connecting"),
                    "retry attempts must not publish h264/connecting: {:?} hs={:?}",
                    h.hud_history,
                    h.handshakes
                );
            }
            thread::sleep(Duration::from_millis(30));
        }
        let video =
            video.expect(&format!(
            "third attempt should take over with H.264, last={:?} hud={:?} hs={:?} notices={:?}",
            h.last.as_ref().map(|p| format!("{} · {} #{}", p.kind, p.path, p.seq)),
            h.last_hud,
            h.handshakes,
            h.notices
        ));
        assert_ne!(video.path, "relay", "recovered H.264 is not the JPEG relay");
        assert_ne!(video.path, "tailscale");
        assert!(
            offer_sent_count(&h) >= 3,
            "expected three offers (two misses + recover), got {} hs={:?}",
            offer_sent_count(&h),
            h.handshakes
        );
        assert!(
            offer_sent_count(&h) <= 6,
            "must not hammer the node: {}",
            offer_sent_count(&h)
        );
        assert!(
            h.handshakes
                .iter()
                .any(|hs| hs.contains("starting attempt") || hs.contains("retry in")),
            "retry progress should be visible: {:?}",
            h.handshakes
        );
        assert!(
            h.failed.is_empty(),
            "recovery must not hard-fail: {:?}",
            h.failed
        );
        eprintln!(
            "t450 harness retry-recover: jpeg #{} then {} · {} #{}, offers={} hs_last={:?}",
            first.seq,
            video.kind,
            video.path,
            video.seq,
            offer_sent_count(&h),
            h.handshakes.last()
        );
    }

    #[test]
    fn exhausted_retries_keep_jpeg_release_viewer_and_stop() {
        let (jpeg, seq) = jpeg_source();
        let mut h = Harness::start_scheduled(
            Arc::new(NodeSignal {
                handler: mock_handler(),
            }),
            jpeg,
            short_retry_schedule(),
            Arc::new(|_| IceFault::NoPairAfterSignaling),
        );
        let first = h.wait_picture("jpeg", Duration::from_secs(4));
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut terminal = None;
        while Instant::now() < deadline {
            h.pump();
            if let Some(hs) = h
                .handshakes
                .iter()
                .rev()
                .find(|hs| hs.contains("stopped after") && hs.contains("no selected ICE pair"))
            {
                terminal = Some(hs.clone());
                break;
            }
            if let Some(pic) = &h.last {
                assert_eq!(pic.kind, "jpeg");
                assert_eq!(pic.path, "relay");
            }
            thread::sleep(Duration::from_millis(30));
        }
        let terminal = terminal.expect(&format!(
            "expected terminal after 3 attempts, hs={:?} notices={:?}",
            h.handshakes, h.notices
        ));
        assert!(
            !h.hud_history.iter().any(|(k, _, _)| k == "h264"),
            "exhausted retries must not claim H.264: {:?}",
            h.hud_history
        );
        let offers = offer_sent_count(&h);
        assert_eq!(
            offers, 3,
            "offer budget is 3, got {offers} hs={:?}",
            h.handshakes
        );
        // Resource release: the attempt viewer must be closed and dropped.
        if let Some(started) = &h.started {
            let slot = started
                .live
                .viewer
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            assert!(
                slot.is_none(),
                "viewer slot must be released after the last attempt"
            );
        }
        assert!(
            seq.load(AtomicOrdering::Relaxed) >= 2,
            "JPEG stills must keep refreshing after retries stop"
        );
        assert!(first.seq >= 1);
        eprintln!(
            "t450 harness retry-exhausted: terminal={terminal:?} offers={offers} jpeg_seq={}",
            seq.load(AtomicOrdering::Relaxed)
        );
    }

    #[test]
    fn missing_grant_does_not_spend_retry_budget() {
        let jpeg = Arc::new(|| Err("not allowed: missing grant".to_string()));
        let mut h = Harness::start_scheduled(
            Arc::new(DenySignal),
            jpeg,
            short_retry_schedule(),
            Arc::new(|_| IceFault::None),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && h.failed.is_empty() {
            h.pump();
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            h.failed
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("not allowed")),
            "missing grant must fail, got {:?}",
            h.failed
        );
        assert_eq!(
            offer_sent_count(&h),
            0,
            "hard reject must not send renegotiation offers: {:?}",
            h.handshakes
        );
        assert!(
            h.handshakes
                .iter()
                .all(|hs| !hs.contains("starting attempt 2") && !hs.contains("retry in")),
            "must not retry a missing grant: {:?}",
            h.handshakes
        );
        if let Some(pic) = &h.last {
            panic!("no-grant session published a picture: {pic:?}");
        }
        eprintln!(
            "t450 harness no-grant-no-retry: failed={:?} hs={:?}",
            h.failed, h.handshakes
        );
    }
}

#[cfg(test)]
mod handshake_retention_tests {
    use super::{
        handshake_is_cleanup, live_retry_backoff, stills_rate_hz, LiveSchedule, Shared, UiEvent,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn stills_rate_hz_needs_a_real_span_and_does_not_invent_zero() {
        assert_eq!(stills_rate_hz(&[]), None);
        let t0 = Instant::now();
        assert_eq!(stills_rate_hz(&[t0]), None);
        assert_eq!(stills_rate_hz(&[t0, t0]), None);
        let t1 = t0 + Duration::from_millis(800);
        let t2 = t0 + Duration::from_millis(1600);
        let hz = stills_rate_hz(&[t0, t1, t2]).expect("three 800ms stills");
        assert!(
            (hz - 1.25).abs() < 0.01,
            "800ms stills should be 1.25 Hz, got {hz}"
        );
    }

    #[test]
    fn live_retry_backoff_is_bounded_and_does_not_run_forever() {
        let schedule = LiveSchedule::default();
        assert_eq!(schedule.attempt_max, 3);
        assert_eq!(schedule.offer_budget, 6);
        assert_eq!(live_retry_backoff(&schedule, 0), None);
        assert_eq!(
            live_retry_backoff(&schedule, 1),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            live_retry_backoff(&schedule, 2),
            Some(Duration::from_secs(6))
        );
        assert_eq!(live_retry_backoff(&schedule, 3), None);
        assert_eq!(live_retry_backoff(&schedule, 10), None);
        let once = LiveSchedule::once();
        assert_eq!(once.attempt_max, 1);
        assert_eq!(live_retry_backoff(&once, 1), None);
    }

    #[test]
    fn cleanup_and_keyframe_acks_do_not_count_as_handshake_progress() {
        assert!(handshake_is_cleanup("signal close sent"));
        assert!(handshake_is_cleanup("signal close ok 1098ms"));
        assert!(handshake_is_cleanup("signal keyframe ok 474ms"));
        assert!(handshake_is_cleanup("signal ice sent"));
        assert!(handshake_is_cleanup("signal ice ok 631ms"));
        assert!(!handshake_is_cleanup(
            "signaling complete, waiting for ICE pair / video"
        ));
        assert!(!handshake_is_cleanup("signal offer ok 2241ms sdp_len=2308"));
        assert!(!handshake_is_cleanup(
            "signal offer error 25000ms: webrtc_signal timed out"
        ));
        assert!(!handshake_is_cleanup(
            "webrtc: no selected ICE pair within 12s; JPEG stills remain"
        ));
    }

    #[test]
    fn close_ok_does_not_overwrite_terminal_negotiation_failure() {
        // Real 0910 GUI sequence: offer/answer, wait for pair/video,
        // keyframes, fallback notice, then signal close ok 1098ms which
        // previously replaced the stats handshake.
        let shared = Shared::new();
        shared.begin_handshake();
        shared.set_handshake("webrtc: starting");
        shared.set_handshake("list_monitors ok");
        shared.set_handshake("sending webrtc offer");
        shared.set_handshake("signal offer ok 2241ms sdp_len=2308 session_len=78");
        shared.set_handshake("signaling complete, waiting for ICE pair / video");
        shared.set_handshake("signal keyframe sent");
        shared.set_handshake("signal keyframe ok 1267ms");
        let reason = "webrtc: no selected ICE pair within 12s; JPEG stills remain";
        shared.set_handshake_terminal(reason);
        shared.set_handshake("signal close sent");
        shared.set_handshake("signal close ok 1098ms");
        let stages: Vec<String> = shared
            .drain()
            .into_iter()
            .filter_map(|ev| match ev {
                UiEvent::Handshake { stage: text, .. } => Some(text),
                _ => None,
            })
            .collect();
        assert!(
            stages.iter().any(|s| s == reason),
            "terminal reason missing: {stages:?}"
        );
        assert_eq!(
            stages.last().map(String::as_str),
            Some(reason),
            "close must not overwrite the terminal reason, got {stages:?}"
        );
        assert!(
            stages.iter().all(|s| !s.contains("signal close")),
            "cleanup stages must not appear in the handshake HUD: {stages:?}"
        );
        assert!(
            stages
                .iter()
                .all(|s| !s.starts_with("signal keyframe") && !s.starts_with("signal ice ")),
            "routine ice/keyframe acks must not occupy handshake: {stages:?}"
        );
    }

    #[test]
    fn next_attempt_can_replace_a_previous_terminal_reason() {
        let shared = Shared::new();
        shared
            .set_handshake_terminal("webrtc: no selected ICE pair within 12s; JPEG stills remain");
        shared.begin_handshake();
        shared.set_handshake("webrtc: starting");
        let stages: Vec<String> = shared
            .drain()
            .into_iter()
            .filter_map(|ev| match ev {
                UiEvent::Handshake { stage: text, .. } => Some(text),
                _ => None,
            })
            .collect();
        assert_eq!(stages.last().map(String::as_str), Some("webrtc: starting"));
    }
}

#[cfg(test)]
mod worker_client_recovery_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
    use std::sync::Mutex;

    struct FakeClient {
        id: u32,
        alive: AtomicBool,
        lists: Mutex<Vec<Result<Vec<MonitorEntry>, String>>>,
    }

    impl FakeClient {
        fn alive(id: u32, lists: Vec<Result<Vec<MonitorEntry>, String>>) -> Arc<Self> {
            Arc::new(Self {
                id,
                alive: AtomicBool::new(true),
                lists: Mutex::new(lists),
            })
        }

        fn dead(id: u32) -> Arc<Self> {
            Arc::new(Self {
                id,
                alive: AtomicBool::new(false),
                lists: Mutex::new(Vec::new()),
            })
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        fn list_monitors(&self) -> Result<Vec<MonitorEntry>, String> {
            let mut q = self.lists.lock().expect("lists");
            if q.is_empty() {
                return Err("connection closed".into());
            }
            q.remove(0)
        }
    }

    fn sample_monitor() -> MonitorEntry {
        MonitorEntry {
            index: 0,
            name: "Display".into(),
            width: 1280,
            height: 720,
            primary: true,
            capturable: Some(true),
            reason: None,
        }
    }

    #[test]
    fn replace_slot_keeps_alive_unless_forced() {
        let mut slot = Some(FakeClient::alive(1, Vec::new()));
        let kept = replace_worker_client_slot(&mut slot, false, FakeClient::is_alive)
            .expect("alive client");
        assert_eq!(kept.id, 1);
        assert!(slot.is_some());

        let forced = replace_worker_client_slot(&mut slot, true, FakeClient::is_alive);
        assert!(forced.is_none());
        assert!(slot.is_none());
    }

    #[test]
    fn replace_slot_clears_dead_client() {
        let mut slot = Some(FakeClient::dead(7));
        assert!(replace_worker_client_slot(&mut slot, false, FakeClient::is_alive).is_none());
        assert!(slot.is_none());
    }

    #[tokio::test]
    async fn closed_client_rebootstrap_retries_list_once() {
        let connects = Arc::new(AtomicU32::new(0));
        let mut slot: Option<Arc<FakeClient>> =
            Some(FakeClient::alive(1, vec![Err("connection closed".into())]));
        let connects_ensure = Arc::clone(&connects);
        let out = list_monitors_with_once_rebootstrap(
            &mut slot,
            "workstation",
            |slot, force| {
                let connects = Arc::clone(&connects_ensure);
                Box::pin(async move {
                    if let Some(current) =
                        replace_worker_client_slot(slot, force, FakeClient::is_alive)
                    {
                        return Ok(current);
                    }
                    let n = connects.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                    let next = FakeClient::alive(n + 1, vec![Ok(vec![sample_monitor()])]);
                    *slot = Some(Arc::clone(&next));
                    Ok(next)
                })
            },
            |current, _node| Box::pin(async move { current.list_monitors() }),
        )
        .await
        .expect("recovered");
        assert!(out.reconnected);
        assert_eq!(out.monitors.len(), 1);
        assert_eq!(connects.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(slot.as_ref().map(|c| c.id), Some(2));
    }

    #[tokio::test]
    async fn grant_deny_does_not_spend_rebootstrap() {
        let connects = Arc::new(AtomicU32::new(0));
        let mut slot: Option<Arc<FakeClient>> = Some(FakeClient::alive(
            1,
            vec![Err("not allowed: missing grant".into())],
        ));
        let connects_ensure = Arc::clone(&connects);
        let err = list_monitors_with_once_rebootstrap(
            &mut slot,
            "workstation",
            |slot, force| {
                let connects = Arc::clone(&connects_ensure);
                Box::pin(async move {
                    if let Some(current) =
                        replace_worker_client_slot(slot, force, FakeClient::is_alive)
                    {
                        return Ok(current);
                    }
                    connects.fetch_add(1, AtomicOrdering::SeqCst);
                    Err("should not reconnect on grant deny".into())
                })
            },
            |current, _node| Box::pin(async move { current.list_monitors() }),
        )
        .await
        .expect_err("grant deny stays fatal");
        assert!(err.contains("not allowed"), "{err}");
        assert_eq!(connects.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(slot.as_ref().map(|c| c.id), Some(1));
    }

    #[tokio::test]
    async fn second_closed_list_fails_without_another_bootstrap() {
        let connects = Arc::new(AtomicU32::new(0));
        let mut slot: Option<Arc<FakeClient>> =
            Some(FakeClient::alive(1, vec![Err("connection closed".into())]));
        let connects_ensure = Arc::clone(&connects);
        let err = list_monitors_with_once_rebootstrap(
            &mut slot,
            "workstation",
            |slot, force| {
                let connects = Arc::clone(&connects_ensure);
                Box::pin(async move {
                    if let Some(current) =
                        replace_worker_client_slot(slot, force, FakeClient::is_alive)
                    {
                        return Ok(current);
                    }
                    let n = connects.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                    let next = FakeClient::alive(n + 1, vec![Err("connection closed".into())]);
                    *slot = Some(Arc::clone(&next));
                    Ok(next)
                })
            },
            |current, _node| Box::pin(async move { current.list_monitors() }),
        )
        .await
        .expect_err("bounded once");
        assert_eq!(err, "connection closed");
        assert_eq!(
            connects.load(AtomicOrdering::SeqCst),
            1,
            "must not loop saved_client forever"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_worker_recovers_dead_client_for_pty_open_and_files_after_prior_shell_exit() {
        use agentlink_core::client::UserSession;
        use agentlink_core::NodePolicy;
        use agentlink_node::{run as run_node, NodeConfig};
        use agentlink_relay::{RelayConfig, RelayHandle};
        use tokio_util::sync::CancellationToken;

        let tmp = tempfile::tempdir().expect("tempdir");
        let relay = RelayHandle::spawn(RelayConfig {
            bind: "127.0.0.1:0".parse().expect("bind"),
            data_dir: tmp.path().join("relay"),
            capture: None,
            database_url: None,
            allow_signup: false,
            bootstrap_admin: true,
            db_schema: None,
            trust_proxy: Vec::new(),
            print_admin_token: false,
            legacy_admin_override: Some((true, Some(86_400))),
        })
        .await
        .expect("spawn relay");
        let admin_pw = relay.bootstrap_password.clone().expect("bootstrap pw");
        let relay_url = format!("wss://{}/v1/connect", relay.local_addr);

        // Pair and boot a real node ("sufa-sim") with root at tmp/work.
        let work_root = tmp.path().join("work");
        std::fs::create_dir_all(&work_root).expect("work root");
        std::fs::write(work_root.join("hello.txt"), b"ok\n").expect("write hello.txt");
        let setup_client = Client::connect(&ClientSettings {
            relay: relay_url.clone(),
            token: relay.admin_token.clone(),
            fingerprint: relay.fingerprint.clone(),
            trust: None,
        })
        .await
        .expect("setup client");
        let pair = setup_client
            .create_pairing_token("sufa-sim", NodePolicy::exec(), 600)
            .await
            .expect("pair");
        let node_dir = tmp.path().join("node");
        std::fs::create_dir_all(&node_dir).expect("node dir");
        let node_stop = CancellationToken::new();
        let node_task = tokio::spawn(run_node(
            NodeConfig {
                relay_url: relay_url.clone(),
                fingerprint: relay.fingerprint.clone(),
                trust: None,
                data_dir: node_dir.clone(),
                name: "sufa-sim".into(),
                pairing_token: Some(pair.token),
                root: Some(work_root),
                max_policy: NodePolicy::phase1_ceiling(),
                version: "test".into(),
                extensions: Vec::new(),
                policy_hook: None,
                capture: None,
            },
            node_stop.clone(),
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let box_id = loop {
            if let Ok(nodes) = setup_client.list_nodes().await {
                if let Some(n) = nodes.into_iter().find(|n| n.name == "sufa-sim" && n.online) {
                    break n.id;
                }
            }
            assert!(std::time::Instant::now() < deadline, "node never came online");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        // Pre-create controller config_dir identity + local signed grant for sufa-sim.
        let config_dir = tmp.path().join("controller-cfg");
        std::fs::create_dir_all(&config_dir).expect("cfg dir");
        let ctrl_id = Identity::load_or_create(&config_dir.join("identity.json")).expect("id");
        let grant = agentlink_core::grant::issue_local_grant(&node_dir, &box_id, ctrl_id.public_hex())
            .expect("issue grant");
        agentlink_core::grant::save_grant(&config_dir, &grant).expect("save grant");

        // Launch the REAL controller worker thread.
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let shared = Arc::new(Shared::new());
        let shared_worker = Arc::clone(&shared);
        let cfg_worker = config_dir.clone();
        let worker_thread = std::thread::spawn(move || {
            super::run(cmd_rx, shared_worker, cfg_worker);
        });

        cmd_tx
            .send(Cmd::Login {
                username: "admin".into(),
                password: admin_pw.clone(),
                totp: String::new(),
                relay: relay_url.clone(),
                pin: relay.fingerprint.clone(),
                trust: String::new(),
            })
            .expect("send login");

        let wait_event = |pred: &dyn Fn(&UiEvent) -> bool, label: &str| {
            let until = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                for ev in shared.drain() {
                    if pred(&ev) {
                        return;
                    }
                }
                assert!(std::time::Instant::now() < until, "timed out waiting for {label}");
                std::thread::sleep(Duration::from_millis(25));
            }
        };
        wait_event(
            &|ev| matches!(ev, UiEvent::Ready { user: Some(_) }),
            "Login Ready",
        );

        // 1. Open PTY #1, execute command, and exit cleanly (`exit`).
        // Windows ConPTY `cmd.exe` requires `\r\n` (CR) to submit a command line.
        const SHELL_ENTER: &[u8] = if cfg!(windows) { b"\r\n" } else { b"\n" };
        cmd_tx
            .send(Cmd::PtyOpen {
                node: box_id.clone(),
                rows: 24,
                cols: 80,
                gen: 1,
            })
            .expect("pty open 1");
        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut pty1_cmd = b"echo PTY1_MARKER && exit".to_vec();
        pty1_cmd.extend_from_slice(SHELL_ENTER);
        cmd_tx
            .send(Cmd::PtyWrite { data: pty1_cmd })
            .expect("pty write 1");
        let mut pty1_out = String::new();
        let mut pty1_done = false;
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !(pty1_out.contains("PTY1_MARKER") && pty1_done) {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Pty { gen: 1, bytes, .. } => {
                        pty1_out.push_str(&String::from_utf8_lossy(&bytes))
                    }
                    UiEvent::PtyDone { gen: 1 } => pty1_done = true,
                    UiEvent::Failed(err) | UiEvent::PtyFailed { message: err, .. } => {
                        panic!("PTY #1 failed unexpectedly: {err}")
                    }
                    _ => {}
                }
            }
            assert!(std::time::Instant::now() < until, "PTY #1 did not finish: {pty1_out:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 2. Kill the worker's cached Client over the real relay wire (revoke old device session
        // + kick active client socket so worker's Client transitions to !is_alive()), then restore
        // a valid fresh login session on disk (matching a still-valid session.json after an AFK drop).
        crate::tray::sign_out(&config_dir)
            .await
            .expect("revoke old session");
        relay.disconnect_clients();
        // Give worker's Client ~300ms to fail its reconnect against the revoked token (`!is_alive()`).
        tokio::time::sleep(Duration::from_millis(400)).await;

        let fresh: UserSession = agentlink_core::client::login_user(
            &relay_url,
            &relay.fingerprint,
            None,
            &ctrl_id,
            "admin",
            &admin_pw,
            None,
            "controller-test",
        )
        .await
        .expect("mint fresh valid session on disk");
        agentlink_core::config::save_session(
            &config_dir,
            &ClientSettings {
                relay: relay_url.clone(),
                token: fresh.access_token,
                fingerprint: relay.fingerprint.clone(),
                trust: None,
            },
            &fresh.user,
            &fresh.refresh_token,
            fresh.access_expires_unix,
        )
        .expect("save fresh session");
        let _ = shared.drain();

        // 3. WITHOUT restarting Controller or re-sending Cmd::Login, open PTY #2 AND list files!
        cmd_tx
            .send(Cmd::List {
                session: 1,
                node: box_id.clone(),
                path: ".".into(),
            })
            .expect("send list");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let mut listed = false;
        while !listed {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Dir { entries, .. } => {
                        assert!(entries.iter().any(|e| e.name == "hello.txt"));
                        listed = true;
                    }
                    UiEvent::Failed(err) | UiEvent::FilesFailed { message: err, .. } => {
                        panic!("Cmd::List failed on dead worker Client instead of rebootstrapping: {err}");
                    }
                    _ => {}
                }
            }
            assert!(std::time::Instant::now() < until, "Cmd::List timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        cmd_tx
            .send(Cmd::PtyOpen {
                node: box_id,
                rows: 24,
                cols: 80,
                gen: 2,
            })
            .expect("send pty open 2");
        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut pty2_cmd = b"echo PTY2_RECOVERED && exit".to_vec();
        pty2_cmd.extend_from_slice(SHELL_ENTER);
        cmd_tx
            .send(Cmd::PtyWrite { data: pty2_cmd })
            .expect("send pty write 2");
        let mut pty2_out = String::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !pty2_out.contains("PTY2_RECOVERED") {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Pty { gen: 2, bytes, .. } => {
                        pty2_out.push_str(&String::from_utf8_lossy(&bytes))
                    }
                    UiEvent::Failed(err) | UiEvent::PtyFailed { message: err, .. } => {
                        panic!("Cmd::PtyOpen #2 failed instead of rebootstrapping: {err}");
                    }
                    _ => {}
                }
            }
            assert!(std::time::Instant::now() < until, "PTY #2 timed out: {pty2_out:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        drop(cmd_tx);
        let _ = worker_thread.join();
        node_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node_task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_worker_non_idempotent_input_executes_at_most_once_on_mid_call_disconnect() {
        use agentlink_core::client::UserSession;
        use agentlink_core::{NodeExtension, NodePolicy, PHASE2_INJECT_INPUT};
        use agentlink_node::{run as run_node, NodeConfig};
        use agentlink_relay::{RelayConfig, RelayHandle};
        use tokio_util::sync::CancellationToken;

        struct CountingInjectExt {
            calls: Arc<AtomicU32>,
            entered_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        }

        impl NodeExtension for CountingInjectExt {
            fn name(&self) -> &'static str {
                PHASE2_INJECT_INPUT
            }
            fn handle(&self, _payload: &serde_json::Value) -> std::result::Result<serde_json::Value, String> {
                self.calls.fetch_add(1, AtomicOrdering::SeqCst);
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::thread::sleep(Duration::from_millis(600));
                Ok(serde_json::json!({"ok": true}))
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let relay = RelayHandle::spawn(RelayConfig {
            bind: "127.0.0.1:0".parse().expect("bind"),
            data_dir: tmp.path().join("relay"),
            capture: None,
            database_url: None,
            allow_signup: false,
            bootstrap_admin: true,
            db_schema: None,
            trust_proxy: Vec::new(),
            print_admin_token: false,
            legacy_admin_override: Some((true, Some(86_400))),
        })
        .await
        .expect("spawn relay");
        let admin_pw = relay.bootstrap_password.clone().expect("bootstrap pw");
        let relay_url = format!("wss://{}/v1/connect", relay.local_addr);

        let setup_client = Client::connect(&ClientSettings {
            relay: relay_url.clone(),
            token: relay.admin_token.clone(),
            fingerprint: relay.fingerprint.clone(),
            trust: None,
        })
        .await
        .expect("setup client");
        let pair = setup_client
            .create_pairing_token("desk-sim", NodePolicy::full(), 600)
            .await
            .expect("pair");
        let node_dir = tmp.path().join("node");
        std::fs::create_dir_all(&node_dir).expect("node dir");
        let calls = Arc::new(AtomicU32::new(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let ext: Arc<dyn NodeExtension> = Arc::new(CountingInjectExt {
            calls: Arc::clone(&calls),
            entered_tx: Mutex::new(Some(entered_tx)),
        });
        let node_stop = CancellationToken::new();
        let node_task = tokio::spawn(run_node(
            NodeConfig {
                relay_url: relay_url.clone(),
                fingerprint: relay.fingerprint.clone(),
                trust: None,
                data_dir: node_dir.clone(),
                name: "desk-sim".into(),
                pairing_token: Some(pair.token),
                root: Some(tmp.path().to_path_buf()),
                max_policy: NodePolicy::full(),
                version: "test".into(),
                extensions: vec![ext],
                policy_hook: None,
                capture: None,
            },
            node_stop.clone(),
        ));
        let box_id = loop {
            if let Ok(nodes) = setup_client.list_nodes().await {
                if let Some(n) = nodes.into_iter().find(|n| n.name == "desk-sim" && n.online) {
                    break n.id;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        };

        let config_dir = tmp.path().join("ctrl");
        std::fs::create_dir_all(&config_dir).expect("cfg");
        let ctrl_id = Identity::load_or_create(&config_dir.join("identity.json")).expect("id");
        let grant =
            agentlink_core::grant::issue_local_grant(&node_dir, &box_id, ctrl_id.public_hex())
                .expect("grant");
        agentlink_core::grant::save_grant(&config_dir, &grant).expect("save grant");

        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let shared = Arc::new(Shared::new());
        let shared_worker = Arc::clone(&shared);
        let cfg_worker = config_dir.clone();
        let worker_thread = std::thread::spawn(move || {
            super::run(cmd_rx, shared_worker, cfg_worker);
        });
        cmd_tx
            .send(Cmd::Login {
                username: "admin".into(),
                password: admin_pw.clone(),
                totp: String::new(),
                relay: relay_url.clone(),
                pin: relay.fingerprint.clone(),
                trust: String::new(),
            })
            .expect("login");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if shared
                .drain()
                .iter()
                .any(|ev| matches!(ev, UiEvent::Ready { user: Some(_) }))
            {
                break;
            }
            assert!(std::time::Instant::now() < until, "login timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Send non-idempotent Cmd::Input (stills fallback extension route).
        cmd_tx
            .send(Cmd::Input {
                session: 1,
                node: box_id.clone(),
                live: String::new(),
                inject: r#"{"action":"click","x":0.5,"y":0.5,"button":"left","count":1}"#.into(),
                barrier: false,
            })
            .expect("send input");

        // Wait until the real node extension handler has ALREADY started executing call #1!
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("extension never entered")
            .expect("entered rx");
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);

        // Kill worker's Client #1 mid-flight before the 600ms extension reply returns, while
        // seeding a valid replacement session on disk (the exact condition where automatic
        // rebootstrap would dangerously replay the already-executed click!).
        crate::tray::sign_out(&config_dir)
            .await
            .expect("revoke session 1");
        relay.disconnect_clients();
        let fresh: UserSession = agentlink_core::client::login_user(
            &relay_url,
            &relay.fingerprint,
            None,
            &ctrl_id,
            "admin",
            &admin_pw,
            None,
            "ctrl-2",
        )
        .await
        .expect("fresh login");
        agentlink_core::config::save_session(
            &config_dir,
            &ClientSettings {
                relay: relay_url.clone(),
                token: fresh.access_token,
                fingerprint: relay.fingerprint.clone(),
                trust: None,
            },
            &fresh.user,
            &fresh.refresh_token,
            fresh.access_expires_unix,
        )
        .expect("save fresh");

        // Wait for UiEvent::Failed from the interrupted Cmd::Input.
        let mut fail_msg = String::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while fail_msg.is_empty() {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Failed(msg) | UiEvent::DesktopFailed { message: msg, .. } => {
                        fail_msg = msg;
                    }
                    _ => {}
                }
            }
            assert!(
                std::time::Instant::now() < until,
                "expected explicit indeterminate-outcome failure, calls={}",
                calls.load(AtomicOrdering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            1,
            "non-idempotent Cmd::Input replayed a second time after mid-call disconnect!"
        );
        assert!(
            fail_msg.to_ascii_lowercase().contains("unknown")
                || fail_msg.to_ascii_lowercase().contains("not automatically retried"),
            "expected explicit indeterminate outcome message, got: {fail_msg}"
        );

        // Next read-only command MUST still reconnect cleanly via pre-call ensure_worker_client!
        cmd_tx
            .send(Cmd::List {
                session: 1,
                node: box_id,
                path: ".".into(),
            })
            .expect("list after drop");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let mut listed = false;
        while !listed {
            for ev in shared.drain() {
                if matches!(ev, UiEvent::Dir { .. }) {
                    listed = true;
                }
            }
            assert!(std::time::Instant::now() < until, "subsequent List did not recover");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        drop(cmd_tx);
        let _ = worker_thread.join();
        node_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node_task).await;
    }

    #[tokio::test]
    async fn mutation_helper_rebuilds_dead_before_send_and_never_replays_connection_closed() {
        // 1. Pre-existing dead handle rebuilds BEFORE sending and runs op once.
        let connects = Arc::new(AtomicU32::new(0));
        let mut slot: Option<Arc<FakeClient>> = Some(FakeClient::dead(1));
        let runs = Arc::new(AtomicU32::new(0));
        let connects_c = Arc::clone(&connects);
        let runs_c = Arc::clone(&runs);
        let ok = run_mutation_at_most_once_inner(
            &mut slot,
            "removing path",
            FakeClient::is_alive,
            |slot, force| {
                let connects = Arc::clone(&connects_c);
                Box::pin(async move {
                    if let Some(cur) =
                        replace_worker_client_slot(slot, force, FakeClient::is_alive)
                    {
                        return Ok(cur);
                    }
                    connects.fetch_add(1, AtomicOrdering::SeqCst);
                    let next = FakeClient::alive(2, Vec::new());
                    *slot = Some(Arc::clone(&next));
                    Ok(next)
                })
            },
            move |cur| {
                Box::pin(async move {
                    runs_c.fetch_add(1, AtomicOrdering::SeqCst);
                    assert_eq!(cur.id, 2);
                    Ok(())
                })
            },
        )
        .await;
        assert!(ok.is_ok());
        assert_eq!(connects.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(runs.load(AtomicOrdering::SeqCst), 1);

        // 2. Live handle returning `"connection closed"` mid-call MUST NOT run op a second time!
        let mut slot2: Option<Arc<FakeClient>> = Some(FakeClient::alive(10, Vec::new()));
        let runs2 = Arc::new(AtomicU32::new(0));
        let connects2 = Arc::new(AtomicU32::new(0));
        let runs2_c = Arc::clone(&runs2);
        let connects2_c = Arc::clone(&connects2);
        let err = run_mutation_at_most_once_inner(
            &mut slot2,
            "saving file",
            FakeClient::is_alive,
            |slot, force| {
                let connects = Arc::clone(&connects2_c);
                Box::pin(async move {
                    if let Some(cur) =
                        replace_worker_client_slot(slot, force, FakeClient::is_alive)
                    {
                        return Ok(cur);
                    }
                    connects.fetch_add(1, AtomicOrdering::SeqCst);
                    let next = FakeClient::alive(11, Vec::new());
                    *slot = Some(Arc::clone(&next));
                    Ok(next)
                })
            },
            move |_cur| {
                Box::pin(async move {
                    runs2_c.fetch_add(1, AtomicOrdering::SeqCst);
                    Err::<(), String>("connection closed".into())
                })
            },
        )
        .await
        .expect_err("mid-call connection closed must fail without re-running");
        assert_eq!(runs2.load(AtomicOrdering::SeqCst), 1, "must execute at most once");
        assert_eq!(connects2.load(AtomicOrdering::SeqCst), 0, "must not force-rebootstrap mid-mutation");
        assert!(slot2.is_none(), "dead slot must be cleared for next command");
        assert!(err.contains("outcome is unknown") && err.contains("not automatically retried"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_worker_pty_survives_four_token_rotations_bc97_node_detach_and_recovers_after_node_restart() {
        use agentlink_core::{NodePolicy, Identity};
        use agentlink_node::{run as run_node, NodeConfig};
        use agentlink_relay::{RelayConfig, RelayHandle};
        use tokio_util::sync::CancellationToken;

        let tmp = tempfile::tempdir().expect("tempdir");
        let relay = RelayHandle::spawn(RelayConfig {
            bind: "127.0.0.1:0".parse().expect("bind"),
            data_dir: tmp.path().join("relay"),
            capture: None,
            database_url: None,
            allow_signup: false,
            bootstrap_admin: true,
            db_schema: None,
            trust_proxy: Vec::new(),
            print_admin_token: false,
            legacy_admin_override: Some((true, Some(86_400))),
        })
        .await
        .expect("spawn relay");
        let admin_pw = relay.bootstrap_password.clone().expect("bootstrap pw");
        let relay_url = format!("wss://{}/v1/connect", relay.local_addr);

        let setup_client = Client::connect(&ClientSettings {
            relay: relay_url.clone(),
            token: relay.admin_token.clone(),
            fingerprint: relay.fingerprint.clone(),
            trust: None,
        })
        .await
        .expect("setup client");
        let pair = setup_client
            .create_pairing_token("sufa-sim", NodePolicy::full(), 600)
            .await
            .expect("pairing");

        let node_dir = tmp.path().join("node");
        std::fs::create_dir_all(&node_dir).expect("node dir");
        let node_stop = CancellationToken::new();
        let node_task = tokio::spawn(run_node(
            NodeConfig {
                relay_url: relay_url.clone(),
                fingerprint: relay.fingerprint.clone(),
                trust: None,
                data_dir: node_dir.clone(),
                name: "sufa-sim".into(),
                pairing_token: Some(pair.token),
                root: Some(tmp.path().to_path_buf()),
                max_policy: NodePolicy::full(),
                version: "bc97-compat".into(),
                extensions: Vec::new(),
                policy_hook: None,
                capture: None,
            },
            node_stop.clone(),
        ));

        let sufa_id = loop {
            if let Ok(nodes) = setup_client.list_nodes().await {
                if let Some(n) = nodes.into_iter().find(|n| n.name == "sufa-sim" && n.online) {
                    break n.id;
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        };

        let config_dir = tmp.path().join("box-ctrl");
        std::fs::create_dir_all(&config_dir).expect("box cfg");
        let ctrl_id = Identity::load_or_create(&config_dir.join("identity.json")).expect("id");
        let grant =
            agentlink_core::grant::issue_local_grant(&node_dir, &sufa_id, ctrl_id.public_hex())
                .expect("grant");
        agentlink_core::grant::save_grant(&config_dir, &grant).expect("save grant");

        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let shared = Arc::new(Shared::new());
        let shared_worker = Arc::clone(&shared);
        let cfg_worker = config_dir.clone();
        let worker_thread = std::thread::spawn(move || {
            super::run(cmd_rx, shared_worker, cfg_worker);
        });

        cmd_tx
            .send(Cmd::Login {
                username: "admin".into(),
                password: admin_pw,
                totp: String::new(),
                relay: relay_url.clone(),
                pin: relay.fingerprint.clone(),
                trust: String::new(),
            })
            .expect("login");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if shared
                .drain()
                .iter()
                .any(|ev| matches!(ev, UiEvent::Ready { user: Some(_) }))
            {
                break;
            }
            assert!(std::time::Instant::now() < until, "login timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Open PTY gen 1 and record the live shell PID (`$$`).
        cmd_tx
            .send(Cmd::PtyOpen {
                node: sufa_id.clone(),
                rows: 24,
                cols: 80,
                gen: 1,
            })
            .expect("open gen 1");
        tokio::time::sleep(Duration::from_millis(200)).await;
        cmd_tx
            .send(Cmd::PtyWrite {
                data: b"printf 'BOOT_%s:%s:END\\n' 'PID' \"$$\"\n".to_vec(),
            })
            .expect("write boot pid");
        let mut out = String::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let boot_pid = loop {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Pty { gen: 1, bytes, .. } => out.push_str(&String::from_utf8_lossy(&bytes)),
                    UiEvent::PtyFailed { gen: 1, message } => {
                        panic!("gen 1 failed at boot: {message}");
                    }
                    _ => {}
                }
            }
            if let Some(start) = out.find("BOOT_PID:") {
                let rest = &out[start + "BOOT_PID:".len()..];
                if let Some(end) = rest.find(":END") {
                    let cand = &rest[..end];
                    if !cand.is_empty() && cand.chars().all(|c| c.is_ascii_digit()) {
                        break cand.to_string();
                    }
                }
            }
            assert!(std::time::Instant::now() < until, "boot pid timed out: {out:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        // Phase A: Simulate 4 consecutive 20-minute bc97 relay token-expiry kicks
        // (~80m of controller uptime): age `access_expires_unix` into the refresh
        // window and drop the client socket (`release_client` wipes `hub.routes`).
        for cycle in 1..=4 {
            let mut file = agentlink_core::config::load_file(&config_dir).expect("load cfg");
            let cur_settings = settings_of(&file).expect("settings");
            let cur_user = file.user.take().unwrap_or_else(|| "admin".into());
            let cur_refresh = file.refresh_token.take().expect("refresh token");
            agentlink_core::config::save_session(
                &config_dir,
                &cur_settings,
                &cur_user,
                &cur_refresh,
                agentlink_core::util::unix_now() + 30,
            )
            .expect("age access_expires_unix");

            relay.disconnect_clients();
            tokio::time::sleep(Duration::from_millis(450)).await;

            let marker = format!("ROTATION_OK_{cycle}_");
            let cmd_line = format!("printf 'ROTATION_%s_{cycle}_%s:END\\n' 'OK' \"$$\"\n");
            cmd_tx
                .send(Cmd::PtyWrite {
                    data: cmd_line.into_bytes(),
                })
                .expect("write after rotation");
            let want = format!("{marker}{boot_pid}:END");
            let until = std::time::Instant::now() + Duration::from_secs(10);
            while !out.contains(&want) {
                for ev in shared.drain() {
                    match ev {
                        UiEvent::Pty { gen: 1, bytes, .. } => {
                            out.push_str(&String::from_utf8_lossy(&bytes))
                        }
                        UiEvent::PtyFailed { gen: 1, message } => {
                            panic!("PTY died on rotation cycle {cycle}: {message}");
                        }
                        UiEvent::PtyDone { gen: 1 } => {
                            panic!("PTY unexpectedly ended on rotation cycle {cycle}");
                        }
                        _ => {}
                    }
                }
                assert!(
                    std::time::Instant::now() < until,
                    "cycle {cycle} did not echo {want:?}; got tail={:?}",
                    &out[out.len().saturating_sub(200)..]
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        // Phase B1: Un-upgraded bc97 relay route loss while remote PTY remains alive
        // (e.g. bc97 node brief link flap where bc97 kept `live.pty` open while relay
        // `detach()` wiped `hub.routes[R_open]`, or relay route eviction). Typing into
        // the PTY triggers `rebind_stream()` after 450ms of stream silence and delivers
        // the echoed output from the SAME shell PID (`boot_pid`)!
        relay.testing_clear_routes();
        cmd_tx
            .send(Cmd::PtyWrite {
                data: b"printf 'NODE_%s:%s:END\\n' 'DETACH_HEALED' \"$$\"\n".to_vec(),
            })
            .expect("write after route clear");
        let want_detach = format!("NODE_DETACH_HEALED:{boot_pid}:END");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !out.contains(&want_detach) {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Pty { gen: 1, bytes, .. } => out.push_str(&String::from_utf8_lossy(&bytes)),
                    UiEvent::PtyFailed { gen: 1, message } => {
                        panic!("PTY failed instead of healing cleared relay route: {message}");
                    }
                    _ => {}
                }
            }
            assert!(
                std::time::Instant::now() < until,
                "post-route-clear output never arrived (silent keystroke black hole!): tail={:?}",
                &out[out.len().saturating_sub(200)..]
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Phase B2: Node WebSocket drop on a `cd30c9ed+` node (`stop_live_sessions`
        // closes `live.pty` while `live.socket` is detached so `End` could not cross
        // the wire, while Controller's WebSocket stayed open). Previously left the
        // Controller GUI permanently stuck at a fake live prompt swallowing every key!
        // Now `PtyProbe` / `PtyWrite` immediately detects `not found: pty session` and
        // transitions `gen: 1` cleanly to `PtyDone` so `Reopen shell` is available.
        relay.disconnect_nodes();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(nodes) = setup_client.list_nodes().await {
                if nodes.iter().any(|n| n.id == sufa_id && n.online) {
                    break;
                }
            }
            assert!(std::time::Instant::now() < until, "node did not reconnect");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        cmd_tx.send(Cmd::PtyProbe).expect("probe after node drop");
        let mut saw_b2_failed = false;
        let mut saw_b2_done = false;
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !(saw_b2_failed && saw_b2_done) {
            for ev in shared.drain() {
                match ev {
                    UiEvent::PtyFailed { gen: 1, .. } => saw_b2_failed = true,
                    UiEvent::PtyDone { gen: 1 } => saw_b2_done = true,
                    _ => {}
                }
            }
            assert!(
                std::time::Instant::now() < until,
                "detached node PTY close was not detected by PtyProbe!"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Reopen (`gen: 2`) before Phase C so we also verify full daemon restart + E2E reset!
        cmd_tx
            .send(Cmd::PtyOpen {
                node: sufa_id.clone(),
                rows: 24,
                cols: 80,
                gen: 2,
            })
            .expect("open gen 2");
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Phase C: Full remote node daemon restart (`e2e session reset` + vanished PTY)
        // while Controller stays running. `PtyWrite` re-handshakes E2E automatically,
        // detects `not found: pty session` -> `PtyDone { gen: 2 }`, and `gen: 3` Reopen
        // creates a fresh live shell!
        node_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node_task).await;

        let node_stop_2 = CancellationToken::new();
        let node_task_2 = tokio::spawn(run_node(
            NodeConfig {
                relay_url: relay_url.clone(),
                fingerprint: relay.fingerprint.clone(),
                trust: None,
                data_dir: node_dir.clone(),
                name: "sufa-sim".into(),
                pairing_token: None,
                root: Some(tmp.path().to_path_buf()),
                max_policy: NodePolicy::full(),
                version: "bc97-compat".into(),
                extensions: Vec::new(),
                policy_hook: None,
                capture: None,
            },
            node_stop_2.clone(),
        ));
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(nodes) = setup_client.list_nodes().await {
                if nodes.iter().any(|n| n.id == sufa_id && n.online) {
                    break;
                }
            }
            assert!(std::time::Instant::now() < until, "restarted node not online");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        cmd_tx
            .send(Cmd::PtyWrite {
                data: b"printf 'SHOULD_FAIL'\n".to_vec(),
            })
            .expect("write to dead remote pty");
        let mut saw_failed_2 = false;
        let mut saw_done_2 = false;
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !(saw_failed_2 && saw_done_2) {
            for ev in shared.drain() {
                match ev {
                    UiEvent::PtyFailed { gen: 2, .. } => saw_failed_2 = true,
                    UiEvent::PtyDone { gen: 2 } => saw_done_2 = true,
                    _ => {}
                }
            }
            assert!(
                std::time::Instant::now() < until,
                "vanished remote PTY stayed in fake-alive state! failed={saw_failed_2} done={saw_done_2}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Now 1-click Reopen (`gen: 3`) on the SAME Controller worker creates a real new shell!
        cmd_tx
            .send(Cmd::PtyOpen {
                node: sufa_id,
                rows: 24,
                cols: 80,
                gen: 3,
            })
            .expect("reopen gen 3");
        tokio::time::sleep(Duration::from_millis(200)).await;
        cmd_tx
            .send(Cmd::PtyWrite {
                data: b"printf 'FRESH_%s:%s:END\\n' 'GEN3_OK' \"$$\"\n".to_vec(),
            })
            .expect("write gen 3");
        let mut out3 = String::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !out3.contains("FRESH_GEN3_OK:") || !out3.contains(":END") {
            for ev in shared.drain() {
                match ev {
                    UiEvent::Pty { gen: 3, bytes, .. } => out3.push_str(&String::from_utf8_lossy(&bytes)),
                    UiEvent::PtyFailed { gen: 3, message } => {
                        panic!("reopened gen 3 failed: {message}");
                    }
                    _ => {}
                }
            }
            assert!(std::time::Instant::now() < until, "gen 3 timed out: {out3:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        drop(cmd_tx);
        let _ = worker_thread.join();
        node_stop_2.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node_task_2).await;
    }
}

#[cfg(test)]
mod pty_fairness_tests {
    use super::{spawn_pty, PtyCmd, Shared, UiEvent};
    use agentlink_core::protocol::Envelope;
    use agentlink_core::{util, PtySession};
    use std::sync::Arc;
    use std::time::Duration;

    /// Production-path J-06 regression: drive the real [`spawn_pty`] loop with a
    /// [`PtySession::test_io`] flood of `Envelope::Chunk` and assert `PtyCmd::Close`
    /// completes promptly (the Stage J starvation failure mode).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_pty_close_beats_chunk_flood() {
        let io = PtySession::test_io();
        let shared = Arc::new(Shared::new());
        let cmd_tx = spawn_pty(io.session, Arc::clone(&shared), 42, (24, 80));

        let flood_tx = io.tx.clone();
        let flood = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                seq = seq.saturating_add(1);
                let env = Envelope::Chunk {
                    request_id: "pty-test".into(),
                    stream: "pty".into(),
                    data_b64: util::b64_encode(b"Y"),
                    seq,
                    pty_meta: None,
                };
                if flood_tx.send(env).await.is_err() {
                    break;
                }
            }
        });

        // Let the pending queue and spawn_pty select arm see continuous output.
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (done, done_rx) = tokio::sync::oneshot::channel();
        cmd_tx
            .send(PtyCmd::Close(Some(done)))
            .expect("pty cmd channel open");
        let closed = tokio::time::timeout(Duration::from_millis(750), done_rx).await;
        flood.abort();
        assert!(
            closed.is_ok() && closed.unwrap().is_ok(),
            "spawn_pty must apply Close under an always-ready Chunk flood"
        );

        // Optional: confirm the loop observed some output (flood was real).
        let saw_data = shared.drain().into_iter().any(|ev| {
            matches!(ev, UiEvent::Pty { gen: 42, .. })
        });
        let _ = saw_data; // flood may race Close before first push; Close success is the gate
    }

    /// Same production path as Close: `PtyCmd::Write([0x03])` (Ctrl+C) shares the
    /// biased cmd-before-recv arm. Assert the write hook sees `^C` promptly under
    /// an always-ready Chunk flood (Stage J R3 residual).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_pty_ctrl_c_beats_chunk_flood() {
        let io = PtySession::test_io();
        let mut writes = io.writes;
        let shared = Arc::new(Shared::new());
        let cmd_tx = spawn_pty(io.session, Arc::clone(&shared), 43, (24, 80));

        let flood_tx = io.tx.clone();
        let flood = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                seq = seq.saturating_add(1);
                let env = Envelope::Chunk {
                    request_id: "pty-test".into(),
                    stream: "pty".into(),
                    data_b64: util::b64_encode(b"Y"),
                    seq,
                    pty_meta: None,
                };
                if flood_tx.send(env).await.is_err() {
                    break;
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(30)).await;

        cmd_tx
            .send(PtyCmd::Write(vec![0x03], None))
            .expect("pty cmd channel open");
        let written = tokio::time::timeout(Duration::from_millis(750), writes.recv()).await;
        flood.abort();
        let bytes = written
            .expect("Ctrl+C Write must complete under Chunk flood")
            .expect("write hook open");
        assert!(
            bytes.contains(&0x03),
            "spawn_pty must deliver Ctrl+C bytes under flood, got {bytes:?}"
        );

        let (done, done_rx) = tokio::sync::oneshot::channel();
        let _ = cmd_tx.send(PtyCmd::Close(Some(done)));
        let _ = tokio::time::timeout(Duration::from_millis(750), done_rx).await;
    }

    #[test]
    fn shared_cursor_defaults_visible_and_rgba_pool_recycles_desk_11() {
        let shared = Shared::new();
        assert!(
            shared.latest_cursor().visible,
            "DeskCursor must default to visible=true so cursor is not hidden until first cursor message"
        );

        let mut hidden = super::DeskCursor::default();
        hidden.visible = false;
        hidden.hotspot_x = 42;
        shared.set_cursor(hidden);
        assert!(!shared.latest_cursor().visible);

        shared.reset_cursor();
        assert!(
            shared.latest_cursor().visible,
            "reset_cursor on node switch must restore visible=true"
        );

        let g1 = shared.bump_live_gen();
        let g2 = shared.bump_live_gen();
        assert!(g2 > g1, "bump_live_gen must strictly increase");

        let buf = vec![0u8; 4096];
        let cap = buf.capacity();
        shared.recycle_rgba(buf);
        let recycled = shared.take_rgba_buf().expect("recycled buffer available");
        assert!(recycled.is_empty());
        assert_eq!(recycled.capacity(), cap);
    }

    #[test]
    fn ice_refresh_cb_works_inside_spawn_blocking_on_separate_tokio_runtime_desk_03() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let worker_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("worker runtime");
        let view_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("separate view runtime");

        let addr = worker_rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback /api/ice stub");
            let addr = listener.local_addr().expect("local addr");
            tokio::spawn(async move {
                // Handle two requests: one from the separate view runtime and one from worker_rt.
                for _ in 0..2 {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut req_buf = [0u8; 2048];
                    let _ = sock.read(&mut req_buf).await;
                    let body = r#"{"ice_servers":[{"urls":["turn:198.51.100.7:3478?transport=udp"],"username":"u1","credential":"p1"}],"ttl_secs":3600}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
            addr
        });

        let dir = tempfile::tempdir().expect("temp config dir");
        let cfg = serde_json::json!({
            "relay": format!("ws://{addr}"),
            "token": "test-ice-token",
            "trust": "system",
        });
        std::fs::write(dir.path().join("config.json"), cfg.to_string()).expect("write config.json");

        let cb = super::build_ice_refresh_cb(dir.path().to_path_buf(), worker_rt.handle().clone());

        // 1) Invoke inside `tokio::task::spawn_blocking` on a SEPARATE Tokio runtime
        //    (matches `agentlink-view::session::{resolve_offer_servers_async,refresh_ice_servers_for_restart}`).
        let cb_other = Arc::clone(&cb);
        let servers_other = view_rt
            .block_on(async move { tokio::task::spawn_blocking(move || cb_other()).await })
            .expect("ice_refresh inside separate runtime spawn_blocking must not panic");
        assert!(
            servers_other.iter().any(|entry| {
                entry.get("username").and_then(|v| v.as_str()) == Some("u1")
                    && entry.get("credential").and_then(|v| v.as_str()) == Some("p1")
            }),
            "expected fetched TURN server from /api/ice via separate runtime spawn_blocking, got {servers_other:?}"
        );

        // 2) Also verify same-runtime `spawn_blocking` does not panic.
        let cb_same = Arc::clone(&cb);
        let servers_same = worker_rt
            .block_on(async move { tokio::task::spawn_blocking(move || cb_same()).await })
            .expect("ice_refresh inside same runtime spawn_blocking must not panic");
        assert!(
            servers_same.iter().any(|entry| {
                entry.get("username").and_then(|v| v.as_str()) == Some("u1")
            }),
            "expected fetched TURN server from /api/ice via same runtime spawn_blocking, got {servers_same:?}"
        );
    }

    #[test]
    fn live_hub_isolates_multiple_desktop_sessions() {
        let shared = Shared::new();
        let g1 = shared.bump_live_gen_for(1);
        let g2 = shared.bump_live_gen_for(2);
        assert_eq!(g1, 1);
        assert_eq!(g2, 1);
        assert_eq!(shared.current_live_gen_for(1), 1);
        assert_eq!(shared.current_live_gen_for(2), 1);

        let red = vec![255, 0, 0, 255].repeat(4);
        let blue = vec![0, 0, 255, 255].repeat(4);
        shared.set_picture_for(1, red.clone(), 2, 2, "live", "webrtc");
        shared.set_picture_for(2, blue.clone(), 2, 2, "live", "relay");

        let mut c1 = super::DeskCursor::default();
        c1.visible = false;
        c1.hotspot_x = 3;
        shared.set_cursor_for(1, c1);

        let mut c2 = super::DeskCursor::default();
        c2.visible = true;
        c2.hotspot_x = 7;
        shared.set_cursor_for(2, c2);

        shared.begin_handshake_for(1);
        shared.begin_handshake_for(2);
        shared.set_handshake_terminal_for(1, "failed");
        shared.set_handshake_for(2, "offer sent");
        let events = shared.drain();
        assert!(events.iter().any(|ev| matches!(
            ev,
            UiEvent::Handshake { session: 1, stage } if stage == "failed"
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            UiEvent::Handshake { session: 2, stage } if stage == "offer sent"
        )));

        let p1 = shared
            .latest_picture_for(1)
            .expect("session 1 picture present");
        assert_eq!(p1.rgba, red);
        assert!(shared.last_frame_at_for(1).is_some());
        assert!(shared.last_frame_at_for(2).is_some());

        let p2 = shared
            .latest_picture_for(2)
            .expect("session 2 picture preserved");
        assert_eq!(p2.rgba, blue);

        let cur1 = shared.latest_cursor_for(1);
        let cur2 = shared.latest_cursor_for(2);
        assert!(!cur1.visible);
        assert_eq!(cur1.hotspot_x, 3);
        assert!(cur2.visible);
        assert_eq!(cur2.hotspot_x, 7);

        shared.remove_desktop_slot(1);
        assert_eq!(shared.current_live_gen_for(1), 0);
        assert!(shared.last_frame_at_for(1).is_none());
        assert_eq!(shared.current_live_gen_for(2), 1);
        assert!(shared.last_frame_at_for(2).is_some());

        let epoch_before = shared.current_global_live_epoch();
        shared.clear_all_desktop_slots();
        assert_eq!(shared.current_global_live_epoch(), epoch_before + 1);
        assert_eq!(shared.current_live_gen_for(2), 0);
        assert!(shared.last_frame_at_for(2).is_none());
    }
}
