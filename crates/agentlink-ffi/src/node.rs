//! Outbound node loop for the phone.
//!
//! The connection, certificate trust, ed25519 handshake, reconnect, permission
//! ceiling, session resume, and audit log match the desktop node. File bytes
//! for bulk copy use the fast-transfer engine. Commands, screenshots, and
//! input are performed by the Android host. A dropped relay keeps the PTY
//! and replays sequenced output when the client redials.

#![allow(clippy::too_many_arguments)]

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use agentlink_core::e2e::{self, Endpoint};
use agentlink_core::protocol::{Envelope, Op, Role, PROTOCOL_VERSION};
use agentlink_core::tls;
use agentlink_core::util::{self, FILE_CHUNK};
use agentlink_core::ws::{self, Incoming, Outbound};
use agentlink_core::{
    parse_relay_url, Error, Identity, NodePolicy, Result, PHASE3_WEBRTC_SIGNAL,
};
use futures_util::{SinkExt, Stream, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::audit::{self, AuditHub};
use crate::files;
use crate::host::{self, NodeHost};
use crate::paths::{self, Roots};
use crate::pty::{PhonePty, PtyPoll};
use crate::resume::{ReplayLog, Sessions, SocketSlot};
use crate::tools::{self, ToolState};
use crate::transfer::{self, PathMap, TransferHost};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ServeConfig {
    pub relay_url: String,
    pub fingerprint: String,
    /// `system`, `webpki`, or both, when public roots are used in addition to
    /// or instead of [`Self::fingerprint`].
    pub trust: Option<String>,
    pub data_dir: PathBuf,
    pub files_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub storage_dir: Option<PathBuf>,
    pub name: String,
    pub pairing_token: Option<String>,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub ceiling: NodePolicy,
}

pub struct NodeIo {
    pub status: Arc<Mutex<String>>,
    pub node_id: Arc<Mutex<String>>,
}

struct CancelEntry {
    token: CancellationToken,
    owner_peer: String,
    grant_jti: String,
    grant_exp_unix: Option<i64>,
}

struct PhoneLive {
    socket: Arc<SocketSlot>,
    sessions: Arc<Sessions>,
    cancels: Arc<Mutex<HashMap<String, CancelEntry>>>,
    shells: Arc<PhonePty>,
    host_sessions: Arc<crate::host::HostSessionRegistry>,
    /// Node data dir. Owner keys are reloaded from here before each authz
    /// decision so `grant trust-owner` applies without a restart.
    data_dir: PathBuf,
    /// Last good trusted owner issuer keys. Non-empty enables signed-grant authz.
    owner_keys: RwLock<BTreeSet<String>>,
    /// Last good revoked-jti deny-list, reloaded from the data dir before each
    /// authz decision so `grant revoke --data-dir` applies without a restart.
    revoked_jtis: RwLock<BTreeSet<String>>,
    node_id: String,
}

impl PhoneLive {
    /// Reload `owner-keys.json` and update the cache. Falls back to the last
    /// good set when the file is unreadable.
    fn current_owner_keys(&self) -> std::collections::BTreeSet<String> {
        let cached = self
            .owner_keys
            .read()
            .map(|keys| keys.clone())
            .unwrap_or_default();
        let fresh = agentlink_core::grant::refresh_owner_keys(&self.data_dir, &cached);
        if let Ok(mut guard) = self.owner_keys.write() {
            *guard = fresh.clone();
        }
        fresh
    }

    /// Reload `revoked-grants.json` and update the cache. Falls back to the
    /// last good set when the file is unreadable.
    fn current_revoked_jtis(&self) -> std::collections::BTreeSet<String> {
        let cached = self
            .revoked_jtis
            .read()
            .map(|jtis| jtis.clone())
            .unwrap_or_default();
        let fresh = agentlink_core::grant::refresh_revoked_jtis(&self.data_dir, &cached);
        if let Ok(mut guard) = self.revoked_jtis.write() {
            *guard = fresh.clone();
        }
        fresh
    }
}

pub async fn serve_node(
    mut config: ServeConfig,
    host: Arc<dyn NodeHost>,
    shutdown: CancellationToken,
    io: NodeIo,
) -> Result<()> {
    config.relay_url = normalized_relay(&config.relay_url, &config.fingerprint).0;
    agentlink_core::util::ensure_dir(&config.data_dir)?;
    std::fs::create_dir_all(&config.files_dir)?;
    std::fs::create_dir_all(&config.cache_dir)?;
    let identity = Identity::load_or_create(&config.data_dir.join("identity.json"))?;
    let node_id = identity.node_id().to_string();
    if let Ok(mut id) = io.node_id.lock() {
        *id = node_id.clone();
    }
    let audit = Arc::new(AuditHub::open(&config.data_dir, &node_id, &config.name));
    let roots = Roots {
        files: config.files_dir.clone(),
        cache: config.cache_dir.clone(),
        storage: config.storage_dir.clone(),
        audit: config.data_dir.join("audit.log"),
    };
    let paths = Arc::new(PathMap {
        roots,
        host: host.clone(),
    });
    let policy = Arc::new(RwLock::new(config.ceiling));
    let endpoint = Endpoint::new(identity);
    let token = Arc::new(Mutex::new(config.pairing_token.clone()));
    let tools = Arc::new(ToolState::default());
    let owner_keys = agentlink_core::grant::refresh_owner_keys(&config.data_dir, &BTreeSet::new());
    let revoked_jtis =
        agentlink_core::grant::refresh_revoked_jtis(&config.data_dir, &BTreeSet::new());
    let live = PhoneLive {
        socket: Arc::new(SocketSlot::default()),
        sessions: Arc::new(Sessions::default()),
        cancels: Arc::new(Mutex::new(HashMap::new())),
        shells: Arc::new(PhonePty::default()),
        host_sessions: Arc::new(crate::host::HostSessionRegistry::default()),
        data_dir: config.data_dir.clone(),
        owner_keys: RwLock::new(owner_keys),
        revoked_jtis: RwLock::new(revoked_jtis),
        node_id: node_id.clone(),
    };
    {
        let dir = live.data_dir.clone();
        live.shells
            .set_grant_active(Some(std::sync::Arc::new(move |jti: &str| {
                match agentlink_core::grant::load_revoked_jtis(&dir) {
                    Ok(revoked) => !revoked
                        .iter()
                        .any(|item| item.trim().eq_ignore_ascii_case(jti.trim())),
                    Err(_) => false,
                }
            })));
    }
    publish(
        &host,
        &io,
        "connecting",
        &node_id,
        config.ceiling,
        "dialing the relay",
    );

    let mut delay = Duration::from_millis(200);
    loop {
        if shutdown.is_cancelled() {
            tools.shutdown();
            live.shells.close_all();
            release_all_host_sessions(&live.host_sessions, &host);
            publish(&host, &io, "stopped", &node_id, config.ceiling, "stopped");
            return Ok(());
        }
        let started = Instant::now();
        match connect_once(
            &mut config,
            &endpoint,
            &audit,
            &shutdown,
            &host,
            &io,
            policy.clone(),
            paths.clone(),
            token.clone(),
            tools.clone(),
            &live,
        )
        .await
        {
            Ok(()) => {}
            Err(err) if err.is_fatal() && !err.to_string().contains("already used") => {
                tools.shutdown();
                live.shells.close_all();
                release_all_host_sessions(&live.host_sessions, &host);
                publish(
                    &host,
                    &io,
                    "fatal",
                    &node_id,
                    config.ceiling,
                    &err.to_string(),
                );
                return Err(err);
            }
            Err(err) if err.to_string().contains("relay url") => {
                tools.shutdown();
                live.shells.close_all();
                release_all_host_sessions(&live.host_sessions, &host);
                publish(
                    &host,
                    &io,
                    "fatal",
                    &node_id,
                    config.ceiling,
                    &err.to_string(),
                );
                return Err(err);
            }
            Err(err) => {
                tracing::warn!(error = %err, "node connection ended; reconnecting");
                publish(
                    &host,
                    &io,
                    "reconnecting",
                    &node_id,
                    config.ceiling,
                    &err.to_string(),
                );
            }
        }
        if started.elapsed() > Duration::from_secs(5) {
            delay = Duration::from_millis(200);
        }
        tokio::select! {
            _ = shutdown.cancelled() => {
                tools.shutdown();
                live.shells.close_all();
                release_all_host_sessions(&live.host_sessions, &host);
                publish(&host, &io, "stopped", &node_id, config.ceiling, "stopped");
                return Ok(());
            }
            _ = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(Duration::from_secs(15));
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_once(
    config: &mut ServeConfig,
    endpoint: &Endpoint,
    audit_hub: &Arc<AuditHub>,
    shutdown: &CancellationToken,
    host_cb: &Arc<dyn NodeHost>,
    io: &NodeIo,
    policy: Arc<RwLock<NodePolicy>>,
    paths: Arc<PathMap>,
    pairing_token: Arc<Mutex<Option<String>>>,
    tools: Arc<ToolState>,
    live: &PhoneLive,
) -> Result<()> {
    let mut relay_url = config.relay_url.clone();
    let mut trust = config.trust.clone();
    crate::apply_mobile_relay_defaults(&mut relay_url, &config.fingerprint, &mut trust);
    let relay = parse_relay_url(&relay_url)?;
    let trust = tls::RelayTrust::parse(&config.fingerprint, trust.as_deref())?;
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((relay.host.as_str(), relay.port)),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|e| Error::Message(format!("connect relay: {e}")))?;
    tcp.set_nodelay(true).ok();
    ws::arm_tcp_liveness(&tcp);
    let adopt = tls::adopt_loopback_leaf(&relay.host, tcp.peer_addr().ok());
    let dial = tls::client_config_for_dial(&trust, adopt)?;
    let connector = tokio_rustls::TlsConnector::from(dial.config);
    let server_name = tls::server_name(&relay.host, &trust)?;
    let tls = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|e| Error::Tls(e.to_string()))?;
    if let Some(pin) = dial.adopted_leaf.as_deref().and_then(tls::AdoptedLeaf::get) {
        if pin != config.fingerprint && tls::parse_fingerprint(&pin).is_ok() {
            tracing::warn!(
                relay = %relay_url,
                old = %config.fingerprint,
                new = %pin,
                "loopback relay certificate changed; using the presented leaf pin for this process. Remote relays are left unchanged"
            );
            config.fingerprint = pin;
        }
    }
    let ws_url = format!("ws://{}:{}{}", relay.bracket_host(), relay.port, relay.path);
    let (mut ws, _) = timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::client_async_with_config(ws_url, tls, Some(ws::ws_config())),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|e| Error::Ws(e.to_string()))?;

    let token = pairing_token.lock().ok().and_then(|g| g.clone());
    let hello = Envelope::Hello {
        role: Role::Node,
        protocol: PROTOCOL_VERSION,
        token: None,
        node_id: Some(endpoint.identity().node_id().to_string()),
        public_key: Some(endpoint.identity().public_hex().to_string()),
        name: Some(config.name.clone()),
        pairing_token: token,
        hostname: Some(config.hostname.clone()),
        os: Some(config.os.clone()),
        arch: Some(config.arch.clone()),
        version: Some(config.version.clone()),
        ceiling: Some(config.ceiling),
        // A phone has a screen. The desktop node reports its own session.
        has_display: Some(true),
    };
    ws.send(Message::Text(serde_json::to_string(&hello)?.into()))
        .await
        .map_err(|e| Error::Ws(e.to_string()))?;

    let challenge = next_env(&mut ws).await?;
    let nonce = match challenge {
        Envelope::Challenge { nonce } => nonce,
        Envelope::HelloErr { message, fatal } => {
            return if fatal {
                Err(Error::Auth(message))
            } else {
                Err(Error::Message(message))
            };
        }
        other => {
            return Err(Error::Protocol(format!(
                "expected challenge, got {other:?}"
            )));
        }
    };
    let signature = endpoint.identity().sign_nonce(&nonce);
    ws.send(Message::Text(
        serde_json::to_string(&Envelope::Authenticate { signature })?.into(),
    ))
    .await
    .map_err(|e| Error::Ws(e.to_string()))?;

    let welcome = next_env(&mut ws).await?;
    let (policy_now, heartbeat_secs) = match welcome {
        Envelope::HelloOk {
            policy: _policy,
            heartbeat_secs,
            ..
        } => {
            if let Ok(mut token) = pairing_token.lock() {
                *token = None;
            }
            (
                // The relay preset cannot raise or replace this phone's ceiling.
                config.ceiling,
                heartbeat_secs,
            )
        }
        Envelope::HelloErr { message, fatal } => {
            return if fatal {
                Err(Error::Auth(message))
            } else {
                Err(Error::Message(message))
            };
        }
        other => return Err(Error::Protocol(format!("expected hello_ok, got {other:?}"))),
    };
    if let Ok(mut guard) = policy.write() {
        *guard = policy_now;
    }
    publish(
        host_cb,
        io,
        "online",
        endpoint.identity().node_id(),
        policy_now,
        "paired",
    );
    audit::submit_op(
        audit_hub,
        "connect",
        endpoint.identity().node_id(),
        &config.relay_url,
        true,
        None,
    )
    .await;

    let (sink, mut stream) = ws.split();
    let (tx, rx) = mpsc::channel(256);
    let generation = live.socket.attach(tx.clone());
    spawn_grant_watch(live, &tools, host_cb, generation);
    let writer = ws::WriterTask::spawn(sink, rx, shutdown.clone());
    let dead_after = ws::silence_limit(heartbeat_secs);
    let ping_tx = tx.clone();
    let ping_shutdown = shutdown.clone();
    let beat_stop = CancellationToken::new();
    let beat = beat_stop.clone();
    let period = ws::heartbeat_interval(heartbeat_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = beat.cancelled() => break,
                _ = ping_shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let Ok(out) = ws::encode(&Envelope::Ping) else { break };
                    if ping_tx.send(out).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let _stop_beat = StopBeat(beat_stop);

    audit_hub.set_tx(Some(tx.clone()));
    let transfer_host = Arc::new(TransferHost {
        sessions: Arc::new(Mutex::new(HashMap::new())),
        direct_wait: Arc::new(Mutex::new(HashMap::new())),
        tx: tx.clone(),
        policy: policy.clone(),
        paths,
        e2e: endpoint.clone(),
        node_id: endpoint.identity().node_id().to_string(),
        seals: Arc::new(Mutex::new(HashMap::new())),
        audit: audit_hub.clone(),
    });

    let end = loop {
        match ws::wait_for_frame(&mut stream, dead_after, shutdown, writer.stopped()).await {
            Err(err) => break Err(err),
            Ok(ws::FrameWait::Shutdown) => {
                drop_link(live, &tools, host_cb, generation, audit_hub);
                return Ok(());
            }
            Ok(ws::FrameWait::Silent) => {
                break Err(Error::Message(format!(
                    "websocket silent for {}s; relay heartbeat was not answered",
                    dead_after.as_secs().max(1)
                )));
            }
            Ok(ws::FrameWait::WriterStopped) => {
                break Err(Error::Message(
                    "websocket writer stopped; connection is no longer usable".into(),
                ));
            }
            Ok(ws::FrameWait::Eof) => break Err(Error::Ws("connection closed".into())),
            Ok(ws::FrameWait::Message(msg)) => {
                let incoming = match ws::parse_incoming(msg) {
                    Ok(incoming) => incoming,
                    Err(err) => break Err(err),
                };
                match incoming {
                    Incoming::Env(Envelope::GoingAway { .. }) => {
                        break Err(Error::Message("relay going away".into()));
                    }
                    Incoming::Env(env) => {
                        handle_env(
                            env,
                            &tx,
                            &policy,
                            config,
                            host_cb,
                            io,
                            &transfer_host,
                            &tools,
                            endpoint,
                            audit_hub,
                            live,
                        )
                        .await;
                    }
                    Incoming::Binary(bytes) => transfer::on_binary(&transfer_host, bytes),
                    Incoming::Ping(payload) => {
                        let _ = tx.try_send(Outbound::Pong(payload));
                    }
                    Incoming::Closed { .. } => break Err(Error::Ws("connection closed".into())),
                    Incoming::Ignore => {}
                }
            }
        }
    };
    drop_link(live, &tools, host_cb, generation, audit_hub);
    end
}

struct StopBeat(CancellationToken);

impl Drop for StopBeat {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

async fn handle_env(
    env: Envelope,
    tx: &mpsc::Sender<Outbound>,
    policy: &Arc<RwLock<NodePolicy>>,
    config: &ServeConfig,
    host_cb: &Arc<dyn NodeHost>,
    io: &NodeIo,
    transfer_host: &Arc<TransferHost>,
    tools: &Arc<ToolState>,
    endpoint: &Endpoint,
    audit_hub: &Arc<AuditHub>,
    live: &PhoneLive,
) {
    let (env, seal, relay_admin, relay_grant) = match env {
        Envelope::E2eHello {
            request_id,
            message_b64,
            ..
        } => {
            let Ok(bytes) = util::b64_decode(&message_b64) else {
                return;
            };
            match endpoint.accept(&bytes) {
                Ok((_, welcome)) => {
                    let reply = Envelope::E2eWelcome {
                        request_id,
                        node_id: endpoint.identity().node_id().to_string(),
                        message_b64: util::b64_encode(&welcome),
                    };
                    if let Ok(out) = ws::encode(&reply) {
                        let _ = tx.send(out).await;
                    }
                }
                Err(err) => tracing::debug!(error = %err, "e2e hello rejected"),
            }
            return;
        }
        Envelope::E2e {
            client_id,
            node_id: e2e_node_id,
            body_b64,
            request_id,
            relay_admin,
            relay_grant,
            ..
        } => {
            let Ok(bytes) = util::b64_decode(&body_b64) else {
                return;
            };
            let (opened, session, peer) = match endpoint.open_routed(
                &client_id,
                &e2e_node_id,
                request_id.as_bytes(),
                &bytes,
            ) {
                Ok(triple) => triple,
                Err(err) => {
                    tracing::warn!(error = %err, "e2e open failed");
                    let reset = Envelope::result_err(request_id, "e2e session reset");
                    if let Ok(out) = ws::encode(&reset) {
                        let _ = tx.send(out).await;
                    }
                    return;
                }
            };
            let Ok(inner) = serde_json::from_slice::<Envelope>(&opened) else {
                return;
            };
            (
                inner,
                Some(PhoneSeal {
                    peer,
                    node_id: endpoint.identity().node_id().to_string(),
                    session,
                }),
                relay_admin,
                relay_grant,
            )
        }
        Envelope::AuditPolicyPush { toml } => {
            let current = audit_hub.policy();
            match current.apply_untrusted_relay_push(&toml) {
                Ok(None) => {
                    tracing::info!("ignoring relay audit policy because lock_local is set");
                }
                Ok(Some(sanitized)) => {
                    match sanitized.to_toml() {
                        Ok(clean_toml) => {
                            let path = config.data_dir.join("audit.toml");
                            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                                std::fs::write(path, clean_toml)
                            })
                            .await
                            {
                                tracing::warn!(error = %err, "could not save pushed audit policy");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "could not serialize pushed audit policy");
                        }
                    }
                    audit_hub.replace_policy(sanitized);
                }
                Err(err) => tracing::warn!(error = %err, "rejected relay audit policy push"),
            }
            return;
        }
        other => (other, None, true, None),
    };
    match env {
        Envelope::Ping => {
            let _ = tx.try_send(Outbound::Text(
                serde_json::to_string(&Envelope::Pong).unwrap_or_default(),
            ));
        }
        Envelope::PolicyUpdate { policy: next } => {
            let _pushed = next;
            let effective = config.ceiling;
            if let Ok(mut guard) = policy.write() {
                *guard = effective;
            }
            publish(host_cb, io, "online", "", effective, "policy updated");
        }
        Envelope::Session { cursors, .. } => {
            let Some(seal_ref) = seal.as_ref() else {
                tracing::debug!("ignoring unsealed session cursor update");
                return;
            };
            let pairs: Vec<(String, u64)> = cursors
                .into_iter()
                .map(|cursor| (cursor.request_id, cursor.seq))
                .collect();
            live.sessions.note_cursors(&seal_ref.peer, &pairs);
        }
        Envelope::Cancel { request_id, .. } => {
            let Some(seal_ref) = seal.as_ref() else {
                tracing::debug!("ignoring unsealed cancel");
                return;
            };
            if let Ok(map) = live.cancels.lock() {
                if let Some(entry) = map.get(&request_id) {
                    if entry.owner_peer == seal_ref.peer {
                        entry.token.cancel();
                    }
                }
            }
        }
        Envelope::Invoke {
            request_id,
            op,
            client_id,
            grant,
            authz,
            ..
        } => {
            let Some(seal_ref) = seal.as_ref() else {
                let deny = Envelope::result_err(
                    request_id,
                    "control requires an end-to-end session; plaintext relay invokes are disabled",
                );
                if let Ok(out) = ws::encode(&deny) {
                    let _ = tx.send(out).await;
                }
                return;
            };
            if let Op::RevokeGrant { .. } = &op {
                send_sealed_err(
                    seal_ref,
                    tx,
                    request_id,
                    "grant list is local to this node; revoke on the node host",
                )
                .await;
                return;
            }
            let grantee = seal_ref.peer.clone();
            let _relay_says = (&client_id, relay_admin, relay_grant);
            let ceiling = match live_policy(policy) {
                Ok(policy) => policy,
                Err(err) => {
                    send_sealed_err(seal_ref, tx, request_id, err.to_string()).await;
                    return;
                }
            };
            let owner_keys = live.current_owner_keys();
            let revoked_jtis = live.current_revoked_jtis();
            let now_unix = agentlink_core::util::unix_now();
            let policy_now = match agentlink_core::grant::resolve_e2e_policy(
                &owner_keys,
                &revoked_jtis,
                authz.as_ref(),
                &live.node_id,
                &grantee,
                now_unix,
                ceiling,
                false,
                None,
                grant,
            ) {
                // Phone consent (the local ceiling) still caps this device.
                Ok(policy) => policy.intersect(config.ceiling),
                Err(err) => {
                    tracing::warn!(error = %err, "e2e authz rejected");
                    send_sealed_err(seal_ref, tx, request_id, err.to_string()).await;
                    return;
                }
            };
            if let Some(log) = live.sessions.existing(&request_id) {
                if !log.is_authorized_for(&grantee, &revoked_jtis, now_unix) {
                    send_sealed_err(
                        seal_ref,
                        tx,
                        request_id,
                        "session not found for this peer or grant is no longer active",
                    )
                    .await;
                    return;
                }
                let cursor = live.sessions.cursor(&grantee, &request_id);
                replay_log(&log, cursor, seal_ref, tx).await;
                return;
            }
            let grant_jti = authz.as_ref().map(|g| g.jti.clone()).unwrap_or_default();
            let grant_exp_unix = authz.as_ref().and_then(|g| g.effective_exp_unix());
            let Some(log) =
                live.sessions
                    .begin(&request_id, &grantee, &grant_jti, grant_exp_unix)
            else {
                return;
            };
            let token = CancellationToken::new();
            if let Ok(mut map) = live.cancels.lock() {
                map.insert(
                    request_id.clone(),
                    CancelEntry {
                        token: token.clone(),
                        owner_peer: grantee.clone(),
                        grant_jti: grant_jti.clone(),
                        grant_exp_unix,
                    },
                );
            }
            let resp = Responder {
                socket: live.socket.clone(),
                request_id: request_id.clone(),
                seal: Some(seal_ref.clone()),
                log: log.clone(),
            };
            let paths = transfer_host.paths.clone();
            let host_cb = host_cb.clone();
            let cancels = live.cancels.clone();
            let shells = live.shells.clone();
            let host_sessions = live.host_sessions.clone();
            let tools = tools.clone();
            let audit_hub = audit_hub.clone();
            let peer = grantee.clone();
            tokio::spawn(async move {
                let _cleanup = InvokeCleanup {
                    cancels,
                    request_id: request_id.clone(),
                    log,
                };
                dispatch(
                    op,
                    resp,
                    token,
                    policy_now,
                    &paths,
                    &audit_hub,
                    &client_id,
                    &peer,
                    &grant_jti,
                    grant_exp_unix,
                    &host_cb,
                    &shells,
                    &host_sessions,
                    &tools,
                )
                .await;
            });
        }
        Envelope::Result {
            request_id,
            ok: false,
            error,
            ..
        } => {
            transfer::fail_session_for_peer(
                transfer_host,
                &request_id,
                seal.as_ref().map(|s| s.peer.as_str()),
                error.unwrap_or_else(|| "transfer rejected".into()),
            );
        }
        Envelope::Transfer {
            request_id,
            client_id,
            msg,
            authz,
            ..
        } => {
            let Some(seal_ref) = seal.as_ref() else {
                let deny = Envelope::result_err(
                    request_id,
                    "control requires an end-to-end session; plaintext relay transfers are disabled",
                );
                if let Ok(out) = ws::encode(&deny) {
                    let _ = tx.send(out).await;
                }
                return;
            };
            let grantee = seal_ref.peer.clone();
            let _relay_says = (&client_id, relay_admin, relay_grant);
            let ceiling = match live_policy(policy) {
                Ok(policy) => policy,
                Err(err) => {
                    send_sealed_err(seal_ref, tx, request_id, err.to_string()).await;
                    return;
                }
            };
            let owner_keys = live.current_owner_keys();
            let revoked_jtis = live.current_revoked_jtis();
            let policy_now = match agentlink_core::grant::resolve_e2e_policy(
                &owner_keys,
                &revoked_jtis,
                authz.as_ref(),
                &live.node_id,
                &grantee,
                agentlink_core::util::unix_now(),
                ceiling,
                false,
                None,
                None,
            ) {
                Ok(policy) => policy.intersect(config.ceiling),
                Err(err) => {
                    send_sealed_err(seal_ref, tx, request_id, err.to_string()).await;
                    return;
                }
            };
            transfer::on_transfer(
                transfer_host.clone(),
                request_id,
                grantee.clone(),
                msg,
                Some(seal_ref.session.clone()),
                policy_now,
            )
            .await;
        }
        offer @ Envelope::DirectOffer { .. } => {
            transfer::on_direct_offer(transfer_host, offer).await
        }
        answer @ Envelope::DirectAnswer { .. } => transfer::on_direct_answer(transfer_host, answer),
        other => {
            tracing::debug!(?other, "ignoring envelope");
        }
    }
}

struct InvokeCleanup {
    cancels: Arc<Mutex<HashMap<String, CancelEntry>>>,
    request_id: String,
    log: Arc<ReplayLog>,
}

impl Drop for InvokeCleanup {
    fn drop(&mut self) {
        self.log.mark_finished();
        if let Ok(mut map) = self.cancels.lock() {
            map.remove(&self.request_id);
        }
    }
}

async fn send_sealed_err(
    seal: &PhoneSeal,
    tx: &mpsc::Sender<Outbound>,
    request_id: String,
    message: impl Into<String>,
) {
    let deny = Envelope::result_err(request_id, message);
    let encoded = match e2e::seal_envelope_session(&seal.session, &seal.node_id, &seal.peer, &deny)
    {
        Ok(wrapped) => ws::encode(&wrapped),
        Err(err) => {
            tracing::debug!(error = %err, "seal error reply failed");
            return;
        }
    };
    if let Ok(out) = encoded {
        let _ = tx.send(out).await;
    }
}

#[derive(Clone)]
struct PhoneSeal {
    peer: String,
    node_id: String,
    session: std::sync::Arc<agentlink_core::e2e::Direction>,
}

struct Responder {
    socket: Arc<SocketSlot>,
    request_id: String,
    seal: Option<PhoneSeal>,
    log: Arc<ReplayLog>,
}

impl Responder {
    /// Stamp a sequence number and try to send. A dead socket is not an error:
    /// the ring still has the frame for the next dial.
    async fn send(&self, env: &Envelope) -> Result<()> {
        let stamped = self.log.push(env.clone());
        let encoded = if let Some(seal) = &self.seal {
            let wrapped = e2e::seal_envelope_session(
                &seal.session,
                &seal.node_id,
                &seal.peer,
                &stamped,
            )?;
            ws::encode(&wrapped)?
        } else {
            ws::encode(&stamped)?
        };
        if let Some(tx) = self.socket.current() {
            let _ = tx.send(encoded).await;
        }
        Ok(())
    }
    async fn ok(&self, body: Value) -> Result<()> {
        self.send(&Envelope::result_ok(self.request_id.clone(), body))
            .await
    }
    async fn err(&self, message: impl Into<String>) -> Result<()> {
        self.send(&Envelope::result_err(self.request_id.clone(), message))
            .await
    }
    async fn ack(&self, body: Value) -> Result<()> {
        self.send(&Envelope::result_ack(self.request_id.clone(), body))
            .await
    }
    async fn chunk(&self, stream: &str, data: &[u8]) -> Result<()> {
        // Zero means this frame is not sequenced. The phone drops a PTY when
        // the relay socket ends, so there is no replay ring to stamp.
        self.send(&Envelope::Chunk {
            request_id: self.request_id.clone(),
            stream: stream.to_string(),
            data_b64: util::b64_encode(data),
            seq: 0,
            pty_meta: None,
        })
        .await
    }
    async fn end(&self, exit_code: Option<i32>, error: Option<String>) -> Result<()> {
        self.send(&Envelope::End {
            request_id: self.request_id.clone(),
            exit_code,
            error,
            seq: 0,
        })
        .await
    }
}

async fn dispatch(
    op: Op,
    resp: Responder,
    cancel: CancellationToken,
    policy: NodePolicy,
    paths: &PathMap,
    audit_hub: &Arc<AuditHub>,
    client_id: &str,
    peer: &str,
    grant_jti: &str,
    grant_exp_unix: Option<i64>,
    host: &Arc<dyn NodeHost>,
    shells: &PhonePty,
    host_sessions: &crate::host::HostSessionRegistry,
    tools: &ToolState,
) {
    let kind = op.kind();
    let detail = op.audit_detail();
    if cancel.is_cancelled() {
        audit::submit_op(
            audit_hub,
            &kind,
            client_id,
            &detail,
            false,
            Some("cancelled".into()),
        )
        .await;
        let _ = resp.err("cancelled").await;
        return;
    }
    if let Err(why) = policy.allows(&op) {
        audit::submit_op(audit_hub, &kind, client_id, &detail, false, Some(why.clone())).await;
        let _ = resp.err(why).await;
        return;
    }
    let audit_this = !matches!(op, Op::PtyInput { .. });
    let result = perform(
        &op,
        &resp,
        &cancel,
        paths,
        host,
        shells,
        host_sessions,
        tools,
        policy,
        peer,
        grant_jti,
        grant_exp_unix,
    )
    .await;
    if audit_this {
        match &result {
            Ok(_) => audit::submit_op(audit_hub, &kind, client_id, &detail, true, None).await,
            Err(err) => {
                audit::submit_op(
                    audit_hub,
                    &kind,
                    client_id,
                    &detail,
                    false,
                    Some(err.to_string()),
                )
                .await;
            }
        }
    }
    match result {
        Ok(Some(body)) => {
            let _ = resp.ok(body).await;
        }
        Ok(None) => {}
        Err(err) => {
            let _ = resp.err(err.to_string()).await;
        }
    }
}

async fn perform(
    op: &Op,
    resp: &Responder,
    cancel: &CancellationToken,
    paths: &PathMap,
    host: &Arc<dyn NodeHost>,
    shells: &PhonePty,
    host_sessions: &crate::host::HostSessionRegistry,
    tools: &ToolState,
    policy: NodePolicy,
    peer: &str,
    grant_jti: &str,
    grant_exp_unix: Option<i64>,
) -> Result<Option<Value>> {
    match op {
        Op::Stat { path } => {
            let roots = paths.roots.clone();
            let host = host.clone();
            let path = path.clone();
            let stat = tokio::task::spawn_blocking(move || files::stat_guest(&roots, &host, &path))
                .await
                .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(serde_json::to_value(stat)?))
        }
        Op::ListDir { path } => {
            let roots = paths.roots.clone();
            let host = host.clone();
            let path = path.clone();
            let entries =
                tokio::task::spawn_blocking(move || files::list_guest(&roots, &host, &path))
                    .await
                    .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(serde_json::to_value(entries)?))
        }
        Op::ReadFile {
            path,
            offset,
            max_bytes,
        } => {
            read_chunks(resp, cancel, paths, host, path, *offset, *max_bytes).await?;
            Ok(None)
        }
        Op::WriteFile {
            path,
            offset,
            data_b64,
            truncate,
        } => {
            let data = util::b64_decode(data_b64)?;
            let roots = paths.roots.clone();
            let host = host.clone();
            let path_s = path.clone();
            let off = *offset;
            let trunc = *truncate;
            let n = tokio::task::spawn_blocking(move || {
                files::write_guest(&roots, &host, &path_s, off, &data, trunc)
            })
            .await
            .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(json!({"path": path, "offset": offset, "bytes": n})))
        }
        Op::Mkdir { path, recursive } => {
            let roots = paths.roots.clone();
            let host = host.clone();
            let path_s = path.clone();
            let rec = *recursive;
            tokio::task::spawn_blocking(move || files::mkdir_guest(&roots, &host, &path_s, rec))
                .await
                .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(json!({"path": path})))
        }
        Op::Remove { path, recursive } => {
            let roots = paths.roots.clone();
            let host = host.clone();
            let path_s = path.clone();
            let rec = *recursive;
            tokio::task::spawn_blocking(move || files::remove_guest(&roots, &host, &path_s, rec))
                .await
                .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(json!({"removed": path})))
        }
        Op::Rename { from, to } => {
            let roots = paths.roots.clone();
            let host = host.clone();
            let from_s = from.clone();
            let to_s = to.clone();
            tokio::task::spawn_blocking(move || files::rename_guest(&roots, &host, &from_s, &to_s))
                .await
                .map_err(|e| Error::Message(format!("file task: {e}")))??;
            Ok(Some(json!({"from": from, "to": to})))
        }
        Op::Exec {
            program,
            args,
            cwd,
            env,
            timeout_ms,
            shell,
            stdin_b64,
        } => {
            run_exec(
                resp,
                cancel,
                paths,
                host,
                host_sessions,
                program,
                args,
                cwd.as_deref(),
                env,
                *timeout_ms,
                *shell,
                stdin_b64.as_deref(),
                peer,
                grant_jti,
                grant_exp_unix,
            )
            .await?;
            Ok(None)
        }
        Op::PtyOpen {
            command,
            cwd,
            rows,
            cols,
        } => {
            run_pty(
                resp,
                cancel,
                paths,
                shells,
                command.as_deref(),
                cwd.as_deref(),
                *rows,
                *cols,
                peer,
                grant_jti,
                grant_exp_unix,
            )
            .await?;
            Ok(None)
        }
        Op::Search {
            path,
            pattern,
            literal,
            include,
            exclude,
            gitignore,
            include_hidden,
            case_insensitive,
            before,
            after,
            offset,
            limit,
        } => {
            let value = tools::content_search(
                paths.roots.clone(),
                tools::ContentQuery {
                    path: path.clone(),
                    pattern: pattern.clone(),
                    literal: *literal,
                    include: include.clone(),
                    exclude: exclude.clone(),
                    gitignore: *gitignore,
                    include_hidden: *include_hidden,
                    case_insensitive: *case_insensitive,
                    before: *before,
                    after: *after,
                    offset: *offset,
                    limit: *limit,
                },
            )
            .await?;
            Ok(Some(value))
        }
        Op::Find {
            path,
            pattern,
            regex,
            gitignore,
            include_hidden,
            case_insensitive,
            offset,
            limit,
        } => {
            let value = tools::filename_search(
                paths.roots.clone(),
                tools::NameQuery {
                    path: path.clone(),
                    pattern: pattern.clone(),
                    regex: *regex,
                    gitignore: *gitignore,
                    include_hidden: *include_hidden,
                    case_insensitive: *case_insensitive,
                    offset: *offset,
                    limit: *limit,
                },
            )
            .await?;
            Ok(Some(value))
        }
        Op::Replace {
            path,
            old,
            new,
            replace_all,
        } => {
            let value = tools::replace(
                paths.roots.clone(),
                path.clone(),
                old.clone(),
                new.clone(),
                *replace_all,
            )
            .await?;
            Ok(Some(value))
        }
        Op::EditLines {
            path,
            start_line,
            end_line,
            content,
        } => {
            let value = tools::edit_lines(
                paths.roots.clone(),
                path.clone(),
                *start_line,
                *end_line,
                content.clone(),
            )
            .await?;
            Ok(Some(value))
        }
        Op::ApplyPatch { root, patch } => {
            let value =
                tools::apply_patch(paths.roots.clone(), root.clone(), patch.clone()).await?;
            Ok(Some(value))
        }
        Op::WatchStart { path, recursive } => Ok(Some(
            tools::watch_start(
                tools,
                &paths.roots,
                path,
                *recursive,
                peer,
                grant_jti,
                grant_exp_unix,
            )
            .await?,
        )),
        Op::WatchPoll {
            watch_id,
            cursor,
            timeout_ms,
            limit,
        } => Ok(Some(
            tools::watch_poll(tools, watch_id, *cursor, *timeout_ms, *limit, peer).await?,
        )),
        Op::WatchStop { watch_id } => Ok(Some(tools::watch_stop(tools, watch_id, peer)?)),
        Op::BgStart {
            program,
            args,
            cwd,
            env,
            shell,
            stdin_b64,
        } => Ok(Some(
            tools::bg_start(
                tools,
                &paths.roots,
                program,
                args,
                cwd.as_deref(),
                env,
                *shell,
                stdin_b64.as_deref(),
                peer,
                grant_jti,
                grant_exp_unix,
            )
            .await?,
        )),
        Op::BgList => Ok(Some(tools::bg_list(tools, peer)?)),
        Op::BgOutput {
            id,
            stdout_cursor,
            stderr_cursor,
            max_bytes,
        } => Ok(Some(tools::bg_output(
            tools,
            id,
            *stdout_cursor,
            *stderr_cursor,
            *max_bytes,
            peer,
        )?)),
        Op::BgStatus { id } => Ok(Some(tools::bg_status(tools, id, peer)?)),
        Op::BgKill { id } => Ok(Some(tools::bg_kill(tools, id, peer).await?)),
        Op::SysInfo => Ok(Some(tools::system_info().await?)),
        Op::PtyInput {
            session_id,
            data_b64,
            input_seq,
        } => {
            let data = util::b64_decode(data_b64)?;
            shells.write(session_id, &data, Some(peer))?;
            let mut body = json!({"bytes": data.len()});
            if let Some(seq) = input_seq {
                body["input_seq"] = json!(seq);
            }
            Ok(Some(body))
        }
        Op::PtyResize {
            session_id,
            rows,
            cols,
        } => {
            shells.resize(session_id, *rows, *cols, Some(peer))?;
            Ok(Some(json!({"rows": rows, "cols": cols})))
        }
        Op::PtyClose { session_id } => {
            shells.close(session_id, Some(peer))?;
            Ok(Some(json!({"closed": session_id})))
        }
        Op::RevokeGrant { .. } => Err(Error::Message(
            "revoke_grant is only handled by the E2E node daemon".into(),
        )),
        Op::Extension { name, payload } => {
            let mut payload = payload.clone();
            // Overwrite flags and stamp the verified grant. Client-supplied
            // `_grant_*` cannot raise or replace the node-checked jti/expiry.
            stamp_verified_grant(
                name,
                &mut payload,
                policy,
                Some(grant_jti),
                grant_exp_unix,
            );
            let body =
                host::call_unary(host, "extension", json!({"name": name, "payload": payload}))
                    .await?;
            let encoded = serde_json::to_string(&body)?;
            if encoded.len() > 6_000_000 {
                return Err(Error::Message(
                    "extension response exceeds the relay frame limit; capture a smaller image"
                        .into(),
                ));
            }
            Ok(Some(body))
        }
    }
}

async fn read_chunks(
    resp: &Responder,
    cancel: &CancellationToken,
    paths: &PathMap,
    host: &Arc<dyn NodeHost>,
    path: &str,
    mut offset: u64,
    max_bytes: u32,
) -> Result<()> {
    if max_bytes > 32 * 1024 * 1024 {
        return Err(Error::Message("max_bytes exceeds the 32 MiB limit".into()));
    }
    let mut left = max_bytes as usize;
    while left > 0 {
        if cancel.is_cancelled() {
            resp.end(None, Some("cancelled".into())).await?;
            return Ok(());
        }
        let ask = left.min(FILE_CHUNK) as u32;
        let roots = paths.roots.clone();
        let host_c = host.clone();
        let path_s = path.to_string();
        let off = offset;
        let bytes = tokio::task::spawn_blocking(move || {
            files::read_guest(&roots, &host_c, &path_s, off, ask)
        })
        .await
        .map_err(|e| Error::Message(format!("file task: {e}")))??;
        if bytes.is_empty() {
            break;
        }
        resp.chunk("file", &bytes).await?;
        offset += bytes.len() as u64;
        left -= bytes.len();
        if (bytes.len() as u32) < ask {
            break;
        }
    }
    resp.end(None, None).await?;
    Ok(())
}

async fn run_exec(
    resp: &Responder,
    cancel: &CancellationToken,
    paths: &PathMap,
    host: &Arc<dyn NodeHost>,
    host_sessions: &crate::host::HostSessionRegistry,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    env: &[(String, String)],
    timeout_ms: Option<u64>,
    shell: bool,
    stdin_b64: Option<&str>,
    peer: &str,
    grant_jti: &str,
    grant_exp_unix: Option<i64>,
) -> Result<()> {
    if program.is_empty() {
        return Err(Error::Message("command is empty".into()));
    }
    for (key, value) in env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(Error::Message(format!("rejected env var '{key}'")));
        }
    }
    let cwd = map_cwd(&paths.roots, cwd)?.or_else(|| Some(paths.roots.files.display().to_string()));
    let session_id = resp.request_id.clone();
    let release = crate::host::HostSessionRegistry::mint_release();
    let payload = json!({
        "session_id": session_id,
        "program": program,
        "args": args,
        "cwd": cwd,
        "env": env,
        "timeout_ms": timeout_ms,
        "shell": shell,
        "stdin_b64": stdin_b64,
        "_owner_peer": peer,
        "release": release,
    });
    let body = open_session(host, "exec", payload).await?;
    let session_id = body
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&session_id)
        .to_string();
    if let Err(err) =
        host_sessions.register_with_grant(&session_id, peer, &release, grant_jti, grant_exp_unix)
    {
        let host_release = host.clone();
        let sid = session_id.clone();
        let rel = release.clone();
        let _ = tokio::task::spawn_blocking(move || host_release.release_session(sid, rel)).await;
        return Err(err);
    }
    let res = poll_until_end(
        resp,
        cancel,
        host_sessions,
        host,
        &session_id,
        peer,
        &release,
        timeout_ms,
        "stdout",
    )
    .await;
    close_quiet(host_sessions, host, &session_id, &release).await;
    res
}

async fn run_pty(
    resp: &Responder,
    cancel: &CancellationToken,
    paths: &PathMap,
    shells: &PhonePty,
    command: Option<&str>,
    cwd: Option<&str>,
    rows: u16,
    cols: u16,
    peer: &str,
    grant_jti: &str,
    grant_exp_unix: Option<i64>,
) -> Result<()> {
    let rows = rows.max(1);
    let cols = cols.max(1);
    let dir = match cwd {
        Some(path) if !path.is_empty() => paths::real_target(&paths.roots, path, false)?,
        _ => paths.roots.files.clone(),
    };
    let session_id = shells.open(
        command,
        rows,
        cols,
        &dir,
        peer,
        grant_jti,
        grant_exp_unix,
    )?;
    if let Err(err) = resp
        .ack(json!({
            "session_id": session_id,
            "rows": rows,
            "cols": cols,
        }))
        .await
    {
        shells.close(&session_id, None).ok();
        return Err(err);
    }
    // Re-check after the session is visible: a revoke that landed during
    // spawn must still close it.
    if let Err(err) = shells.check_session(&session_id, Some(peer)) {
        shells.close(&session_id, None).ok();
        return Err(err);
    }
    loop {
        if cancel.is_cancelled() {
            shells.close(&session_id, None).ok();
            resp.end(None, Some("cancelled".into())).await?;
            return Ok(());
        }
        if let Err(err) = shells.check_session(&session_id, Some(peer)) {
            shells.close(&session_id, None).ok();
            resp.end(None, Some(err.to_string())).await?;
            return Ok(());
        }
        match shells.poll(&session_id) {
            PtyPoll::Pending => tokio::time::sleep(Duration::from_millis(20)).await,
            PtyPoll::Chunk(bytes) => resp.chunk("pty", &bytes).await?,
            PtyPoll::Exit(code) => {
                shells.close(&session_id, None).ok();
                resp.end(Some(code), None).await?;
                return Ok(());
            }
            PtyPoll::Error(err) => {
                shells.close(&session_id, None).ok();
                resp.end(None, Some(err)).await?;
                return Ok(());
            }
        }
    }
}

async fn open_session(host: &Arc<dyn NodeHost>, kind: &str, payload: Value) -> Result<Value> {
    let kind = kind.to_string();
    let payload = payload.to_string();
    let host = host.clone();
    let raw = tokio::task::spawn_blocking(move || host.open_session(kind, payload))
        .await
        .map_err(|e| Error::Message(format!("host task: {e}")))?;
    host::parse_host(&raw)
}

async fn poll_until_end(
    resp: &Responder,
    cancel: &CancellationToken,
    registry: &crate::host::HostSessionRegistry,
    host: &Arc<dyn NodeHost>,
    session_id: &str,
    caller: &str,
    release: &str,
    timeout_ms: Option<u64>,
    default_stream: &str,
) -> Result<()> {
    let started = Instant::now();
    loop {
        if cancel.is_cancelled() {
            close_quiet(registry, host, session_id, release).await;
            resp.end(None, Some("cancelled".into())).await?;
            return Ok(());
        }
        if let Some(ms) = timeout_ms {
            if started.elapsed() >= Duration::from_millis(ms) {
                close_quiet(registry, host, session_id, release).await;
                resp.end(None, Some("timed out".into())).await?;
                return Ok(());
            }
        }
        let host_for_poll = host.clone();
        let sid = session_id.to_string();
        let caller_s = caller.to_string();
        // Registry check happens here so a forged caller never reaches the host.
        registry.authorize_caller(session_id, caller)?;
        let raw = tokio::task::spawn_blocking(move || host_for_poll.poll_session(sid, caller_s))
            .await
            .map_err(|e| Error::Message(format!("host task: {e}")))?;
        let body = host::parse_host(&raw)?;
        let event = body.get("event").and_then(|v| v.as_str()).unwrap_or("");
        match event {
            "pending" => tokio::time::sleep(Duration::from_millis(20)).await,
            "chunk" => {
                let stream = body
                    .get("stream")
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_stream);
                let data =
                    util::b64_decode(body.get("data_b64").and_then(|v| v.as_str()).unwrap_or(""))?;
                resp.chunk(stream, &data).await?;
            }
            "exit" => {
                let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                close_quiet(registry, host, session_id, release).await;
                resp.end(Some(code), None).await?;
                return Ok(());
            }
            _ => {
                close_quiet(registry, host, session_id, release).await;
                return Err(Error::Message(format!("host session event '{event}'")));
            }
        }
    }
}

async fn close_quiet(
    registry: &crate::host::HostSessionRegistry,
    host: &Arc<dyn NodeHost>,
    session_id: &str,
    release: &str,
) {
    let host = host.clone();
    let sid = session_id.to_string();
    let release = release.to_string();
    if registry.take_release(&sid, &release).is_err() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || host.release_session(sid, release)).await;
}

fn map_cwd(roots: &Roots, cwd: Option<&str>) -> Result<Option<String>> {
    let Some(cwd) = cwd else {
        return Ok(None);
    };
    match paths::classify(roots, cwd, false)? {
        paths::GuestTarget::Real(path) => Ok(Some(path.display().to_string())),
        paths::GuestTarget::AppRoot => Ok(Some(roots.files.display().to_string())),
        _ => Err(Error::Message(
            "cwd must be an app or storage directory".into(),
        )),
    }
}

fn publish(
    host: &Arc<dyn NodeHost>,
    io: &NodeIo,
    state: &str,
    node_id: &str,
    policy: NodePolicy,
    detail: &str,
) {
    let id = if node_id.is_empty() {
        io.node_id.lock().map(|g| g.clone()).unwrap_or_default()
    } else {
        node_id.to_string()
    };
    let body = json!({
        "state": state,
        "node_id": id,
        "preset": policy.preset_name(),
        "detail": detail,
        "allow_read": policy.allow_read,
        "allow_write": policy.allow_write,
        "allow_exec": policy.allow_exec,
        "allow_desktop": policy.allow_desktop,
        "allow_desktop_stream": policy.allow_desktop_stream,
        "allow_remote_view": policy.allow_remote_view,
        "allow_remote_control": policy.allow_remote_control,
    })
    .to_string();
    if let Ok(mut slot) = io.status.lock() {
        *slot = body.clone();
    }
    let host_cb = host.clone();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || host_cb.on_status(body));
    } else {
        host_cb.on_status(body);
    }
}


fn live_policy(policy: &RwLock<NodePolicy>) -> Result<NodePolicy> {
    policy
        .read()
        .map(|guard| *guard)
        .map_err(|_| Error::Message("node policy is unavailable".into()))
}

fn stamp_verified_grant(
    name: &str,
    payload: &mut Value,
    policy: NodePolicy,
    grant_jti: Option<&str>,
    grant_exp_unix: Option<i64>,
) {
    if name != PHASE3_WEBRTC_SIGNAL {
        return;
    }
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    obj.insert(
        "_allow_view".to_string(),
        json!(policy.allows_remote_view()),
    );
    obj.insert(
        "_allow_control".to_string(),
        json!(policy.allows_remote_control()),
    );
    obj.remove("_grant_jti");
    obj.remove("_grant_exp");
    if let Some(jti) = grant_jti.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("_grant_jti".to_string(), json!(jti));
    }
    if let Some(exp) = grant_exp_unix {
        obj.insert("_grant_exp".to_string(), json!(exp));
    }
}

fn spawn_grant_watch(
    live: &PhoneLive,
    tools: &Arc<ToolState>,
    host: &Arc<dyn NodeHost>,
    generation: u64,
) {
    let shells = live.shells.clone();
    let host_sessions = live.host_sessions.clone();
    let cancels = live.cancels.clone();
    let sessions = live.sessions.clone();
    let tools = tools.clone();
    let host = host.clone();
    let data_dir = live.data_dir.clone();
    let socket = live.socket.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if socket.generation() != generation {
                break;
            }
            let dir = data_dir.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                agentlink_core::grant::load_revoked_jtis(&dir)
            })
            .await
            .ok();
            let now = agentlink_core::util::unix_now();
            let (revoked, fail_closed) = match loaded {
                Some(Ok(revoked)) => (revoked, false),
                _ => (BTreeSet::new(), true),
            };
            shells.close_inactive(&revoked);
            cancel_inactive(&cancels, &revoked, now, fail_closed);
            sessions.purge_inactive(&revoked, now);
            let host_victims = host_sessions.take_inactive(&revoked, now, fail_closed);
            if !host_victims.is_empty() {
                let host_cb = host.clone();
                tokio::task::spawn_blocking(move || {
                    for (sid, rel) in host_victims {
                        let _ = host_cb.release_session(sid, rel);
                    }
                });
            }
            let tools_c = tools.clone();
            let revoked_c = revoked;
            tokio::task::spawn_blocking(move || {
                tools_c.close_inactive(&revoked_c, now, fail_closed);
            });
        }
    });
}

fn cancel_inactive(
    cancels: &Mutex<HashMap<String, CancelEntry>>,
    revoked: &BTreeSet<String>,
    now_unix: i64,
    fail_closed: bool,
) {
    if let Ok(map) = cancels.lock() {
        for entry in map.values() {
            let expired = entry.grant_exp_unix.is_some_and(|exp| now_unix >= exp);
            let jti = entry.grant_jti.trim();
            let is_revoked = !jti.is_empty()
                && revoked
                    .iter()
                    .any(|item| item.trim().eq_ignore_ascii_case(jti));
            if expired || is_revoked || fail_closed {
                entry.token.cancel();
            }
        }
    }
}

fn cancel_all(cancels: &Mutex<HashMap<String, CancelEntry>>) {
    if let Ok(map) = cancels.lock() {
        for entry in map.values() {
            entry.token.cancel();
        }
    }
}

fn release_all_host_sessions(
    host_sessions: &crate::host::HostSessionRegistry,
    host: &Arc<dyn NodeHost>,
) {
    let all = host_sessions.take_all();
    if all.is_empty() {
        return;
    }
    let host_cb = host.clone();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || {
            for (sid, rel) in all {
                let _ = host_cb.release_session(sid, rel);
            }
        });
    } else {
        for (sid, rel) in all {
            let _ = host_cb.release_session(sid, rel);
        }
    }
}

fn normalized_relay(relay_url: &str, fingerprint: &str) -> (String, Option<String>) {
    let mut relay_url = relay_url.to_string();
    let mut trust = None;
    crate::apply_mobile_relay_defaults(&mut relay_url, fingerprint, &mut trust);
    (relay_url, trust)
}

fn drop_link(
    live: &PhoneLive,
    tools: &Arc<ToolState>,
    host: &Arc<dyn NodeHost>,
    generation: u64,
    audit: &AuditHub,
) {
    live.socket.detach(generation);
    // Stop PTY, background procs, watches, and host sessions immediately.
    // A reconnect grace window must not leave inbound shells or media pumps
    // running after the relay is gone.
    live.shells.close_all();
    cancel_all(&live.cancels);
    release_all_host_sessions(&live.host_sessions, host);
    let tools_c = tools.clone();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || tools_c.shutdown());
    } else {
        tools_c.shutdown();
    }
    audit.set_tx(None);
}

async fn replay_log(
    log: &ReplayLog,
    cursor: u64,
    seal: &PhoneSeal,
    tx: &mpsc::Sender<Outbound>,
) {
    for env in log.snapshot() {
        if env.seq() != 0 && env.seq() <= cursor {
            continue;
        }
        let encoded = match e2e::seal_envelope_session(&seal.session, &seal.node_id, &seal.peer, &env) {
            Ok(wrapped) => ws::encode(&wrapped),
            Err(err) => {
                tracing::debug!(error = %err, "replay seal failed");
                continue;
            }
        };
        if let Ok(out) = encoded {
            if tx.send(out).await.is_err() {
                break;
            }
        }
    }
}

async fn next_env<S>(stream: &mut S) -> Result<Envelope>
where
    S: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let msg = timeout(Duration::from_secs(10), async {
        loop {
            let msg = stream
                .next()
                .await
                .ok_or_else(|| Error::Ws("connection closed".into()))?
                .map_err(|e| Error::Ws(e.to_string()))?;
            match ws::parse_incoming(msg)? {
                Incoming::Env(env) => return Ok(env),
                Incoming::Closed { .. } => return Err(Error::Ws("connection closed".into())),
                Incoming::Ping(_) | Incoming::Ignore | Incoming::Binary(_) => continue,
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)??;
    Ok(msg)
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, RwLock};

    #[test]
    fn poisoned_policy_lock_is_fail_closed() {
        let policy = Arc::new(RwLock::new(NodePolicy::full()));
        let panic_lock = policy.clone();
        let _ = std::thread::spawn(move || {
            let _guard = panic_lock.write().unwrap();
            panic!("poison the policy lock");
        })
        .join();
        let err = live_policy(&policy).unwrap_err();
        assert!(
            err.to_string().contains("unavailable"),
            "expected fail-closed policy error, got {err}"
        );
    }

    #[test]
    fn webrtc_stamp_overwrites_client_grant_metadata() {
        let mut payload = json!({
            "session_id": "known-uuid",
            "_allow_view": false,
            "_allow_control": true,
            "_grant_jti": "forged",
            "_grant_exp": 1,
        });
        stamp_verified_grant(
            PHASE3_WEBRTC_SIGNAL,
            &mut payload,
            NodePolicy::full(),
            Some("real-jti"),
            Some(99),
        );
        assert_eq!(payload["_grant_jti"], json!("real-jti"));
        assert_eq!(payload["_grant_exp"], json!(99));
        assert_eq!(payload["_allow_view"], json!(true));
        // Client-supplied values must not survive the stamp.
        assert_ne!(payload["_grant_jti"], json!("forged"));
        stamp_verified_grant("other.ext", &mut payload, NodePolicy::full(), Some("x"), Some(1));
        assert_eq!(payload["_grant_jti"], json!("real-jti"));
        let mut empty_jti = json!({"_grant_jti": "forged", "_grant_exp": 1});
        stamp_verified_grant(
            PHASE3_WEBRTC_SIGNAL,
            &mut empty_jti,
            NodePolicy::full(),
            Some("  "),
            None,
        );
        assert!(empty_jti.get("_grant_jti").is_none());
        assert!(empty_jti.get("_grant_exp").is_none());
    }

    struct ExitTestHost {
        released: Mutex<Vec<(String, String)>>,
        event: String,
    }

    impl NodeHost for ExitTestHost {
        fn unary(&self, _: String, _: String) -> String {
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn open_session(&self, _: String, _: String) -> String {
            r#"{"ok":true,"body":{"session_id":"sess-1"}}"#.into()
        }
        fn poll_session(&self, _: String, _: String) -> String {
            self.event.clone()
        }
        fn session_input(&self, _: String, _: String, _: String) -> String {
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn close_session(&self, _: String, _: String) -> String {
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn release_session(&self, session_id: String, release: String) -> String {
            self.released.lock().unwrap().push((session_id, release));
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn prepare_path(&self, _: String, _: bool) -> String {
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn publish_path(&self, _: String, _: String) -> String {
            r#"{"ok":true,"body":{}}"#.into()
        }
        fn on_status(&self, _: String) {}
    }

    #[tokio::test]
    async fn poll_until_end_releases_session_idempotently_on_normal_exit_and_error() {
        let registry = crate::host::HostSessionRegistry::default();
        let release = crate::host::HostSessionRegistry::mint_release();
        registry
            .register("sess-exit", "peer-alice", &release)
            .expect("register");
        let host_impl = Arc::new(ExitTestHost {
            released: Mutex::new(Vec::new()),
            event: r#"{"ok":true,"body":{"event":"exit","code":0}}"#.into(),
        });
        let host: Arc<dyn NodeHost> = host_impl.clone();
        let resp = Responder {
            socket: Arc::new(SocketSlot::default()),
            request_id: "req-exit".into(),
            seal: None,
            log: Arc::new(ReplayLog::default()),
        };
        let cancel = CancellationToken::new();
        poll_until_end(
            &resp,
            &cancel,
            &registry,
            &host,
            "sess-exit",
            "peer-alice",
            &release,
            Some(5_000),
            "stdout",
        )
        .await
        .expect("normal exit");
        // Idempotent second cleanup (as in run_exec's guard) must not double-release.
        close_quiet(&registry, &host, "sess-exit", &release).await;

        assert!(
            registry.authorize_caller("sess-exit", "peer-alice").is_err(),
            "normal exit must remove session from HostSessionRegistry"
        );
        assert_eq!(
            host_impl.released.lock().unwrap().as_slice(),
            &[("sess-exit".to_string(), release)],
            "release_session must run once on normal exit"
        );

        // Unexpected event also cleans up instead of leaking the registry entry.
        let err_release = crate::host::HostSessionRegistry::mint_release();
        registry
            .register("sess-bad", "peer-alice", &err_release)
            .expect("register bad");
        let bad_impl = Arc::new(ExitTestHost {
            released: Mutex::new(Vec::new()),
            event: r#"{"ok":true,"body":{"event":"bogus"}}"#.into(),
        });
        let bad_host: Arc<dyn NodeHost> = bad_impl.clone();
        assert!(
            poll_until_end(
                &resp,
                &cancel,
                &registry,
                &bad_host,
                "sess-bad",
                "peer-alice",
                &err_release,
                Some(5_000),
                "stdout",
            )
            .await
            .is_err()
        );
        assert!(registry.authorize_caller("sess-bad", "peer-alice").is_err());
        assert_eq!(bad_impl.released.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unsealed_invoke_cannot_replay_cached_output_or_leak_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        let identity = Identity::generate();
        let node_id = identity.node_id().to_string();
        let endpoint = Endpoint::new(identity);
        let audit_hub = Arc::new(AuditHub::open(dir.path(), &node_id, "phone"));
        let host: Arc<dyn NodeHost> = Arc::new(ExitTestHost {
            released: Mutex::new(Vec::new()),
            event: r#"{"ok":true,"body":{"event":"exit","code":0}}"#.into(),
        });
        let (tx, mut rx) = mpsc::channel(16);
        let policy = Arc::new(RwLock::new(NodePolicy::full()));
        let config = ServeConfig {
            relay_url: "wss://127.0.0.1:7443".into(),
            fingerprint: "system".into(),
            trust: None,
            data_dir: dir.path().to_path_buf(),
            files_dir: files.clone(),
            cache_dir: cache.clone(),
            storage_dir: None,
            name: "phone".into(),
            pairing_token: None,
            hostname: "phone".into(),
            os: "android".into(),
            arch: "arm64".into(),
            version: "0.1.0".into(),
            ceiling: NodePolicy::full(),
        };
        let io = NodeIo {
            status: Arc::new(Mutex::new(String::new())),
            node_id: Arc::new(Mutex::new(node_id.clone())),
        };
        let transfer_host = Arc::new(TransferHost {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            direct_wait: Arc::new(Mutex::new(HashMap::new())),
            tx: tx.clone(),
            policy: policy.clone(),
            paths: Arc::new(PathMap {
                roots: Roots {
                    files,
                    cache,
                    storage: None,
                    audit: dir.path().join("audit.log"),
                },
                host: host.clone(),
            }),
            e2e: endpoint.clone(),
            node_id: node_id.clone(),
            seals: Arc::new(Mutex::new(HashMap::new())),
            audit: audit_hub.clone(),
        });
        let tools = Arc::new(ToolState::default());
        let live = PhoneLive {
            socket: Arc::new(SocketSlot::default()),
            sessions: Arc::new(Sessions::default()),
            cancels: Arc::new(Mutex::new(HashMap::new())),
            shells: Arc::new(PhonePty::default()),
            host_sessions: Arc::new(crate::host::HostSessionRegistry::default()),
            data_dir: dir.path().to_path_buf(),
            owner_keys: RwLock::new(BTreeSet::new()),
            revoked_jtis: RwLock::new(BTreeSet::new()),
            node_id: node_id.clone(),
        };

        // Pre-populate a victim ReplayLog with secret output and an active Cancel entry.
        let victim_log = live
            .sessions
            .begin("victim-req", "peer-alice", "jti-alice", Some(agentlink_core::util::unix_now() + 600))
            .expect("victim log");
        victim_log.push(Envelope::Chunk {
            request_id: "victim-req".into(),
            stream: "file".into(),
            data_b64: util::b64_encode(b"TOP-SECRET-FILE"),
            seq: 0,
            pty_meta: None,
        });
        let victim_cancel = CancellationToken::new();
        live.cancels.lock().unwrap().insert(
            "victim-req".into(),
            CancelEntry {
                token: victim_cancel.clone(),
                owner_peer: "peer-alice".into(),
                grant_jti: "jti-alice".into(),
                grant_exp_unix: Some(agentlink_core::util::unix_now() + 600),
            },
        );

        // 1. Unsealed Invoke for victim-req must NOT replay secret chunk!
        handle_env(
            Envelope::Invoke {
                request_id: "victim-req".into(),
                node_id: node_id.clone(),
                client_id: "relay-attacker".into(),
                op: Op::SysInfo,
                grant: None,
                authz: None,
                device_id: None,
                user: None,
            },
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        let out = rx.try_recv().expect("error reply");
        let text = match out {
            Outbound::Text(s) => s,
            _ => panic!("expected text error"),
        };
        assert!(!text.contains("TOP-SECRET-FILE") && !text.contains(&util::b64_encode(b"TOP-SECRET-FILE")));
        assert!(text.contains("end-to-end session"), "{text}");

        // 2. Unsealed Cancel and Session must be ignored.
        handle_env(
            Envelope::Cancel {
                request_id: "victim-req".into(),
                node_id: node_id.clone(),
            },
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        assert!(!victim_cancel.is_cancelled(), "unsealed cancel must be ignored");

        // 3. Unsealed new Invoke must NOT insert into cancels or sessions.
        handle_env(
            Envelope::Invoke {
                request_id: "fresh-unsealed".into(),
                node_id: node_id.clone(),
                client_id: "relay-attacker".into(),
                op: Op::SysInfo,
                grant: None,
                authz: None,
                device_id: None,
                user: None,
            },
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        assert!(!live.cancels.lock().unwrap().contains_key("fresh-unsealed"));
        assert!(live.sessions.existing("fresh-unsealed").is_none());
        // Drain the rejection reply from step 3 before testing step 4.
        while rx.try_recv().is_ok() {}

        // 4. Plaintext Session must NOT trim victim_log, while owner's E2E-sealed
        //    Session (via `seal_control_envelope`) trims acknowledged frames.
        let issuer = Identity::generate();
        let mut owners = BTreeSet::new();
        owners.insert(issuer.public_hex().to_string());
        agentlink_core::grant::save_owner_keys(dir.path(), &owners).unwrap();
        *live.owner_keys.write().unwrap() = owners;
        let alice_id = Identity::generate();
        let alice_ep = Endpoint::new(alice_id.clone());
        let pending = alice_ep.client_hello_v2(&node_id).unwrap();
        let (_cid, welcome) = endpoint.accept(Endpoint::hello_bytes(&pending)).unwrap();
        alice_ep.complete(pending, &welcome).unwrap();

        let now = agentlink_core::util::unix_now();
        let alice_req = "alice-stream-req".to_string();
        let alice_log = live
            .sessions
            .begin(&alice_req, alice_id.public_hex(), "jti-alice-2", Some(now + 600))
            .expect("alice log");
        alice_log.push(Envelope::Chunk {
            request_id: alice_req.clone(),
            stream: "stdout".into(),
            data_b64: util::b64_encode(b"chunk-1"),
            seq: 0,
            pty_meta: None,
        });
        alice_log.push(Envelope::End {
            request_id: alice_req.clone(),
            exit_code: Some(0),
            error: None,
            seq: 0,
        });
        let cursor = agentlink_core::protocol::SessionCursor {
            request_id: alice_req.clone(),
            seq: 1,
        };
        handle_env(
            Envelope::Session {
                session_id: "plain-sess".into(),
                node_id: node_id.clone(),
                cursors: vec![cursor.clone()],
            },
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        assert_eq!(
            live.sessions.cursor(alice_id.public_hex(), &alice_req),
            0,
            "plaintext Session must be ignored"
        );

        let sealed_session = agentlink_core::e2e::seal_control_envelope(
            &alice_ep,
            &node_id,
            &node_id,
            alice_id.public_hex(),
            "ctrl-phone-sess",
            &Envelope::Session {
                session_id: "sealed-sess".into(),
                node_id: node_id.clone(),
                cursors: vec![cursor],
            },
        )
        .unwrap();
        handle_env(
            sealed_session,
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        assert_eq!(
            live.sessions.cursor(alice_id.public_hex(), &alice_req),
            1,
            "sealed Session must record cursor=1 for owner"
        );

        // Replaying Alice's Invoke only emits frames with seq > 1 (seq=2 End).
        let alice_grant = agentlink_core::grant::SignedGrant::sign(
            &issuer,
            alice_id.public_hex(),
            &node_id,
            NodePolicy::full(),
            now - 10,
            now + 600,
            "jti-alice-2",
        )
        .unwrap();
        let alice_replay = agentlink_core::e2e::seal_envelope(
            &alice_ep,
            &node_id,
            &node_id,
            alice_id.public_hex(),
            &Envelope::Invoke {
                request_id: alice_req.clone(),
                node_id: node_id.clone(),
                client_id: alice_id.public_hex().to_string(),
                op: Op::SysInfo,
                grant: None,
                authz: Some(alice_grant),
                device_id: None,
                user: None,
            },
        )
        .unwrap();
        handle_env(
            alice_replay,
            &tx,
            &policy,
            &config,
            &host,
            &io,
            &transfer_host,
            &tools,
            &endpoint,
            &audit_hub,
            &live,
        )
        .await;
        let out = rx.try_recv().expect("trimmed replay frame");
        let text = match out {
            Outbound::Text(s) => s,
            _ => panic!("expected text frame"),
        };
        let env: Envelope = serde_json::from_str(&text).unwrap();
        match env {
            Envelope::E2e {
                body_b64,
                request_id: rid,
                ..
            } => {
                let bytes = util::b64_decode(&body_b64).unwrap();
                let opened = alice_ep.open(&node_id, rid.as_bytes(), &bytes).unwrap();
                let inner: Envelope = serde_json::from_slice(&opened).unwrap();
                assert!(
                    matches!(inner, Envelope::End { seq: 2, .. }),
                    "expected trimmed replay to start at seq=2 End, got {inner:?}"
                );
            }
            other => panic!("expected sealed replay frame, got {other:?}"),
        }
        assert!(
            rx.try_recv().is_err(),
            "already-acknowledged seq<=1 frames must not be replayed"
        );
    }

    #[tokio::test]
    async fn run_exec_releases_host_session_on_register_failure_and_revocation_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        let host_impl = Arc::new(ExitTestHost {
            released: Mutex::new(Vec::new()),
            event: r#"{"ok":true,"body":{"event":"exit","code":0}}"#.into(),
        });
        let host: Arc<dyn NodeHost> = host_impl.clone();
        let paths = PathMap {
            roots: Roots {
                files,
                cache,
                storage: None,
                audit: dir.path().join("audit.log"),
            },
            host: host.clone(),
        };
        let registry = crate::host::HostSessionRegistry::default();
        let resp = Responder {
            socket: Arc::new(SocketSlot::default()),
            request_id: "req-fail-reg".into(),
            seal: None,
            log: Arc::new(ReplayLog::default()),
        };
        // Empty peer forces register_with_grant() to fail AFTER open_session() succeeded.
        let err = run_exec(
            &resp,
            &CancellationToken::new(),
            &paths,
            &host,
            &registry,
            "echo",
            &[],
            None,
            &[],
            Some(5_000),
            false,
            None,
            "",
            "jti-x",
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("owner"), "{err}");
        assert_eq!(
            host_impl.released.lock().unwrap().len(),
            1,
            "already-opened host session must be released when register fails"
        );

        // Grant revocation & expiry sweep in HostSessionRegistry.
        let rel1 = crate::host::HostSessionRegistry::mint_release();
        let rel2 = crate::host::HostSessionRegistry::mint_release();
        let rel3 = crate::host::HostSessionRegistry::mint_release();
        let now = agentlink_core::util::unix_now();
        registry
            .register_with_grant("s-revoked", "alice", &rel1, "jti-bad", Some(now + 600))
            .unwrap();
        registry
            .register_with_grant("s-expired", "alice", &rel2, "jti-ok", Some(now - 1))
            .unwrap();
        registry
            .register_with_grant("s-active", "alice", &rel3, "jti-good", Some(now + 600))
            .unwrap();
        let victims = registry.take_inactive(&BTreeSet::from(["jti-bad".into()]), now, false);
        assert_eq!(victims.len(), 2);
        assert!(registry.authorize_caller("s-active", "alice").is_ok());
        assert!(registry.authorize_caller("s-revoked", "alice").is_err());
        assert!(registry.authorize_caller("s-expired", "alice").is_err());
    }
}
