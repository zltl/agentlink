//! HTTP `/audit` helpers: streamed JSONL pages, auth-chain appends, isolated
//! node-audit storage, bounded log rotation, `0600` file permissions, and the
//! read-only HTML viewer.
//!
//! Kept separate from the relay connection/state machine so audit IO policy
//! (pagination, filter-before-page, chain tips, rotation) stays reviewable in
//! one place.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentlink_core::audit::AuditRecord;

use crate::models::WebSession;

/// Default / hard ceiling for HTTP `GET /audit/records` and WS `QueryAudit` pages.
pub(crate) const AUDIT_RECORDS_DEFAULT_LIMIT: usize = 200;
pub(crate) const AUDIT_RECORDS_MAX_LIMIT: usize = 1_000;
/// Hard ceiling for `offset` so the streamed ring (`limit + offset`) stays bounded.
pub(crate) const AUDIT_RECORDS_MAX_OFFSET: usize = 10_000;

/// Maximum size of a single relay audit JSONL file before rotation (16 MiB).
pub(crate) const AUDIT_ROTATE_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Number of rotated archives (`.1` .. `.3`) retained on disk.
pub(crate) const AUDIT_ROTATE_KEEP: usize = 3;
/// Isolated filename for node-uploaded `AuditBatch` records (sibling of `audit.jsonl`).
pub(crate) const NODE_AUDIT_FILE: &str = "node-audit.jsonl";

static AUDIT_LOCK: Mutex<()> = Mutex::new(());
static NODE_AUDIT_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn node_audit_path(audit_path: &Path) -> PathBuf {
    audit_path.with_file_name(NODE_AUDIT_FILE)
}

pub(crate) fn audit_records_json(path: &Path, query: &str) -> String {
    let (limit, offset) = audit_page_bounds(query);
    let records = read_audit_values_page(path, limit, offset, None, &[]);
    serde_json::to_string(&records).unwrap_or_else(|_| "[]".into())
}

pub(crate) fn audit_records_json_for_session(
    path: &Path,
    query: &str,
    session: &WebSession,
    visible_node_ids: &[String],
) -> String {
    let (limit, offset) = audit_page_bounds(query);
    // Non-admin sessions filter *while* streaming so a sparse user still
    // receives a full page and memory stays O(limit+offset). Node-uploaded
    // records are gated strictly by `visible_node_ids` so a compromised node
    // cannot inject records into another user's feed by forging `"user"`.
    let user_filter = if session.role == "admin" {
        None
    } else {
        Some(session.user.as_str())
    };
    let records = read_audit_values_page(path, limit, offset, user_filter, visible_node_ids);
    serde_json::to_string(&records).unwrap_or_else(|_| "[]".into())
}

/// Parse `limit` / `offset` query params for `/audit/records`. Unknown keys
/// (including the removed `token=`) are ignored. Limit is clamped to
/// `[1, AUDIT_RECORDS_MAX_LIMIT]` with default `AUDIT_RECORDS_DEFAULT_LIMIT`.
/// Offset is clamped to `[0, AUDIT_RECORDS_MAX_OFFSET]`.
pub(crate) fn audit_page_bounds(query: &str) -> (usize, usize) {
    let mut limit = AUDIT_RECORDS_DEFAULT_LIMIT;
    let mut offset = 0usize;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "limit" => {
                if let Ok(parsed) = value.parse::<usize>() {
                    limit = parsed.clamp(1, AUDIT_RECORDS_MAX_LIMIT);
                }
            }
            "offset" => {
                if let Ok(parsed) = value.parse::<usize>() {
                    offset = parsed.min(AUDIT_RECORDS_MAX_OFFSET);
                }
            }
            _ => {}
        }
    }
    (limit, offset)
}

/// Stream newest-last records from both the relay audit log and the isolated
/// node-uploaded audit log, applying separate predicates for relay-authored
/// vs node-uploaded files while streaming so memory stays `O(limit + offset)`.
pub(crate) fn read_audit_records_merged_split(
    audit_path: &Path,
    limit: usize,
    offset: usize,
    mut keep_relay: impl FnMut(&AuditRecord) -> bool,
    mut keep_node: impl FnMut(&AuditRecord) -> bool,
) -> Vec<AuditRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let cap = limit.saturating_add(offset);
    let mut relay = agentlink_core::audit::page_from_jsonl(audit_path, cap, 0, &mut keep_relay);
    let node_path = node_audit_path(audit_path);
    let mut nodes = if node_path.is_file() {
        agentlink_core::audit::page_from_jsonl(&node_path, cap, 0, &mut keep_node)
    } else {
        Vec::new()
    };
    let mut combined = if nodes.is_empty() {
        relay
    } else if relay.is_empty() {
        nodes
    } else {
        relay.append(&mut nodes);
        relay.sort_by(|a, b| compare_audit_ts(&a.ts, &b.ts));
        relay
    };
    if offset >= combined.len() {
        return Vec::new();
    }
    let end = combined.len() - offset;
    let start = end.saturating_sub(limit);
    combined.drain(start..end).collect()
}

fn compare_audit_ts(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<i64>(), b.parse::<i64>()) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ => a.cmp(b),
    }
}

/// Newest-last page of audit JSON values. `offset` skips the newest records
/// (so `offset=0` is the latest page); older pages use larger offsets.
/// When `user` is `Some`, relay-authored records (`node_id == "relay"`) match
/// `record.user == Some(name)` while node-authored records require `node_id`
/// to be present in `visible_node_ids`.
pub(crate) fn read_audit_values_page(
    path: &Path,
    limit: usize,
    offset: usize,
    user: Option<&str>,
    visible_node_ids: &[String],
) -> Vec<serde_json::Value> {
    read_audit_records_merged_split(
        path,
        limit,
        offset,
        |record| match user {
            None => true,
            Some(name) => {
                if record.node_id == "relay" {
                    record.user.as_deref() == Some(name)
                } else {
                    visible_node_ids.iter().any(|id| id == &record.node_id)
                }
            }
        },
        |record| match user {
            None => true,
            Some(_) => visible_node_ids.iter().any(|id| id == &record.node_id),
        },
    )
    .into_iter()
    .filter_map(|record| serde_json::to_value(record).ok())
    .collect()
}

/// Open an append-only log file with owner-only permissions (`0600` on Unix,
/// private user/service ACL on Windows) and an owner-only parent directory
/// (`0700` when newly created).
pub(crate) fn open_private_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = agentlink_core::util::ensure_secret_parent(parent);
        }
    }
    #[cfg(not(unix))]
    let existed = path.exists();
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    #[cfg(unix)]
    {
        let _ = agentlink_core::util::restrict_existing_file(path);
    }
    #[cfg(not(unix))]
    {
        if !existed {
            let _ = agentlink_core::util::restrict_existing_file(path);
        }
    }
    Ok(file)
}

pub(crate) fn rotate_if_needed(path: &Path, incoming_bytes: u64, max_bytes: u64, keep: usize) {
    if max_bytes == 0 {
        return;
    }
    let current = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if current == 0 || current.saturating_add(incoming_bytes) <= max_bytes {
        return;
    }
    rotate_log(path, keep);
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn rotate_log(path: &Path, keep: usize) {
    if keep == 0 {
        let _ = std::fs::remove_file(path);
        return;
    }
    let oldest = rotated_path(path, keep);
    let _ = std::fs::remove_file(&oldest);
    for idx in (1..keep).rev() {
        let src = rotated_path(path, idx);
        if src.exists() {
            let dst = rotated_path(path, idx + 1);
            let _ = agentlink_core::util::replace_file(&src, &dst);
        }
    }
    let first = rotated_path(path, 1);
    if path.exists() {
        let _ = agentlink_core::util::replace_file(path, &first);
        #[cfg(unix)]
        let _ = agentlink_core::util::restrict_existing_file(&first);
    }
}

fn append_serialized_locked(
    path: &Path,
    records: &[serde_json::Value],
    max_bytes: u64,
    keep: usize,
) {
    if records.is_empty() {
        return;
    }
    let mut buf = Vec::new();
    for record in records {
        buf.extend_from_slice(record.to_string().as_bytes());
        buf.push(b'\n');
    }
    rotate_if_needed(path, buf.len() as u64, max_bytes, keep);
    let Ok(mut file) = open_private_append(path) else {
        return;
    };
    let _ = file.write_all(&buf);
}

pub(crate) fn append_chained_auth(
    path: &Path,
    op: &str,
    user: &str,
    device: &str,
    ok: bool,
    error: &str,
) {
    append_chained_auth_with_limit(
        path,
        op,
        user,
        device,
        ok,
        error,
        AUDIT_ROTATE_MAX_BYTES,
        AUDIT_ROTATE_KEEP,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_chained_auth_with_limit(
    path: &Path,
    op: &str,
    user: &str,
    device: &str,
    ok: bool,
    error: &str,
    max_bytes: u64,
    keep: usize,
) {
    use agentlink_core::audit::assign_chain;
    let Ok(_guard) = AUDIT_LOCK.lock() else {
        return;
    };
    let mut record = AuditRecord {
        seq: 0,
        ts: chrono_now(),
        node_id: "relay".into(),
        node_name: "relay".into(),
        client_id: device.into(),
        client_name: None,
        session_id: None,
        category: "auth".into(),
        op: op.into(),
        args: serde_json::json!({"user": user}),
        result: if ok { "ok" } else { "error" }.into(),
        error: if error.is_empty() {
            None
        } else {
            Some(error.into())
        },
        duration_ms: 0,
        transfer: None,
        before_hash: None,
        after_hash: None,
        diff_ref: None,
        output_ref: None,
        exit_code: None,
        prev_hash: "0".repeat(64),
        hash: "0".repeat(64),
        user: Some(user.into()),
        device_id: Some(device.into()),
    };
    // Measure exact upper bound of serialized record length and rotate ONCE
    // BEFORE reading the chain tip so neither the rotated archive nor the new
    // active file can ever lose its genesis anchor.
    let estimated_bytes = serde_json::to_string(&record)
        .map(|s| (s.len() + 32) as u64)
        .unwrap_or(1024);
    rotate_if_needed(path, estimated_bytes, max_bytes, keep);
    let (seq, prev) = agentlink_core::audit::chain_tip_from_jsonl(path);
    assign_chain(&mut record, seq.saturating_add(1), &prev, true);
    let Ok(mut line) = serde_json::to_string(&record) else {
        return;
    };
    line.push('\n');
    let Ok(mut file) = open_private_append(path) else {
        return;
    };
    let _ = file.write_all(line.as_bytes());
}

/// Append node-uploaded audit records to the isolated `node-audit.jsonl` file
/// so untrusted node records can never corrupt the relay's auth hash chain or
/// force premature rotation of relay auth logs.
pub(crate) fn append_node_audit(path: &Path, records: &[serde_json::Value]) {
    let Ok(_guard) = NODE_AUDIT_LOCK.lock() else {
        return;
    };
    append_serialized_locked(path, records, AUDIT_ROTATE_MAX_BYTES, AUDIT_ROTATE_KEEP);
}

pub(crate) fn audit_page() -> String {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<title>agentlink audit</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #090b0f;
    --bg-glow: rgba(110, 123, 242, 0.12);
    --panel: #10131a;
    --surface: #151923;
    --surface-hover: #1b2130;
    --input: #0c0f15;
    --border: rgba(255, 255, 255, 0.08);
    --border-strong: rgba(255, 255, 255, 0.14);
    --text: #f3f5f8;
    --text-secondary: #98a2b3;
    --text-muted: #667085;
    --accent: #6e7bf2;
    --accent-hover: #818cf8;
    --accent-soft: rgba(110, 123, 242, 0.14);
    --ok-soft: rgba(34, 197, 94, 0.13);
    --ok-text: #4ade80;
    --err-soft: rgba(239, 68, 68, 0.13);
    --err-text: #f87171;
    --radius-lg: 14px;
    --radius-sm: 8px;
    --font: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans SC", system-ui, sans-serif;
    --mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100dvh;
    background-color: var(--bg);
    background-image: radial-gradient(840px 320px at 50% -110px, var(--bg-glow), transparent 72%);
    background-repeat: no-repeat;
    color: var(--text);
    font: 400 0.9333rem/1.55 var(--font);
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent-hover); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .topbar { border-bottom: 1px solid var(--border); }
  .topbar-inner {
    width: min(100%, 1120px);
    margin: 0 auto;
    height: 54px;
    padding-inline: 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .back-link { color: var(--text-secondary); font-size: 0.87rem; font-weight: 550; }
  .back-link:hover { color: var(--text); text-decoration: none; }
  .meta-pill {
    padding: 4px 10px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-secondary);
    font-size: 0.78rem;
    font-variant-numeric: tabular-nums;
  }
  main {
    width: min(100%, 1120px);
    margin: 0 auto;
    padding: 24px 16px 40px;
    display: grid;
    gap: 16px;
  }
  .page-head {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px 16px;
  }
  h1 { margin: 0; font-size: 1.35rem; font-weight: 650; letter-spacing: -0.025em; }
  .sub { margin: 0; font-size: 0.84rem; color: var(--text-muted); }
  form.filters {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr)) auto;
    gap: 8px;
    padding: 14px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    align-items: end;
  }
  .filters label {
    display: grid;
    gap: 5px;
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  input {
    width: 100%;
    height: 34px;
    padding: 0 10px;
    background: var(--input);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    color: var(--text);
    font: 400 0.86rem var(--font);
  }
  input:focus {
    outline: none;
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }
  input::placeholder { color: var(--text-muted); }
  button {
    height: 34px;
    padding: 0 16px;
    border: 0;
    border-radius: var(--radius-sm);
    background: var(--accent);
    color: #fff;
    font: 560 0.86rem var(--font);
    cursor: pointer;
    white-space: nowrap;
  }
  button:hover { background: var(--accent-hover); }
  .table-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow-x: auto;
  }
  table { border-collapse: collapse; width: 100%; min-width: 680px; font-size: 0.85rem; }
  th {
    padding: 10px 14px;
    text-align: left;
    font-size: 0.73rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  td {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    color: var(--text-secondary);
    vertical-align: middle;
  }
  tbody tr:last-child td { border-bottom: 0; }
  tbody tr:hover { background: var(--surface-hover); }
  .mono { font-family: var(--mono); font-size: 0.8rem; }
  .pill {
    display: inline-flex;
    align-items: center;
    height: 20px;
    padding: 0 8px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
  }
  .pill.ok { background: var(--ok-soft); color: var(--ok-text); }
  .pill.err { background: var(--err-soft); color: var(--err-text); }
  .empty { padding: 36px 16px; text-align: center; color: var(--text-muted); font-size: 0.88rem; }
  @media (max-width: 860px) {
    form.filters { grid-template-columns: 1fr 1fr; }
    form.filters button { grid-column: 1 / -1; }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="back-link" href="/">← Dashboard</a>
    <span class="meta-pill" id="status">Ready</span>
  </div>
</header>
<main>
  <div class="page-head">
    <h1>Audit log</h1>
    <p class="sub">Read-only metadata uploaded by nodes and relay auth events. End-to-end payloads are never on this page.</p>
  </div>
  <form id="filters" class="filters">
    <label>Node <input id="node" placeholder="node name or id" autocomplete="off"></label>
    <label>Agent <input id="agent" placeholder="client or device" autocomplete="off"></label>
    <label>Op <input id="op" placeholder="e.g. web.login" autocomplete="off"></label>
    <label>Search <input id="text" placeholder="substring" autocomplete="off"></label>
    <label>Token <input id="token" type="password" autocomplete="off" placeholder="optional if signed in"></label>
    <button type="submit">Load</button>
  </form>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Time</th><th>Node</th><th>Agent</th><th>Operation</th><th>Result</th><th>Hash</th></tr></thead>
      <tbody id="rows"><tr><td colspan="6" class="empty">Loading audit records…</td></tr></tbody>
    </table>
  </div>
</main>
<script>
const tokenBox = document.getElementById("token");
function formatTs(ts) {
  if (ts === null || ts === undefined || ts === "") return "";
  const num = Number(ts);
  if (Number.isFinite(num) && num > 1e9) {
    return new Date(num > 1e12 ? num : num * 1000).toLocaleString();
  }
  const d = new Date(String(ts));
  if (!Number.isNaN(d.getTime())) return d.toLocaleString();
  return String(ts);
}
function renderMessage(msg) {
  const rows = document.getElementById("rows");
  rows.replaceChildren();
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = 6;
  td.className = "empty";
  td.textContent = msg;
  tr.appendChild(td);
  rows.appendChild(tr);
}
async function loadRecords() {
  const status = document.getElementById("status");
  status.textContent = "Loading…";
  const token = tokenBox.value.trim();
  const headers = token ? { "Authorization": "Bearer " + token } : {};
  let response;
  try {
    response = await fetch("/audit/records?limit=200", {
      credentials: "same-origin",
      headers
    });
  } catch (err) {
    status.textContent = "Network error";
    renderMessage("Could not reach relay.");
    return;
  }
  if (!response.ok) {
    status.textContent = "Rejected (" + response.status + ")";
    renderMessage(response.status === 401
      ? "Sign in on the dashboard first, or enter a Bearer token above."
      : "Request rejected (" + response.status + ").");
    return;
  }
  const records = await response.json();
  const node = document.getElementById("node").value.trim().toLowerCase();
  const agent = document.getElementById("agent").value.trim().toLowerCase();
  const op = document.getElementById("op").value.trim().toLowerCase();
  const text = document.getElementById("text").value.trim().toLowerCase();
  const rows = document.getElementById("rows");
  rows.replaceChildren();
  let shown = 0;
  for (let i = records.length - 1; i >= 0; i--) {
    const record = records[i];
    const blob = JSON.stringify(record).toLowerCase();
    if (node && String(record.node_id || "").toLowerCase() !== node && String(record.node_name || "").toLowerCase() !== node) continue;
    if (agent && String(record.client_id || "").toLowerCase() !== agent && String(record.client_name || "").toLowerCase() !== agent) continue;
    if (op && String(record.op || "").toLowerCase() !== op && String(record.category || "").toLowerCase() !== op) continue;
    if (text && !blob.includes(text)) continue;
    const tr = document.createElement("tr");
    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = formatTs(record.ts);
    tdTime.title = String(record.ts || "");
    const tdNode = document.createElement("td");
    tdNode.textContent = record.node_name || record.node_id || "";
    const tdAgent = document.createElement("td");
    tdAgent.className = "mono";
    tdAgent.textContent = record.client_id || "";
    const tdOp = document.createElement("td");
    tdOp.className = "mono";
    tdOp.style.color = "var(--text)";
    tdOp.textContent = record.op || "";
    const tdRes = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill " + (record.result === "ok" ? "ok" : "err");
    pill.textContent = record.result || "";
    tdRes.appendChild(pill);
    const tdHash = document.createElement("td");
    tdHash.className = "mono";
    tdHash.textContent = (record.hash || "").slice(0, 12);
    tdHash.title = record.hash || "";
    tr.append(tdTime, tdNode, tdAgent, tdOp, tdRes, tdHash);
    rows.appendChild(tr);
    shown += 1;
  }
  if (!shown) renderMessage("No matching audit records.");
  status.textContent = shown + (shown === 1 ? " record" : " records");
}
document.getElementById("filters").addEventListener("submit", (event) => {
  event.preventDefault();
  loadRecords();
});
loadRecords();
</script>
</body>
</html>
"#
    .to_string()
}

pub(crate) fn note_legacy_use(path: &Path, ok: bool, error: &str) {
    append_chained_auth(path, "legacy.admin", "admin", "token", ok, error);
}

pub(crate) fn audit_auth(
    path: &Path,
    op: &str,
    user: &str,
    device: &str,
    ok: bool,
    error: &str,
) {
    append_chained_auth(path, op, user, device, ok, error);
}

pub(crate) fn chrono_now() -> String {
    agentlink_core::util::unix_now().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_page_bounds_clamps_limit_and_ignores_token() {
        assert_eq!(
            audit_page_bounds(""),
            (AUDIT_RECORDS_DEFAULT_LIMIT, 0)
        );
        assert_eq!(audit_page_bounds("limit=50&offset=10"), (50, 10));
        assert_eq!(
            audit_page_bounds("limit=99999&token=secret"),
            (AUDIT_RECORDS_MAX_LIMIT, 0)
        );
        assert_eq!(audit_page_bounds("limit=0"), (1, 0));
        assert_eq!(audit_page_bounds("offset=abc&limit=25"), (25, 0));
        assert_eq!(
            audit_page_bounds(&format!("offset={}", AUDIT_RECORDS_MAX_OFFSET + 99)),
            (AUDIT_RECORDS_DEFAULT_LIMIT, AUDIT_RECORDS_MAX_OFFSET)
        );
    }

    #[test]
    fn audit_records_page_returns_newest_slice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut body = String::new();
        for i in 0..10 {
            body.push_str(&format!(
                "{{\"seq\":{i},\"ts\":\"t{i}\",\"node_id\":\"n\",\"node_name\":\"n\",\"client_id\":\"c\",\"category\":\"op\",\"op\":\"op{i}\",\"result\":\"ok\",\"duration_ms\":0,\"prev_hash\":\"0\",\"hash\":\"{i}\"}}\n"
            ));
        }
        std::fs::write(&path, body).unwrap();
        let page = read_audit_values_page(&path, 3, 0, None, &[]);
        assert_eq!(page.len(), 3);
        assert_eq!(page[0]["op"], "op7");
        assert_eq!(page[2]["op"], "op9");
        let older = read_audit_values_page(&path, 3, 3, None, &[]);
        assert_eq!(older[0]["op"], "op4");
        assert_eq!(older[2]["op"], "op6");
    }

    #[test]
    fn audit_records_filter_user_before_paging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut body = String::new();
        for i in 0..20 {
            let user = if i % 2 == 0 { "alice" } else { "bob" };
            body.push_str(&format!(
                "{{\"seq\":{i},\"ts\":\"t{i}\",\"node_id\":\"relay\",\"node_name\":\"relay\",\"client_id\":\"c\",\"category\":\"op\",\"op\":\"op{i}\",\"result\":\"ok\",\"duration_ms\":0,\"prev_hash\":\"0\",\"hash\":\"{i}\",\"user\":\"{user}\"}}\n"
            ));
        }
        std::fs::write(&path, body).unwrap();
        let page = read_audit_values_page(&path, 3, 0, Some("alice"), &[]);
        assert_eq!(page.len(), 3);
        assert_eq!(page[0]["op"], "op14");
        assert_eq!(page[1]["op"], "op16");
        assert_eq!(page[2]["op"], "op18");
        assert!(page.iter().all(|row| row["user"] == "alice"));
    }

    #[test]
    fn audit_auth_and_note_legacy_use_share_verified_hash_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        audit_auth(&path, "web.login", "alice", "web", true, "");
        note_legacy_use(&path, true, "");
        audit_auth(
            &path,
            "login",
            "bob",
            "dev-1",
            false,
            "invalid username or password",
        );
        note_legacy_use(&path, false, "legacy admin token expired");
        audit_auth(&path, "ice.mint", "user:alice", "bearer", true, "");

        let records = agentlink_core::audit::page_from_jsonl(&path, 50, 0, |_| true);
        assert_eq!(records.len(), 5);
        assert!(
            records
                .iter()
                .all(|r| r.hash != "off" && r.prev_hash != "off" && !r.hash.is_empty()),
            "audit.jsonl must contain zero unchained 'off' records: {records:?}"
        );
        agentlink_core::audit::verify_chain(&records).unwrap();
    }

    #[test]
    fn audit_records_for_session_blocks_cross_tenant_node_user_spoof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let node_path = node_audit_path(&path);
        audit_auth(&path, "web.login", "alice", "web", true, "");
        append_node_audit(
            &node_path,
            &[
                serde_json::json!({
                    "seq": 1,
                    "ts": "9000000001",
                    "node_id": "bob-node-id",
                    "node_name": "bob-box",
                    "client_id": "alice-agent",
                    "category": "exec",
                    "op": "spoofed.op",
                    "result": "ok",
                    "duration_ms": 0,
                    "prev_hash": "0",
                    "hash": "1",
                    "user": "alice",
                }),
                serde_json::json!({
                    "seq": 2,
                    "ts": "9000000002",
                    "node_id": "alice-node-id",
                    "node_name": "alice-box",
                    "client_id": "c",
                    "category": "exec",
                    "op": "alice.node.op",
                    "result": "ok",
                    "duration_ms": 0,
                    "prev_hash": "0",
                    "hash": "2",
                    "user": "alice",
                }),
            ],
        );

        let alice_session = WebSession {
            user: "alice".into(),
            role: "user".into(),
            csrf: "csrf".into(),
            expires_unix: i64::MAX,
        };
        let visible = vec!["alice-node-id".to_string()];
        let json = audit_records_json_for_session(&path, "limit=50", &alice_session, &visible);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert!(
            rows.iter().all(|r| r["op"] != "spoofed.op"),
            "Bob's node record spoofing user=alice must not leak to Alice: {rows:?}"
        );
        assert!(rows.iter().any(|r| r["op"] == "web.login"));
        assert!(rows.iter().any(|r| r["op"] == "alice.node.op"));
    }

    #[test]
    fn audit_page_does_not_persist_tokens_in_web_storage() {
        let html = audit_page();
        assert!(!html.contains("sessionStorage"), "{html}");
        assert!(!html.contains("localStorage"), "{html}");
        assert!(html.contains("credentials: \"same-origin\""), "{html}");
    }

    #[test]
    fn audit_rotation_caps_file_size_and_archive_count_with_private_perms() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        for i in 0..25 {
            append_chained_auth_with_limit(
                &path,
                &format!("op.{i}"),
                "alice",
                "dev",
                true,
                "",
                700,
                2,
            );
        }
        assert!(path.is_file());
        assert!(rotated_path(&path, 1).is_file());
        assert!(rotated_path(&path, 2).is_file());
        assert!(
            !rotated_path(&path, 3).exists(),
            "archives beyond keep=2 must be pruned"
        );
        // Active file and rotated segment must each hold a valid hash chain.
        let active = agentlink_core::audit::page_from_jsonl(&path, 100, 0, |_| true);
        assert!(!active.is_empty());
        agentlink_core::audit::verify_chain(&active).unwrap();
        let prev = agentlink_core::audit::page_from_jsonl(&rotated_path(&path, 1), 100, 0, |_| true);
        assert!(!prev.is_empty());
        agentlink_core::audit::verify_chain(&prev).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&path, &rotated_path(&path, 1), &rotated_path(&path, 2)] {
                let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{} mode was {mode:o}", p.display());
            }
        }
    }
}
