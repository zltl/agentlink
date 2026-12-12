# Desktop terminal speculative local echo (rollback networking)

## Architecture

The desktop Controller implements Mosh-style speculative local echo with
authoritative remote PTY mode telemetry and monotonic input-sequence rollback
in `crates/agentlink-cli/src/controller/term_local_echo.rs`.

Predictions live strictly in an **overlay** painted above the authoritative
`alacritty_terminal` grid; remote PTY output always mutates the real terminal
grid unchanged. Typed characters appear immediately on frame 0 in a soft
preview tint (with a subtle underline on slower RTT), and each cell transitions
seamlessly to the real remote output (with real ANSI styling) once confirmed,
or rolls back immediately on divergence / mode flip.

## Backward-Compatible Protocol Extension (`PROTOCOL_VERSION = 2`)

No protocol version bump is required; all new fields are optional and ignored by
older nodes, relays, and clients:

- `Op::PtyInput.input_seq: Option<u64>`: monotonic per-session input sequence
  number sent by the Controller with each keystroke batch.
- `Envelope::Chunk.pty_meta: Option<PtyChunkMeta>`: piggybacked on outgoing PTY
  stdout chunks by updated nodes, carrying:
  - `mode: Option<PtyModeState>` (`echo: bool`, `icanon: bool`) sampled from
    `tcgetattr()` on Unix PTYs (omitted / `mode_supported: false` on Windows
    ConPTY and legacy nodes).
  - `input_seq_ack: Option<u64>`: latest `input_seq` already written to the PTY
    master fd.
- `PtyOpen` and `PtyInput` `Envelope::Result` bodies include `mode_supported`,
  `echo`, `icanon`, and `input_seq` so the Controller learns initial PTY mode
  before the first keystroke and receives clock-skew-free write RTT + ACK on
  every input write (falling back to client-tracked `input_seq` on legacy nodes).

## Safety, Compatibility & Rollback Guarantees

1. **Works out of the box across Unix, Windows ConPTY, and legacy nodes (`LocalEchoMode::Auto`)**:
   Predicts immediately from the first character on safe interactive shell and
   REPL prompts (`bash`/`zsh`/`fish`/`sh`, PowerShell `PS ...>`, `cmd.exe`,
   Python/Node/SQL REPLs) as well as canonical `ECHO` PTYs, while staying silent
   on blank/unrecognized screens, colon-terminated unknown prompts, and password
   prompts.
2. **Hard no-echo block (`icanon && !echo`)**: When a Unix node reports
   canonical no-echo (`sudo`, `passwd`, `ssh`, `stty -echo`, `read -s`),
   speculative painting is unconditionally blocked and any painted overlay is
   rolled back immediately across all modes (including `Always`).
3. **Enter barriers & sensitive-command guard**: Sending `\r`, `\n`, `\t`,
   `ESC`, or control bytes clears the overlay and raises a sequence barrier
   until remote ACK (and post-Enter output on `\r`/`\n`), preventing type-ahead
   password disclosure or painting onto the previous command's line. Submitting
   sensitive commands (`sudo`, `ssh`, `passwd`, `stty`, `read`, `Read-Host`,
   `Get-Credential`, etc.) requires verbatim remote echo confirmation before
   predicting again—even on Windows ConPTY or legacy nodes.
4. **Autosuggestion, space, wide-CJK, IME, and fast-Backspace resilience**:
   - Spaces (`' '`) reconcile once the remote cursor advances past them.
   - Ghost text / autosuggestions (`zsh-autosuggestions`, `fish`, `PSReadLine`)
     ahead of the remote cursor do not trigger spurious rollbacks or false
     confirmations.
   - Fast type → Backspace → retype tolerates stale echoes from prior in-flight
     sequences until the Backspace is ACKed, and coalesced Backspace + char
     chunks reconcile cleanly.
   - IME preedit anchors after the speculative cursor without discarding
     in-flight predictions or resetting echo confirmation.
5. **Fast ACK-driven rollback & adaptive muting**: Once
   `input_seq_ack >= pred.seq`, unconfirmed predictions roll back within
   `POST_ACK_ROLLBACK_GRACE` (220 ms), or immediately on cursor-past mismatch,
   alternate-screen entry (`vim`, `less`, `htop`, `tmux`), or no-echo mode
   transitions. In `Auto` mode, a divergence or post-ACK silence adaptively
   mutes speculation inside non-echoing primary-screen apps until the remote
   echoes verbatim again.

## User Preferences (Settings)

`Settings → Preferences → Terminal local echo (rollback)` lets users choose:

- **Auto** *(default)*: Mosh-style adaptive speculative local echo + rollback
  across Unix, Windows ConPTY, and legacy nodes; blocks password prompts,
  `icanon && !echo`, sensitive commands, and full-screen apps.
- **Off**: Always wait for remote PTY echo.
- **Always**: Predict even on unrecognized prompts without adaptive muting
  (still hard-blocks `icanon && !echo`, alt-screen, Enter barriers, and
  password prompts).
