use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::policy::{DeclarativeFormAttestation, FrameTreePin, ValidatedLoopbackCdpEndpoint};

use super::discovery::{
    parse_loopback_socket_addr, read_exact_stream_until_counting, remaining_timeout,
};
use super::error_channel::{
    format_cdp_exception_details, parse_webmcp_lifecycle_event, sanitize_webpage_error_text,
};
use super::ws_frame::{
    RawServerWsFrame, compute_sec_websocket_accept, encode_client_ws_pong_frame,
    encode_client_ws_text_frame, parse_and_validate_ws_frame_header, validate_ws_upgrade_handshake,
};
use super::{
    MAX_BUFFERED_CDP_EVENTS, MAX_BUFFERED_CDP_EVENT_BYTES, MAX_INVALIDATED_TOMBSTONES,
    MAX_WS_FRAGMENTS, MAX_WS_FRAME_BYTES, MAX_WS_HANDSHAKE_HEADER_BYTES,
    PRIMORDIAL_FREEZE_BOOTSTRAP_JS, WEBMCP_ISOLATED_WORLD_NAME, WebMcpLifecycleEvent,
};

/// Minimal loopback-only Chrome DevTools Protocol client supporting native `WebMCP` CDP commands,
/// `Runtime.evaluate` fallback, `Ping`/`Pong` keep-alive, per-frame mask rotation, RFC 6455
/// fragmented continuation reassembly, wall-clock `Instant` deadlines, `8 MiB` buffered event
/// accounting, and complete-mediation [`AdmittedToolInvocation`] witness execution (`RT-08`, `RT-35`, `RT-46`).
pub struct LoopbackCdpClient {
    pub(super) stream: TcpStream,
    pub(super) preread_buf: VecDeque<u8>,
    pub(super) timeout: Duration,
    pub(super) next_id: u64,
    pub(super) frame_nonce: u64,
    pub(super) mask_seed: u64,
    pub(super) nav_epoch: u64,
    pub(super) isolated_world_context_id: Option<u64>,
    pub(super) primordial_freeze_installed: bool,
    pub(super) pending_events: VecDeque<(usize, Value)>,
    pub(super) pending_event_bytes: usize,
    pub(super) stream_poisoned: bool,
    pub(super) invalidated_tool_tombstones: BTreeSet<(Option<String>, String)>,
    pub(super) last_frame_pin: Option<FrameTreePin>,
    pub(super) observed_frame_navigation: bool,
    pub(super) pinned_form_attestations: BTreeMap<(String, String), DeclarativeFormAttestation>,
}

impl LoopbackCdpClient {
    /// Connects to a validated loopback CDP WebSocket endpoint (`127.0.0.1` or `[::1]`) using
    /// `TcpStream::connect_timeout`, wall-clock `Instant` deadlines, and full RFC 6455 §4.1
    /// `Sec-WebSocket-Accept` SHA-1 verification (`RT-35`, `RT-46`).
    pub fn connect(
        endpoint: &ValidatedLoopbackCdpEndpoint,
        timeout: Duration,
    ) -> Result<Self, WebMcpGateError> {
        let effective_timeout = timeout.max(Duration::from_millis(1));
        let deadline = Instant::now() + effective_timeout;
        let (sock_addr, addr) = parse_loopback_socket_addr(endpoint)?;
        let connect_rem = remaining_timeout(deadline, "CDP WebSocket connect")?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, connect_rem).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("failed to connect to loopback CDP {addr}: {e}"))
        })?;
        let _ = stream.set_read_timeout(Some(effective_timeout));
        let _ = stream.set_write_timeout(Some(remaining_timeout(
            deadline,
            "CDP WebSocket handshake write",
        )?));

        let mut entropy = [0_u8; 24];
        getrandom::getrandom(&mut entropy).map_err(|e| {
            WebMcpGateError::CdpTransport(format!(
                "OS CSPRNG unavailable for CDP WebSocket handshake (fail-closed): {e}"
            ))
        })?;
        if entropy[8..24] == [0_u8; 16] {
            return Err(WebMcpGateError::CdpTransport(
                "OS CSPRNG returned all-zero WebSocket key entropy (fail-closed)".to_string(),
            ));
        }
        let mask_seed = u64::from_le_bytes([
            entropy[0], entropy[1], entropy[2], entropy[3], entropy[4], entropy[5], entropy[6],
            entropy[7],
        ]);
        let ws_key =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &entropy[8..24]);

        let upgrade_req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path, addr, ws_key
        );
        stream.write_all(upgrade_req.as_bytes()).map_err(|e| {
            WebMcpGateError::CdpTransport(format!("WS handshake write failed: {e}"))
        })?;

        let mut raw_buf = Vec::with_capacity(512);
        let mut chunk = [0_u8; 512];
        let header_end = loop {
            if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw_buf.len() > MAX_WS_HANDSHAKE_HEADER_BYTES {
                return Err(WebMcpGateError::CdpTransport(
                    "WS handshake response exceeded 8 KiB".to_string(),
                ));
            }
            let rem = remaining_timeout(deadline, "WS handshake read")?;
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(WebMcpGateError::CdpTransport(
                        "WS handshake read failed: unexpected EOF".to_string(),
                    ));
                }
                Ok(n) => {
                    raw_buf.extend_from_slice(&chunk[..n]);
                    if raw_buf.len() > MAX_WS_HANDSHAKE_HEADER_BYTES + MAX_WS_FRAME_BYTES {
                        return Err(WebMcpGateError::CdpTransport(
                            "WS handshake + pipelined buffer exceeded safety cap".to_string(),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "WS handshake read failed: {e}"
                    )));
                }
            }
        };
        if header_end > MAX_WS_HANDSHAKE_HEADER_BYTES {
            return Err(WebMcpGateError::CdpTransport(
                "WS handshake response exceeded 8 KiB".to_string(),
            ));
        }

        let expected_accept = compute_sec_websocket_accept(&ws_key);
        validate_ws_upgrade_handshake(&raw_buf[..header_end - 4], &expected_accept)?;

        let mut preread_buf = VecDeque::with_capacity(raw_buf.len().saturating_sub(header_end));
        preread_buf.extend(&raw_buf[header_end..]);
        let _ = stream.set_read_timeout(Some(effective_timeout));
        let _ = stream.set_write_timeout(Some(effective_timeout));

        Ok(Self {
            stream,
            preread_buf,
            timeout: effective_timeout,
            next_id: 1,
            frame_nonce: 0,
            mask_seed,
            nav_epoch: 0,
            isolated_world_context_id: None,
            primordial_freeze_installed: false,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            stream_poisoned: false,
            invalidated_tool_tombstones: BTreeSet::new(),
            last_frame_pin: None,
            observed_frame_navigation: false,
            pinned_form_attestations: BTreeMap::new(),
        })
    }

    /// Returns `true` if the underlying WebSocket stream has been poisoned due to mid-frame
    /// timeout, malformed/oversized frame, or protocol desynchronization (`RT2-19`).
    #[must_use]
    pub const fn is_stream_poisoned(&self) -> bool {
        self.stream_poisoned
    }

    /// Latches `stream_poisoned = true`, clears buffered bytes, and closes the TCP socket so no
    /// subsequent CDP command (e.g. `WebMCP.cancelInvocation`) can parse desynchronized bytes
    /// (`RT2-19`).
    pub(super) fn poison_stream(&mut self) {
        self.stream_poisoned = true;
        self.preread_buf.clear();
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Returns the last observed `Page.getFrameTree` root-frame identity pin, if any (`RT2-20`).
    #[must_use]
    pub fn last_frame_tree_pin(&self) -> Option<&FrameTreePin> {
        self.last_frame_pin.as_ref()
    }

    /// Returns all browser-attested declarative `<form>` targets observed on this CDP session (`RT2-21`).
    #[must_use]
    pub fn declarative_form_attestations(
        &self,
    ) -> &BTreeMap<(String, String), DeclarativeFormAttestation> {
        &self.pinned_form_attestations
    }

    /// Records the latest `Page.getFrameTree` root-frame `(id, loaderId, url)` pin, advancing
    /// `self.nav_epoch` and invalidating `isolated_world_context_id` whenever `loaderId` or
    /// `root_frame_id` changes (`RT2-20`).
    pub(super) fn observe_frame_tree_pin(&mut self, tree: &Value) -> Option<FrameTreePin> {
        let frame = tree.get("frame")?;
        let root_frame_id = frame
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let loader_id = frame
            .get("loaderId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let document_url = frame
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if root_frame_id.is_empty() && loader_id.is_empty() {
            return None;
        }
        let pin = FrameTreePin {
            root_frame_id,
            loader_id,
            document_url,
        };
        if let Some(ref prev) = self.last_frame_pin {
            let loader_changed = !prev.loader_id.is_empty()
                && !pin.loader_id.is_empty()
                && prev.loader_id != pin.loader_id;
            let frame_changed = !prev.root_frame_id.is_empty()
                && !pin.root_frame_id.is_empty()
                && prev.root_frame_id != pin.root_frame_id;
            if loader_changed || frame_changed {
                self.nav_epoch = self.nav_epoch.saturating_add(1);
                self.isolated_world_context_id = None;
                self.observed_frame_navigation = true;
            }
        }
        self.last_frame_pin = Some(pin.clone());
        Some(pin)
    }

    /// Total bytes of buffered asynchronous CDP notification payloads currently retained (`RT-35`).
    #[must_use]
    pub const fn buffered_event_bytes(&self) -> usize {
        self.pending_event_bytes
    }

    /// Drains and returns all buffered Chromium `WebMCP` lifecycle notifications
    /// (`WebMCP.toolsRemoved`, `WebMCP.toolsUpdated`, `WebMCP.toolInvoked`) in FIFO order,
    /// retaining non-lifecycle CDP events and updating [`Self::buffered_event_bytes`] (`P1-3`).
    pub fn drain_lifecycle_events(&mut self) -> Vec<WebMcpLifecycleEvent> {
        let mut drained = Vec::new();
        let mut retained = VecDeque::with_capacity(self.pending_events.len());
        let mut retained_bytes: usize = 0;

        while let Some((ev_bytes, ev)) = self.pending_events.pop_front() {
            if let Some(lifecycle) = parse_webmcp_lifecycle_event(&ev) {
                drained.push(lifecycle);
            } else {
                retained_bytes = retained_bytes.saturating_add(ev_bytes);
                retained.push_back((ev_bytes, ev));
            }
        }
        self.pending_events = retained;
        self.pending_event_bytes = retained_bytes;
        drained
    }

    pub(super) fn check_buffered_lifecycle_invalidation(
        &self,
        live_frame_id: &str,
        live_tool_id: &str,
    ) -> Option<String> {
        // RT2-19: Check sticky non-evicting tombstones FIRST so noisy event floods cannot evict
        // `WebMCP.toolsRemoved` / `WebMCP.toolsUpdated` invalidations.
        if self
            .invalidated_tool_tombstones
            .contains(&(Some(live_frame_id.to_string()), live_tool_id.to_string()))
            || self
                .invalidated_tool_tombstones
                .contains(&(None, live_tool_id.to_string()))
        {
            return Some(format!("<lifecycle_tombstone:{live_tool_id}>"));
        }
        for (_, ev) in &self.pending_events {
            match parse_webmcp_lifecycle_event(ev) {
                Some(WebMcpLifecycleEvent::ToolsRemoved { frame_id, tool_ids })
                    if (frame_id.is_none() || frame_id.as_deref() == Some(live_frame_id))
                        && tool_ids.iter().any(|id| id == live_tool_id) =>
                {
                    return Some(format!("<lifecycle_tools_removed:{live_tool_id}>"));
                }
                Some(WebMcpLifecycleEvent::ToolsUpdated { frame_id, tool_ids })
                    if (frame_id.is_none() || frame_id.as_deref() == Some(live_frame_id))
                        && tool_ids.iter().any(|id| id == live_tool_id) =>
                {
                    return Some(format!("<lifecycle_tools_updated:{live_tool_id}>"));
                }
                _ => {}
            }
        }
        None
    }

    pub(super) fn next_frame_mask(&mut self) -> [u8; 4] {
        self.frame_nonce = self.frame_nonce.wrapping_add(1);
        let mut hasher = blake3::Hasher::new_derive_key("webmcp-gate.ws-frame-mask.v2");
        hasher.update(&self.mask_seed.to_le_bytes());
        hasher.update(&self.next_id.to_le_bytes());
        hasher.update(&self.frame_nonce.to_le_bytes());
        let out = hasher.finalize();
        let bytes = out.as_bytes();
        let mut mask = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if mask == [0, 0, 0, 0] {
            mask = [0xa5, 0x5a, 0xc3, 0x3c];
        }
        mask
    }

    pub(super) fn push_pending_event_with_size(
        &mut self,
        raw_byte_len: usize,
        event: Value,
    ) -> Result<(), WebMcpGateError> {
        // RT2-19: Record sticky `(frame_id, tool_id)` invalidation tombstones BEFORE any FIFO
        // event eviction can occur, failing closed if the tombstone set overflows.
        if let Some(
            WebMcpLifecycleEvent::ToolsRemoved { frame_id, tool_ids }
            | WebMcpLifecycleEvent::ToolsUpdated { frame_id, tool_ids },
        ) = parse_webmcp_lifecycle_event(&event)
        {
            for tid in tool_ids {
                let key = (frame_id.clone(), tid);
                if !self.invalidated_tool_tombstones.contains(&key) {
                    if self.invalidated_tool_tombstones.len() >= MAX_INVALIDATED_TOMBSTONES {
                        return Err(WebMcpGateError::CapacityExceeded {
                            container: "LoopbackCdpClient::invalidated_tool_tombstones"
                                .to_string(),
                            limit: MAX_INVALIDATED_TOMBSTONES,
                        });
                    }
                    self.invalidated_tool_tombstones.insert(key);
                }
            }
        }

        // RT2-20: Track authoritative CDP navigation events to advance `nav_epoch` and invalidate
        // isolated worlds on SPA or top-level navigations.
        if let Some(method) = event.get("method").and_then(Value::as_str)
            && matches!(
                method,
                "Page.frameNavigated" | "Page.navigatedWithinDocument"
            )
        {
            self.observed_frame_navigation = true;
            self.nav_epoch = self.nav_epoch.saturating_add(1);
            self.isolated_world_context_id = None;
        }

        let event_bytes = raw_byte_len.max(1);
        if event_bytes > MAX_BUFFERED_CDP_EVENT_BYTES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "LoopbackCdpClient::pending_event_bytes".to_string(),
                limit: MAX_BUFFERED_CDP_EVENT_BYTES,
            });
        }
        while self.pending_events.len() >= MAX_BUFFERED_CDP_EVENTS
            || self.pending_event_bytes.saturating_add(event_bytes) > MAX_BUFFERED_CDP_EVENT_BYTES
        {
            let Some((evicted_len, _)) = self.pending_events.pop_front() else {
                self.pending_event_bytes = 0;
                break;
            };
            self.pending_event_bytes = self.pending_event_bytes.saturating_sub(evicted_len);
        }
        self.pending_event_bytes = self.pending_event_bytes.saturating_add(event_bytes);
        self.pending_events.push_back((event_bytes, event));
        Ok(())
    }

    pub(super) fn handle_ping_frame_until(
        &mut self,
        ping_payload: &[u8],
        deadline: Instant,
    ) -> Result<(), WebMcpGateError> {
        let pong_mask = self.next_frame_mask();
        let pong = encode_client_ws_pong_frame(ping_payload, pong_mask);
        let rem = remaining_timeout(deadline, "WS Pong write")?;
        let _ = self.stream.set_write_timeout(Some(rem));
        let res = self
            .stream
            .write_all(&pong)
            .map_err(|e| WebMcpGateError::CdpTransport(format!("failed writing WS Pong: {e}")));
        let _ = self.stream.set_write_timeout(Some(self.timeout));
        res
    }

    pub(super) fn read_single_ws_frame_until(
        &mut self,
        deadline: Instant,
        max_payload_bytes: usize,
    ) -> Result<RawServerWsFrame, WebMcpGateError> {
        if self.stream_poisoned {
            return Err(WebMcpGateError::CdpTransport(
                "CDP WebSocket stream is poisoned after prior framing/timeout desynchronization (fail-closed)"
                    .to_string(),
            ));
        }

        let mut header = [0_u8; 2];
        if let Err((consumed, err)) = read_exact_stream_until_counting(
            &mut self.stream,
            &mut self.preread_buf,
            &mut header,
            deadline,
            "failed reading WS header",
        ) {
            // RT2-19: If >= 1 byte was consumed before failure/timeout, the socket is mid-frame
            // and desynchronized — latch `stream_poisoned` and close it permanently.
            if consumed > 0 {
                self.poison_stream();
            }
            return Err(err);
        }
        let (fin, opcode, len_code) = match parse_and_validate_ws_frame_header(header) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.poison_stream();
                return Err(err);
            }
        };

        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0_u8; 2];
                if let Err((_, err)) = read_exact_stream_until_counting(
                    &mut self.stream,
                    &mut self.preread_buf,
                    &mut ext,
                    deadline,
                    "failed reading 16-bit WS frame length",
                ) {
                    self.poison_stream();
                    return Err(err);
                }
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                if let Err((_, err)) = read_exact_stream_until_counting(
                    &mut self.stream,
                    &mut self.preread_buf,
                    &mut ext,
                    deadline,
                    "failed reading 64-bit WS frame length",
                ) {
                    self.poison_stream();
                    return Err(err);
                }
                let raw_u64 = u64::from_be_bytes(ext);
                if (raw_u64 & 0x8000_0000_0000_0000) != 0 {
                    self.poison_stream();
                    return Err(WebMcpGateError::CdpTransport(
                        "RFC 6455 §5.2 violation: 64-bit WebSocket payload length MSB must be 0"
                            .to_string(),
                    ));
                }
                match usize::try_from(raw_u64) {
                    Ok(v) => v,
                    Err(_) => {
                        self.poison_stream();
                        return Err(WebMcpGateError::CdpTransport(
                            "frame length overflows usize".to_string(),
                        ));
                    }
                }
            }
            128..=255 => {
                self.poison_stream();
                return Err(WebMcpGateError::CdpTransport(
                    "RFC 6455 §5.2 violation: invalid 7-bit WebSocket payload length".to_string(),
                ));
            }
        };

        // RT2-19: Control frames (opcode >= 0x8) are already strictly bounded <= 125 bytes by
        // `parse_and_validate_ws_frame_header`; apply `max_payload_bytes` to data frames only.
        if opcode < 0x8 && payload_len > max_payload_bytes {
            self.poison_stream();
            return Err(WebMcpGateError::CdpTransport(
                "CDP WebSocket frame/message exceeds 16 MiB safety cap".to_string(),
            ));
        }

        let mut payload = vec![0_u8; payload_len];
        if let Err((_, err)) = read_exact_stream_until_counting(
            &mut self.stream,
            &mut self.preread_buf,
            &mut payload,
            deadline,
            "failed reading WS frame payload",
        ) {
            self.poison_stream();
            return Err(err);
        }

        Ok(RawServerWsFrame {
            fin,
            opcode,
            payload,
        })
    }

    /// Reads one complete server-to-client WebSocket data message under `deadline`, servicing
    /// interleaved `0x9` `Ping` control frames (`0xA` `Pong`), failing immediately on `0x8`
    /// `Close`, and reassembling `FIN == 0` text/binary frames across `0x0` continuation frames up
    /// to `MAX_WS_FRAME_BYTES` (`16 MiB`) and `MAX_WS_FRAGMENTS` (`1,024`, `RT-35`, `RT-46`, `RT2-19`).
    pub(super) fn read_next_ws_message_until(
        &mut self,
        deadline: Instant,
    ) -> Result<(u8, Vec<u8>), WebMcpGateError> {
        if self.stream_poisoned {
            return Err(WebMcpGateError::CdpTransport(
                "CDP WebSocket stream is poisoned after prior framing/timeout desynchronization (fail-closed)"
                    .to_string(),
            ));
        }
        let mut active_fragment: Option<(u8, Vec<u8>, usize)> = None;

        loop {
            let used_bytes = active_fragment.as_ref().map_or(0, |(_, buf, _)| buf.len());
            let remaining_cap = MAX_WS_FRAME_BYTES.checked_sub(used_bytes).ok_or_else(|| {
                self.poison_stream();
                WebMcpGateError::CdpTransport(
                    "reassembled CDP WebSocket message exceeds 16 MiB safety cap".to_string(),
                )
            })?;
            let frame = match self.read_single_ws_frame_until(deadline, remaining_cap) {
                Ok(f) => f,
                Err(err) => {
                    if active_fragment.is_some() {
                        self.poison_stream();
                    }
                    return Err(err);
                }
            };

            match frame.opcode {
                0x8 => {
                    self.poison_stream();
                    return Err(WebMcpGateError::CdpTransport(
                        "CDP WebSocket closed by peer".to_string(),
                    ));
                }
                0x9 => {
                    if let Err(err) = self.handle_ping_frame_until(&frame.payload, deadline) {
                        self.poison_stream();
                        return Err(err);
                    }
                    continue;
                }
                0xA => {
                    continue;
                }
                0x0 => {
                    let Some((initial_opcode, mut acc, frag_count)) = active_fragment.take() else {
                        self.poison_stream();
                        return Err(WebMcpGateError::CdpTransport(
                            "RFC 6455 §5.4 violation: unexpected continuation frame (opcode 0x0) without initial frame"
                                .to_string(),
                        ));
                    };
                    let next_count = frag_count.saturating_add(1);
                    if next_count > MAX_WS_FRAGMENTS {
                        self.poison_stream();
                        return Err(WebMcpGateError::CdpTransport(format!(
                            "CDP WebSocket fragmented message exceeded {MAX_WS_FRAGMENTS} fragment safety cap"
                        )));
                    }
                    acc.extend_from_slice(&frame.payload);
                    if frame.fin {
                        return Ok((initial_opcode, acc));
                    }
                    active_fragment = Some((initial_opcode, acc, next_count));
                }
                0x1 | 0x2 => {
                    if active_fragment.is_some() {
                        self.poison_stream();
                        return Err(WebMcpGateError::CdpTransport(
                            "RFC 6455 §5.4 violation: new data frame received before fragmented message completed"
                                .to_string(),
                        ));
                    }
                    if frame.fin {
                        return Ok((frame.opcode, frame.payload));
                    }
                    active_fragment = Some((frame.opcode, frame.payload, 1));
                }
                other => {
                    self.poison_stream();
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "RFC 6455 §5.2 violation: unsupported WebSocket opcode 0x{other:x}"
                    )));
                }
            }
        }
    }

    /// Sends an arbitrary CDP command (`method`, `params`), rotates per-frame client mask bytes,
    /// responds to `0x9` `Ping` frames with masked `0xA` `Pong` frames, reassembles fragmented
    /// `FIN == 0` responses, buffers asynchronous CDP events under [`MAX_BUFFERED_CDP_EVENT_BYTES`],
    /// enforces a hard wall-clock `Instant` deadline (`RT-35`), and reports structured CDP errors.
    pub fn send_cdp_command(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, WebMcpGateError> {
        self.send_cdp_command_with_timeout(method, params, self.timeout)
    }

    pub(super) fn send_cdp_command_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        command_timeout: Duration,
    ) -> Result<Value, WebMcpGateError> {
        if self.stream_poisoned {
            return Err(WebMcpGateError::CdpTransport(format!(
                "CDP {method} rejected: WebSocket stream is poisoned after prior framing/timeout desynchronization (fail-closed)"
            )));
        }
        let deadline = Instant::now() + command_timeout.max(Duration::from_millis(1));
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let req_bytes =
            serde_json::to_vec(&req).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let mask = self.next_frame_mask();
        let frame = encode_client_ws_text_frame(&req_bytes, mask);
        let write_rem = remaining_timeout(deadline, &format!("CDP {method} write"))?;
        let _ = self.stream.set_write_timeout(Some(write_rem));
        let write_res = self
            .stream
            .write_all(&frame)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()));
        let _ = self.stream.set_write_timeout(Some(self.timeout));
        write_res?;

        let outcome = (|| -> Result<Value, WebMcpGateError> {
            loop {
                let (opcode, payload) = self.read_next_ws_message_until(deadline)?;
                if opcode != 0x1 {
                    continue;
                }

                let payload_len = payload.len();
                let msg: Value =
                    crate::jcs::parse_strict_ijson_slice(&payload, crate::jcs::MAX_JCS_DEPTH)
                        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

                if msg.get("id").and_then(Value::as_u64) != Some(id) {
                    if msg.get("id").is_none() && msg.get("method").is_some() {
                        self.push_pending_event_with_size(payload_len, msg)?;
                    }
                    continue;
                }

                if let Some(err) = msg.get("error") {
                    let code = err.get("code").and_then(Value::as_i64);
                    let raw_err_str = err
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| err.to_string());
                    let safe_err = sanitize_webpage_error_text(&raw_err_str);
                    let formatted = match code {
                        Some(c) => format!("CDP {method} error (code {c}): {safe_err}"),
                        None => format!("CDP {method} error: {safe_err}"),
                    };
                    return Err(WebMcpGateError::CdpTransport(formatted));
                }
                if let Some(exc) = msg.pointer("/result/exceptionDetails") {
                    let summary = format_cdp_exception_details(exc);
                    return Err(WebMcpGateError::CdpTransport(format!(
                        "CDP {method} exception: {summary}"
                    )));
                }

                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        })();

        let _ = self.stream.set_read_timeout(Some(self.timeout));
        outcome
    }

    /// Returns the active monotonic navigation epoch observed on this CDP session (`SOTA-06`).
    #[must_use]
    pub const fn nav_epoch(&self) -> u64 {
        self.nav_epoch
    }

    /// Returns the currently active isolated-world V8 `executionContextId`, if created (`RT-12`).
    #[must_use]
    pub const fn isolated_world_context_id(&self) -> Option<u64> {
        self.isolated_world_context_id
    }

    /// Installs [`PRIMORDIAL_FREEZE_BOOTSTRAP_JS`] into [`WEBMCP_ISOLATED_WORLD_NAME`] via
    /// `Page.addScriptToEvaluateOnNewDocument` so isolated-world primordials are frozen before
    /// document script execution across navigations (`RT-12`, `SOTA-06`).
    pub fn install_primordial_freeze_bootstrap(&mut self) -> Result<String, WebMcpGateError> {
        let res = self.send_cdp_command(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({
                "source": PRIMORDIAL_FREEZE_BOOTSTRAP_JS,
                "worldName": WEBMCP_ISOLATED_WORLD_NAME,
            }),
        )?;
        self.primordial_freeze_installed = true;
        Ok(res
            .get("identifier")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    /// Executes `Runtime.evaluate` with `awaitPromise: true, returnByValue: true` inside an
    /// optional isolated-world `contextId` (`RT-12`, `SOTA-06`) and parses the returned JSON string.
    pub fn evaluate_async_json_in_context(
        &mut self,
        expression: &str,
        context_id: Option<u64>,
    ) -> Result<Value, WebMcpGateError> {
        self.evaluate_async_json_in_context_with_timeout(expression, context_id, self.timeout)
    }

    pub(super) fn evaluate_async_json_in_context_with_timeout(
        &mut self,
        expression: &str,
        context_id: Option<u64>,
        eval_timeout: Duration,
    ) -> Result<Value, WebMcpGateError> {
        let params = match context_id {
            Some(ctx_id) => json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
                "contextId": ctx_id,
            }),
            None => json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
            }),
        };
        let res = self.send_cdp_command_with_timeout("Runtime.evaluate", params, eval_timeout)?;
        let raw_str = res
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "CDP Runtime.evaluate did not return a JSON string value".to_string(),
                )
            })?;
        crate::jcs::parse_strict_ijson(raw_str, crate::jcs::MAX_JCS_DEPTH)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
    }

    /// Executes `Runtime.evaluate` with `awaitPromise: true, returnByValue: true` (automatically
    /// targeting `self.isolated_world_context_id` when an isolated world is active) and parses the
    /// returned JSON string payload.
    pub fn evaluate_async_json(&mut self, expression: &str) -> Result<Value, WebMcpGateError> {
        self.evaluate_async_json_in_context(expression, self.isolated_world_context_id)
    }

    pub(super) fn drain_incoming_events_briefly(&mut self, window: Duration) -> Result<(), WebMcpGateError> {
        let deadline = Instant::now() + window;
        let mut outcome = Ok(());

        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }

            if self.preread_buf.is_empty() {
                let rem = deadline
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1));
                let _ = self.stream.set_read_timeout(Some(rem));
                let mut probe = [0_u8; 4096];
                match self.stream.read(&mut probe) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.preread_buf.extend(&probe[..n]);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        break;
                    }
                    Err(err) => {
                        outcome = Err(WebMcpGateError::CdpTransport(format!(
                            "failed reading CDP event stream: {err}"
                        )));
                        break;
                    }
                }
            }

            // RT2-19: Clamp per-frame deadline to the overall drain deadline so 1-byte trickles
            // cannot extend the drain window by `self.timeout` (5s).
            let frame_deadline = deadline.min(Instant::now() + self.timeout);
            match self.read_next_ws_message_until(frame_deadline) {
                Ok((0x1, payload)) => {
                    let payload_len = payload.len();
                    match crate::jcs::parse_strict_ijson_slice(&payload, crate::jcs::MAX_JCS_DEPTH)
                    {
                        Ok(msg) => {
                            if msg.get("id").is_none()
                                && msg.get("method").is_some()
                                && let Err(cap_err) =
                                    self.push_pending_event_with_size(payload_len, msg)
                            {
                                outcome = Err(cap_err);
                                break;
                            }
                        }
                        Err(e) => {
                            outcome = Err(WebMcpGateError::InvalidJson(e.to_string()));
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    outcome = Err(e);
                    break;
                }
            }
        }

        let _ = self.stream.set_read_timeout(Some(self.timeout));
        outcome
    }

    /// Creates an isolated V8 execution world (`grantUniveralAccess: false`) on `frame_id` so
    /// DOM inspection cannot be hooked by untrusted main-world scripts (`RT-12`, `SOTA-06`).
    pub fn create_isolated_world(&mut self, frame_id: &str) -> Result<u64, WebMcpGateError> {
        if frame_id.trim().is_empty() {
            return Err(WebMcpGateError::InvalidJson(
                "create_isolated_world requires a non-empty frame_id".to_string(),
            ));
        }
        let res = self.send_cdp_command(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": WEBMCP_ISOLATED_WORLD_NAME,
                "grantUniveralAccess": false,
            }),
        )?;
        let ctx_id = res
            .get("executionContextId")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "CDP Page.createIsolatedWorld response missing integer executionContextId"
                        .to_string(),
                )
            })?;
        // RT2-21: Immediately evaluate `PRIMORDIAL_FREEZE_BOOTSTRAP_JS` inside the newly created
        // isolated world so primordials (`Object`, `Array`, `Set.prototype`, timers,
        // `AbortController`) are frozen on already-loaded documents as well as future navigations.
        let _ = self.send_cdp_command(
            "Runtime.evaluate",
            json!({
                "expression": PRIMORDIAL_FREEZE_BOOTSTRAP_JS,
                "contextId": ctx_id,
                "returnByValue": true,
            }),
        )?;
        self.isolated_world_context_id = Some(ctx_id);
        Ok(ctx_id)
    }
}
