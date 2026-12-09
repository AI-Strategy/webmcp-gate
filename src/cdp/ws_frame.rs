use std::io::Read;

use crate::error::WebMcpGateError;

use super::{MAX_WS_FRAGMENTS, MAX_WS_FRAME_BYTES, RFC6455_WEBSOCKET_ACCEPT_GUID};

/// Encodes a masked client-to-server RFC 6455 frame with `FIN = 1` and the given `opcode`.
#[must_use]
pub fn encode_client_ws_frame(opcode: u8, payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(len + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask_key);
    for (idx, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask_key[idx % 4]);
    }
    frame
}

/// Encodes a masked client-to-server RFC 6455 text frame (FIN=1, opcode=0x1).
#[must_use]
pub fn encode_client_ws_text_frame(payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    encode_client_ws_frame(0x1, payload, mask_key)
}

/// Encodes a masked client-to-server RFC 6455 `Pong` control frame (FIN=1, opcode=0xA).
#[must_use]
pub fn encode_client_ws_pong_frame(payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let bounded = if payload.len() > 125 {
        &payload[..125]
    } else {
        payload
    };
    encode_client_ws_frame(0xA, bounded, mask_key)
}

/// Pure-Rust RFC 3174 SHA-1 digest used strictly for RFC 6455 §4.2.2 `Sec-WebSocket-Accept`
/// handshake verification (`RT-46`).
#[must_use]
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = (data.len() + 1) % 64;
    let pad_zeros = if rem <= 56 { 56 - rem } else { 120 - rem };
    let mut padded = Vec::with_capacity(data.len() + 1 + pad_zeros + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(data.len() + 1 + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes the RFC 6455 §4.2.2 `Sec-WebSocket-Accept` Base64 token for `sec_websocket_key` (`RT-46`).
#[must_use]
pub fn compute_sec_websocket_accept(sec_websocket_key: &str) -> String {
    let trimmed = sec_websocket_key.trim();
    let mut preimage = Vec::with_capacity(trimmed.len() + RFC6455_WEBSOCKET_ACCEPT_GUID.len());
    preimage.extend_from_slice(trimmed.as_bytes());
    preimage.extend_from_slice(RFC6455_WEBSOCKET_ACCEPT_GUID.as_bytes());
    let digest = sha1_digest(&preimage);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest)
}

pub(super) fn constant_time_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(super) fn validate_ws_upgrade_handshake(
    raw_headers_without_final_crlfcrlf: &[u8],
    expected_accept: &str,
) -> Result<(), WebMcpGateError> {
    let header_text = std::str::from_utf8(raw_headers_without_final_crlfcrlf).map_err(|_| {
        WebMcpGateError::CdpTransport(
            "WS handshake response contained non-UTF-8 header bytes".to_string(),
        )
    })?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if status_line != "HTTP/1.1 101" && !status_line.starts_with("HTTP/1.1 101 ") {
        return Err(WebMcpGateError::CdpTransport(format!(
            "CDP WebSocket upgrade rejected: {status_line}"
        )));
    }

    let mut has_upgrade_websocket = false;
    let mut has_connection_upgrade = false;
    let mut accept_values: Vec<&str> = Vec::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(WebMcpGateError::CdpTransport(format!(
                "malformed HTTP header in CDP WebSocket upgrade: '{line}'"
            )));
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                has_upgrade_websocket = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_values.push(val);
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") && !val.is_empty() {
            return Err(WebMcpGateError::CdpTransport(format!(
                "RFC 6455 §4.1 violation: unrequested Sec-WebSocket-Extensions '{val}' rejected"
            )));
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") && !val.is_empty() {
            return Err(WebMcpGateError::CdpTransport(format!(
                "RFC 6455 §4.1 violation: unrequested Sec-WebSocket-Protocol '{val}' rejected"
            )));
        }
    }

    if !has_upgrade_websocket {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: missing 'Upgrade: websocket' response header".to_string(),
        ));
    }
    if !has_connection_upgrade {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: missing 'Connection: Upgrade' response header".to_string(),
        ));
    }
    if accept_values.len() != 1 {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: response must contain exactly one 'Sec-WebSocket-Accept' header"
                .to_string(),
        ));
    }
    if !constant_time_eq_bytes(accept_values[0].as_bytes(), expected_accept.as_bytes()) {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §4.1 violation: Sec-WebSocket-Accept digest mismatch".to_string(),
        ));
    }

    Ok(())
}

#[derive(Debug)]
pub(super) struct RawServerWsFrame {
    pub(super) fin: bool,
    pub(super) opcode: u8,
    pub(super) payload: Vec<u8>,
}

pub(super) fn parse_and_validate_ws_frame_header(
    header: [u8; 2],
) -> Result<(bool, u8, u8), WebMcpGateError> {
    let fin = (header[0] & 0x80) != 0;
    let rsv = header[0] & 0x70;
    if rsv != 0 {
        return Err(WebMcpGateError::CdpTransport(format!(
            "RFC 6455 §5.2 violation: non-zero RSV bits (0x{rsv:02x}) without negotiated extension"
        )));
    }
    let opcode = header[0] & 0x0f;
    if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(WebMcpGateError::CdpTransport(format!(
            "RFC 6455 §5.2 violation: unsupported or reserved WebSocket opcode 0x{opcode:x}"
        )));
    }
    let masked = (header[1] & 0x80) != 0;
    if masked {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §5.1 violation: server-to-client WebSocket frame must not be masked"
                .to_string(),
        ));
    }
    let len_code = header[1] & 0x7f;
    if opcode >= 0x8 {
        if !fin {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.5 violation: WebSocket control frames must not be fragmented (FIN=0)"
                    .to_string(),
            ));
        }
        if len_code > 125 {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.5 violation: WebSocket control frame payload exceeds 125 bytes"
                    .to_string(),
            ));
        }
    }
    Ok((fin, opcode, len_code))
}

pub(super) fn read_single_server_ws_frame<R: Read>(
    reader: &mut R,
    max_payload_bytes: usize,
) -> Result<RawServerWsFrame, WebMcpGateError> {
    let mut header = [0u8; 2];
    reader
        .read_exact(&mut header)
        .map_err(|e| WebMcpGateError::CdpTransport(format!("failed reading WS header: {e}")))?;
    let (fin, opcode, len_code) = parse_and_validate_ws_frame_header(header)?;

    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
            let raw_u64 = u64::from_be_bytes(ext);
            if (raw_u64 & 0x8000_0000_0000_0000) != 0 {
                return Err(WebMcpGateError::CdpTransport(
                    "RFC 6455 §5.2 violation: 64-bit WebSocket payload length MSB must be 0"
                        .to_string(),
                ));
            }
            usize::try_from(raw_u64).map_err(|_| {
                WebMcpGateError::CdpTransport("frame length overflows usize".to_string())
            })?
        }
        128..=255 => {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.2 violation: invalid 7-bit WebSocket payload length".to_string(),
            ));
        }
    };

    // RT2-19: Control frames (opcode >= 0x8) are already strictly bounded to <= 125 bytes in
    // `parse_and_validate_ws_frame_header` and must not be rejected by data `remaining_cap`.
    if opcode < 0x8 && payload_len > max_payload_bytes {
        return Err(WebMcpGateError::CdpTransport(
            "CDP WebSocket frame/message exceeds 16 MiB safety cap".to_string(),
        ));
    }

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;

    Ok(RawServerWsFrame {
        fin,
        opcode,
        payload,
    })
}

/// Reads one complete server-to-client RFC 6455 WebSocket message (reassembling `FIN == 0` text or
/// binary frames across `opcode == 0x0` continuation frames up to `MAX_WS_FRAME_BYTES` = `16 MiB`,
/// and rejecting `RSV != 0`, server-masked frames, fragmented control frames, or unexpected
/// continuations, `RT-46`).
pub fn read_server_ws_frame<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>), WebMcpGateError> {
    let first = read_single_server_ws_frame(reader, MAX_WS_FRAME_BYTES)?;
    if first.opcode == 0x0 {
        return Err(WebMcpGateError::CdpTransport(
            "RFC 6455 §5.4 violation: unexpected continuation frame (opcode 0x0) without initial frame"
                .to_string(),
        ));
    }
    if first.fin {
        return Ok((first.opcode, first.payload));
    }

    let initial_opcode = first.opcode;
    let mut assembled = first.payload;
    let mut fragment_count: usize = 1;
    loop {
        let remaining_cap = MAX_WS_FRAME_BYTES
            .checked_sub(assembled.len())
            .ok_or_else(|| {
                WebMcpGateError::CdpTransport(
                    "reassembled CDP WebSocket message exceeds 16 MiB safety cap".to_string(),
                )
            })?;
        let next = read_single_server_ws_frame(reader, remaining_cap)?;
        if next.opcode >= 0x8 {
            if next.opcode == 0x8 {
                return Ok((0x8, next.payload));
            }
            continue;
        }
        if next.opcode != 0x0 {
            return Err(WebMcpGateError::CdpTransport(
                "RFC 6455 §5.4 violation: new data frame received before fragmented message completed"
                    .to_string(),
            ));
        }
        fragment_count = fragment_count.saturating_add(1);
        if fragment_count > MAX_WS_FRAGMENTS {
            return Err(WebMcpGateError::CdpTransport(format!(
                "CDP WebSocket fragmented message exceeded {MAX_WS_FRAGMENTS} fragment safety cap"
            )));
        }
        assembled.extend_from_slice(&next.payload);
        if next.fin {
            return Ok((initial_opcode, assembled));
        }
    }
}
