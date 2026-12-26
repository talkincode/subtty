//! Subnetra Wire Protocol v1 codec (normative conformance to `subnetra/docs/PROTOCOL.md`).
//!
//! - ChaCha20-Poly1305 (IETF 96-bit nonce)
//! - Native keyed BLAKE2b-256 KDF (NOT HMAC)
//! - Per-link directional keys, forward-only boot epoch, 64-entry sliding anti-replay window
//! - Optional XOR header obfuscation (on by default) and one-way NAT keepalive

use blake2::digest::{consts::U32, Mac};
use blake2::Blake2bMac;
use chacha20poly1305::aead::{AeadInPlace, KeyInit as AeadKeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use std::time::{SystemTime, UNIX_EPOCH};

pub const WIRE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 20;
pub const TAG_LEN: usize = 16;
pub const MAX_PLAINTEXT: usize = 1452;
pub const MAX_WIRE: usize = HEADER_LEN + MAX_PLAINTEXT + TAG_LEN;
pub const FLAG_KEEPALIVE: u8 = 0x01;
pub const MIN_EPOCH_NS: u64 = 1_704_067_200_000_000_000; // 2024-01-01T00:00:00Z

const LINK_LABEL: &[u8] = b"subnetra-v1-link";
const SESSION_LABEL: &[u8] = b"subnetra-v1-session";
const OBFS_LABEL: &[u8] = b"subnetra-v1-obfs";

pub type Key = [u8; 32];

fn blake2b_keyed_256(key: &Key, chunks: &[&[u8]]) -> Key {
    let mut mac = <Blake2bMac<U32> as Mac>::new_from_slice(key).expect("32-byte key valid for BLAKE2b");
    for c in chunks {
        mac.update(c);
    }
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// Derive directional link key: `BLAKE2b-256(psk, "subnetra-v1-link" || u32_be(from_id) || u32_be(to_id))`
pub fn derive_link_key(psk: &Key, from_id: u32, to_id: u32) -> Key {
    blake2b_keyed_256(
        psk,
        &[LINK_LABEL, &from_id.to_be_bytes(), &to_id.to_be_bytes()],
    )
}

/// Derive session key: `BLAKE2b-256(link_key, "subnetra-v1-session" || u64_be(epoch))`
pub fn derive_session_key(link_key: &Key, epoch: u64) -> Key {
    blake2b_keyed_256(link_key, &[SESSION_LABEL, &epoch.to_be_bytes()])
}

/// Derive 20-byte header XOR obfuscation pad: `BLAKE2b-256(link_key, "subnetra-v1-obfs" || tag)[0..20]`
pub fn header_mask(link_key: &Key, tag: &[u8; TAG_LEN]) -> [u8; HEADER_LEN] {
    let full = blake2b_keyed_256(link_key, &[OBFS_LABEL, tag]);
    let mut pad = [0u8; HEADER_LEN];
    pad.copy_from_slice(&full[..HEADER_LEN]);
    pad
}

/// Non-secret 8-hex-char fingerprint of a PSK for debug banners (never prints raw PSK).
pub fn psk_fingerprint(psk: &Key) -> String {
    let digest = blake2b_keyed_256(psk, &[b"subtty-psk-fp"]);
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

/// Derive default application-layer auth key from PSK when no explicit `--token` is given.
pub fn derive_default_auth_key(psk: &Key) -> Key {
    blake2b_keyed_256(psk, &[b"subtty-default-auth-v1"])
}

/// Derive application-layer auth key from a user-provided token string.
pub fn derive_token_auth_key(token: &str) -> Key {
    let domain_key: Key = *b"subtty-token-kdf-domain-key-v1!!";
    blake2b_keyed_256(&domain_key, &[token.as_bytes()])
}

/// Decode a 64-hex-char string into a 32-byte key.
pub fn parse_psk_hex(hex_str: &str) -> Result<Key, String> {
    let s = hex_str.trim();
    if s.len() != 64 {
        return Err(format!("PSK must be 64 hex characters (got {})", s.len()));
    }
    let mut key = [0u8; 32];
    for i in 0..32 {
        let byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("PSK contains invalid hex at byte offset {}", i))?;
        key[i] = byte;
    }
    if key == [0u8; 32] {
        return Err("PSK must not be all zeros".to_string());
    }
    Ok(key)
}

/// Sample a valid boot epoch in nanoseconds since UNIX_EPOCH (fail-closed if clock < 2024-01-01).
pub fn current_boot_epoch() -> Result<u64, String> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before UNIX_EPOCH".to_string())?;
    let ns = dur.as_nanos() as u64;
    if ns < MIN_EPOCH_NS {
        return Err(format!(
            "system clock ({ns} ns) is before 2024-01-01; refusing to start (fail-closed)"
        ));
    }
    Ok(ns)
}

fn make_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&seq.to_le_bytes());
    n
}

/// 64-entry sliding anti-replay window matching Subnetra §6.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn reset(&mut self) {
        self.highest = 0;
        self.bitmap = 0;
    }

    pub fn check_and_update(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= 64 {
                return false;
            }
            let bit = 1u64 << diff;
            if (self.bitmap & bit) != 0 {
                return false;
            }
            self.bitmap |= bit;
            true
        }
    }
}

/// Decoded ingress outcome.
#[derive(Debug, PartialEq, Eq)]
pub enum IngressPacket {
    Data(Vec<u8>),
    Keepalive,
}

/// Decoded ingress classification for allocation-reusing decode paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressKind {
    Data,
    Keepalive,
}

/// Stateful Wire v1 spoke link session (spoke <-> hub).
pub struct WireLink {
    pub local_id: u16,
    pub hub_id: u16,
    pub obfuscate: bool,
    tx_link_key: Key,
    rx_link_key: Key,
    tx_epoch: u64,
    tx_session_key: Key,
    tx_seq: u64,
    rx_epoch: u64,
    rx_session_key: Key,
    rx_window: ReplayWindow,
}

impl WireLink {
    pub fn new(
        psk: &Key,
        local_id: u16,
        hub_id: u16,
        obfuscate: bool,
        boot_epoch: u64,
    ) -> Result<Self, String> {
        if local_id == 0 || hub_id == 0 {
            return Err("local_id and hub_id must be non-zero u16".to_string());
        }
        if boot_epoch < MIN_EPOCH_NS {
            return Err("boot_epoch must be >= 2024-01-01".to_string());
        }
        let tx_link_key = derive_link_key(psk, local_id as u32, hub_id as u32);
        let rx_link_key = derive_link_key(psk, hub_id as u32, local_id as u32);
        let tx_session_key = derive_session_key(&tx_link_key, boot_epoch);
        Ok(Self {
            local_id,
            hub_id,
            obfuscate,
            tx_link_key,
            rx_link_key,
            tx_epoch: boot_epoch,
            tx_session_key,
            tx_seq: 0,
            rx_epoch: 0,
            rx_session_key: [0u8; 32],
            rx_window: ReplayWindow::default(),
        })
    }

    pub fn tx_epoch(&self) -> u64 {
        self.tx_epoch
    }

    pub fn rx_epoch(&self) -> u64 {
        self.rx_epoch
    }

    /// Encode an inner IPv4 packet into a Wire v1 UDP datagram, reusing `out`'s buffer.
    pub fn encode_data_into(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(format!(
                "plaintext {} exceeds MAX_PLAINTEXT {}",
                plaintext.len(),
                MAX_PLAINTEXT
            ));
        }
        self.encode_framed_into(0, plaintext, out)
    }

    /// Encode an inner IPv4 packet into a Wire v1 UDP datagram.
    pub fn encode_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
        self.encode_data_into(plaintext, &mut out)?;
        Ok(out)
    }

    /// Encode a one-way 36-byte NAT keepalive datagram.
    pub fn encode_keepalive(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(HEADER_LEN + TAG_LEN);
        self.encode_framed_into(FLAG_KEEPALIVE, &[], &mut out)?;
        Ok(out)
    }

    fn encode_framed_into(
        &mut self,
        flags: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| "tx sequence counter exhausted".to_string())?;
        encode_datagram_raw_into(
            &self.tx_link_key,
            &self.tx_session_key,
            self.local_id,
            self.tx_epoch,
            self.tx_seq,
            flags,
            plaintext,
            self.obfuscate,
            out,
        );
        Ok(())
    }

    /// Authenticate and decrypt an incoming UDP datagram from the hub, reusing `out`'s buffer.
    /// On `Some(IngressKind::Data)`, `out` holds the decrypted plaintext.
    /// On `Some(IngressKind::Keepalive)` or `None`, `out` is cleared.
    pub fn decode_ingress_into(
        &mut self,
        datagram: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<IngressKind> {
        out.clear();
        if datagram.len() < HEADER_LEN + TAG_LEN || datagram.len() > MAX_WIRE {
            return None;
        }
        let mut header = [0u8; HEADER_LEN];
        header.copy_from_slice(&datagram[..HEADER_LEN]);

        let tag_start = datagram.len() - TAG_LEN;
        let mut tag_bytes = [0u8; TAG_LEN];
        tag_bytes.copy_from_slice(&datagram[tag_start..]);

        if self.obfuscate {
            let pad = header_mask(&self.rx_link_key, &tag_bytes);
            for (dst, mask) in header.iter_mut().zip(pad.iter()) {
                *dst ^= *mask;
            }
        }

        let version = header[0];
        let flags = header[1];
        let key_id = u16::from_le_bytes([header[2], header[3]]);
        let epoch = u64::from_le_bytes(header[4..12].try_into().ok()?);
        let seq = u64::from_le_bytes(header[12..20].try_into().ok()?);

        // §5 step 1 & 2: identity & header validation
        if key_id != self.hub_id {
            return None;
        }
        if version != WIRE_VERSION {
            return None;
        }
        if (flags & !FLAG_KEEPALIVE) != 0 {
            return None;
        }
        let is_keepalive = (flags & FLAG_KEEPALIVE) != 0;
        if is_keepalive && datagram.len() != HEADER_LEN + TAG_LEN {
            return None;
        }
        if epoch == 0 {
            return None;
        }

        // §5 step 3: forward-only epoch check
        if epoch < self.rx_epoch {
            return None;
        }
        let candidate_skey = if epoch == self.rx_epoch && self.rx_epoch != 0 {
            self.rx_session_key
        } else {
            derive_session_key(&self.rx_link_key, epoch)
        };

        // §5 step 4: AEAD decrypt & authenticate BEFORE mutating any state
        let body_len = tag_start - HEADER_LEN;
        if body_len > 0 {
            out.reserve(body_len);
            out.extend_from_slice(&datagram[HEADER_LEN..tag_start]);
        }
        let cipher = ChaCha20Poly1305::new((&candidate_skey).into());
        let nonce_bytes = make_nonce(seq);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = Tag::from_slice(&tag_bytes);
        if cipher
            .decrypt_in_place_detached(nonce, b"", out, tag)
            .is_err()
        {
            out.clear();
            return None;
        }

        // §5 step 5: commit newer epoch
        if epoch > self.rx_epoch {
            self.rx_epoch = epoch;
            self.rx_session_key = candidate_skey;
            self.rx_window.reset();
        }

        // §5 step 6: anti-replay
        if !self.rx_window.check_and_update(seq) {
            out.clear();
            return None;
        }

        // §5 step 6a: keepalive short-circuit
        if is_keepalive {
            out.clear();
            Some(IngressKind::Keepalive)
        } else {
            Some(IngressKind::Data)
        }
    }

    /// Authenticate and decrypt an incoming UDP datagram from the hub.
    /// Returns `None` (silent drop) on any invalid/forged/replayed/stale packet.
    pub fn decode_ingress(&mut self, datagram: &[u8]) -> Option<IngressPacket> {
        let mut body = Vec::new();
        match self.decode_ingress_into(datagram, &mut body)? {
            IngressKind::Keepalive => Some(IngressPacket::Keepalive),
            IngressKind::Data => Some(IngressPacket::Data(body)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn encode_datagram_raw_into(
    link_key: &Key,
    session_key: &Key,
    key_id: u16,
    epoch: u64,
    seq: u64,
    flags: u8,
    plaintext: &[u8],
    obfuscate: bool,
    out: &mut Vec<u8>,
) {
    let total_len = HEADER_LEN + plaintext.len() + TAG_LEN;
    out.clear();
    out.reserve(total_len);
    out.push(WIRE_VERSION);
    out.push(flags);
    out.extend_from_slice(&key_id.to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(plaintext);

    let cipher = ChaCha20Poly1305::new(session_key.into());
    let nonce_bytes = make_nonce(seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let body_end = HEADER_LEN + plaintext.len();
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut out[HEADER_LEN..body_end])
        .expect("ChaCha20-Poly1305 seal cannot fail");

    out.extend_from_slice(tag.as_slice());

    if obfuscate {
        let mut tag_arr = [0u8; TAG_LEN];
        tag_arr.copy_from_slice(tag.as_slice());
        let pad = header_mask(link_key, &tag_arr);
        for (dst, mask) in out[..HEADER_LEN].iter_mut().zip(pad.iter()) {
            *dst ^= *mask;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn encode_datagram_raw(
    link_key: &Key,
    session_key: &Key,
    key_id: u16,
    epoch: u64,
    seq: u64,
    flags: u8,
    plaintext: &[u8],
    obfuscate: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    encode_datagram_raw_into(
        link_key,
        session_key,
        key_id,
        epoch,
        seq,
        flags,
        plaintext,
        obfuscate,
        &mut out,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    fn hex_decode(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            s.push_str(&format!("{:02x}", byte));
        }
        s
    }

    #[derive(Deserialize)]
    struct VectorFile {
        vectors: Vec<SenderVector>,
        receiver_cases: Vec<ReceiverCase>,
        obfuscated_vectors: Vec<ObfuscatedVector>,
    }

    #[derive(Deserialize)]
    struct SenderVector {
        name: String,
        input: SenderInput,
        output: SenderOutput,
    }

    #[derive(Deserialize)]
    struct SenderInput {
        psk: String,
        from_id: u16,
        to_id: u16,
        epoch: u64,
        seq: u64,
        plaintext: String,
    }

    #[derive(Deserialize)]
    struct SenderOutput {
        link_key: String,
        session_key: String,
        datagram: String,
    }

    #[derive(Deserialize)]
    struct ReceiverCase {
        name: String,
        link: ReceiverLink,
        init_epoch: u64,
        steps: Vec<ReceiverStep>,
    }

    #[derive(Deserialize)]
    struct ReceiverLink {
        psk: String,
        from_id: u16,
        to_id: u16,
    }

    #[derive(Deserialize)]
    struct ReceiverStep {
        note: String,
        datagram: String,
        expect: String,
        plaintext: Option<String>,
        epoch_after: u64,
    }

    #[derive(Deserialize)]
    struct ObfuscatedVector {
        name: String,
        datagram: String,
    }

    #[test]
    fn subnetra_v1_kat_conformance() {
        let json = include_str!("../tests/protocol-vectors.json");
        let vf: VectorFile = serde_json::from_str(json).expect("valid protocol-vectors.json");

        // 1. Sender vectors (unobfuscated) + obfuscated vectors
        for (v, obfs) in vf.vectors.iter().zip(vf.obfuscated_vectors.iter()) {
            assert_eq!(v.name, obfs.name);
            let psk = parse_psk_hex(&v.input.psk).unwrap();
            let lk = derive_link_key(&psk, v.input.from_id as u32, v.input.to_id as u32);
            assert_eq!(hex_encode(&lk), v.output.link_key, "link_key {}", v.name);

            let sk = derive_session_key(&lk, v.input.epoch);
            assert_eq!(hex_encode(&sk), v.output.session_key, "session_key {}", v.name);

            let pt = hex_decode(&v.input.plaintext);
            let dg = encode_datagram_raw(
                &lk,
                &sk,
                v.input.from_id,
                v.input.epoch,
                v.input.seq,
                0,
                &pt,
                false,
            );
            assert_eq!(hex_encode(&dg), v.output.datagram, "datagram {}", v.name);

            let dg_obfs = encode_datagram_raw(
                &lk,
                &sk,
                v.input.from_id,
                v.input.epoch,
                v.input.seq,
                0,
                &pt,
                true,
            );
            assert_eq!(hex_encode(&dg_obfs), obfs.datagram, "obfuscated {}", v.name);

            // Round-trip decode with obfuscation enabled
            let mut rx = WireLink::new(&psk, v.input.to_id, v.input.from_id, true, MIN_EPOCH_NS).unwrap();
            let decoded = rx.decode_ingress(&dg_obfs).expect("decode obfs");
            assert_eq!(decoded, IngressPacket::Data(pt));
        }

        // 2. Receiver cases (replay, epoch ordering, tampering, keepalive)
        for rc in &vf.receiver_cases {
            let psk = parse_psk_hex(&rc.link.psk).unwrap();
            let mut link = WireLink::new(
                &psk,
                rc.link.to_id,
                rc.link.from_id,
                false,
                MIN_EPOCH_NS,
            )
            .unwrap();
            if rc.init_epoch != 0 {
                link.rx_epoch = rc.init_epoch;
                link.rx_session_key = derive_session_key(&link.rx_link_key, rc.init_epoch);
            }
            for step in &rc.steps {
                let raw = hex_decode(&step.datagram);
                let got = link.decode_ingress(&raw);
                match step.expect.as_str() {
                    "accept" => {
                        let expected_pt = hex_decode(step.plaintext.as_deref().unwrap_or(""));
                        match got {
                            Some(IngressPacket::Data(pt)) => {
                                assert_eq!(pt, expected_pt, "{}: {}", rc.name, step.note)
                            }
                            Some(IngressPacket::Keepalive) => {
                                assert!(expected_pt.is_empty(), "{}: {}", rc.name, step.note)
                            }
                            None => panic!("expected accept for {}: {}", rc.name, step.note),
                        }
                    }
                    "drop" => {
                        assert!(got.is_none(), "expected drop for {}: {}", rc.name, step.note);
                    }
                    other => panic!("unknown expect {other}"),
                }
                assert_eq!(
                    link.rx_epoch(),
                    step.epoch_after,
                    "epoch_after for {}: {}",
                    rc.name,
                    step.note
                );
            }
        }
    }

    #[test]
    fn encode_and_decode_into_reuse_buffers() {
        let psk = [0x42u8; 32];
        let mut tx = WireLink::new(&psk, 10, 1, true, MIN_EPOCH_NS).unwrap();
        let mut rx = WireLink::new(&psk, 1, 10, true, MIN_EPOCH_NS).unwrap();

        let mut dg_buf = Vec::with_capacity(MAX_WIRE);
        let dg_ptr = dg_buf.as_ptr();
        let mut pt_buf = Vec::with_capacity(MAX_PLAINTEXT);
        let pt_ptr = pt_buf.as_ptr();

        for i in 0u8..8 {
            let payload = vec![i.wrapping_mul(17); 256 + (i as usize) * 32];
            tx.encode_data_into(&payload, &mut dg_buf).unwrap();
            assert_eq!(dg_buf.as_ptr(), dg_ptr, "tx scratch buffer should not reallocate");
            let kind = rx.decode_ingress_into(&dg_buf, &mut pt_buf);
            assert_eq!(kind, Some(IngressKind::Data));
            assert_eq!(pt_buf, payload);
            assert_eq!(pt_buf.as_ptr(), pt_ptr, "rx scratch buffer should not reallocate");
        }

        // Replaying the last datagram must fail and clear `pt_buf`
        assert_eq!(rx.decode_ingress_into(&dg_buf, &mut pt_buf), None);
        assert!(pt_buf.is_empty());

        // Keepalive must return Keepalive with empty `pt_buf`
        let ka = tx.encode_keepalive().unwrap();
        pt_buf.extend_from_slice(b"stale");
        assert_eq!(rx.decode_ingress_into(&ka, &mut pt_buf), Some(IngressKind::Keepalive));
        assert!(pt_buf.is_empty());
    }
}
