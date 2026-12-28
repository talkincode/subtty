//! Subnetra Wire v1 compatibility exports and Subtty application authentication.

pub use subnetra_rs::wire::*;

use blake2::digest::{consts::U32, Mac};
use blake2::Blake2bMac;

fn blake2b_keyed_256(key: &Key, chunks: &[&[u8]]) -> Key {
    let mut mac =
        <Blake2bMac<U32> as Mac>::new_from_slice(key).expect("32-byte key valid for BLAKE2b");
    for c in chunks {
        mac.update(c);
    }
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_matches_upstream_wire_vectors() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/protocol-vectors.json")).unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for vector in vectors {
            let input = &vector["input"];
            let key = parse_psk_hex(input["psk"].as_str().unwrap()).unwrap();
            let from = input["from_id"].as_u64().unwrap() as u32;
            let to = input["to_id"].as_u64().unwrap() as u32;
            let link = derive_link_key(&key, from, to);
            let expected = parse_psk_hex(vector["output"]["link_key"].as_str().unwrap()).unwrap();
            assert_eq!(link, expected);
        }
    }

    #[test]
    fn sdk_and_legacy_link_types_are_interchangeable() {
        let key = [7; 32];
        let mut sender: subnetra_rs::wire::WireLink =
            WireLink::new(&key, 2, 1, true, MIN_EPOCH_NS).unwrap();
        let mut receiver: WireLink =
            subnetra_rs::wire::WireLink::new(&key, 1, 2, true, MIN_EPOCH_NS).unwrap();
        let packet = sender.encode_keepalive().unwrap();
        assert_eq!(
            receiver.decode_ingress(&packet),
            Some(IngressPacket::Keepalive)
        );
    }
}
