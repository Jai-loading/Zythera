use sha2::{Digest, Sha384};

pub fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(TABLE[(b >> 4) as usize] as char);
        s.push(TABLE[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if s.len() % 2 != 0 {
        return Err("hex string has odd length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i]).ok_or_else(|| format!("invalid hex char at {i}"))?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| format!("invalid hex char at {}", i + 1))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn sha384_digest(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 48];
    arr.copy_from_slice(&out);
    arr
}

pub fn sha384_fingerprint_hex(der_bytes: &[u8]) -> String {
    hex_encode(sha384_digest(der_bytes))
}

/// Colon-separated uppercase fingerprint for human-friendly display.
pub fn fingerprint_pretty(der_bytes: &[u8]) -> String {
    hex_encode(sha384_digest(der_bytes))
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha384_abc_fips_vector() {
        assert_eq!(
            hex_encode(sha384_digest(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn hex_roundtrip_and_errors() {
        let raw = [0u8, 1, 15, 16, 254, 255];
        let s = hex_encode(raw);
        assert_eq!(s, "00010f10feff");
        assert_eq!(hex_decode(&s).unwrap(), raw);
        assert_eq!(hex_decode("0x0A0b").unwrap(), vec![0x0a, 0x0b]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
