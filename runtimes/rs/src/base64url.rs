//! Base64url without padding (RFC 4648 §5), for delegation tokens (RFC 0010).
//!
//! Decoding is strict: padding, characters outside the URL-safe alphabet, an
//! impossible length and non-zero trailing bits are all refused, so each byte
//! string has exactly one encoding.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = chunk.iter().enumerate().fold(0u32, |value, (index, byte)| {
            value | (u32::from(*byte) << (16 - 8 * index))
        });
        for index in 0..=chunk.len() {
            output.push(ALPHABET[((value >> (18 - 6 * index)) & 63) as usize] as char);
        }
    }
    output
}

fn sextet(character: u8) -> Option<u32> {
    ALPHABET
        .iter()
        .position(|candidate| *candidate == character)
        .map(|index| index as u32)
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut value = 0u32;
        for (index, character) in chunk.iter().enumerate() {
            value |= sextet(*character)? << (18 - 6 * index);
        }
        let produced = chunk.len() - 1;
        let unused = value & ((1u32 << (24 - 8 * produced)) - 1);
        if unused != 0 {
            return None;
        }
        for index in 0..produced {
            output.push((value >> (16 - 8 * index)) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    /// RFC 4648 §10, without padding, plus the two URL-safe characters.
    #[test]
    fn matches_rfc_4648() {
        let cases: [(&[u8], &str); 8] = [
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ];
        for (bytes, text) in cases {
            assert_eq!(encode(bytes), text);
            assert_eq!(decode(text).as_deref(), Some(bytes));
        }
    }

    #[test]
    fn decoding_is_strict() {
        for bad in ["Zg==", "Z", "Zh", "Zm9", "Zm+v", "Zm/v", "Zm9v YQ", "Zm9vÿ"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn round_trips_every_length() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        for length in 0..bytes.len() {
            assert_eq!(
                decode(&encode(&bytes[..length])).as_deref(),
                Some(&bytes[..length])
            );
        }
    }
}
