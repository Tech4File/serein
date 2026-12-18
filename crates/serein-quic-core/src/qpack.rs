//! Static-table QPACK field-section codec for HTTP/3 (RFC 9204).
//!
//! Dynamic table capacity is deliberately zero. The decoder rejects dynamic
//! references, invalid Huffman coding and oversized sections rather than trying
//! to recover. This codec authenticates nothing and creates no session.
use crate::qpack_tables::{HUFFMAN, STATIC};
use std::sync::OnceLock;

pub const MAX_ENCODED: usize = 8192;
pub const MAX_DECODED: usize = 8192;
pub const MAX_FIELDS: usize = 32;
const MAX_INT: u64 = (1u64 << 62) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QpackError {
    Truncated,
    TooLarge,
    TooManyFields,
    IntegerOverflow,
    DynamicReference,
    InvalidIndex,
    InvalidHuffman,
    InvalidUtf8,
    InvalidBase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub never_indexed: bool,
}

fn integer(input: &[u8], offset: &mut usize, prefix: u8) -> Result<u64, QpackError> {
    let first = *input.get(*offset).ok_or(QpackError::Truncated)?;
    *offset += 1;
    let mask = ((1u16 << prefix) - 1) as u8;
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let byte = *input.get(*offset).ok_or(QpackError::Truncated)?;
        *offset += 1;
        let part = u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(QpackError::IntegerOverflow)?;
        value = value
            .checked_add(part)
            .filter(|v| *v <= MAX_INT)
            .ok_or(QpackError::IntegerOverflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 56 {
            return Err(QpackError::IntegerOverflow);
        }
    }
}

#[derive(Default)]
struct Node {
    next: [Option<usize>; 2],
    symbol: Option<u16>,
}
fn trie() -> &'static Vec<Node> {
    static TRIE: OnceLock<Vec<Node>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![Node::default()];
        for (symbol, &(code, length)) in HUFFMAN.iter().enumerate() {
            let mut cursor = 0;
            for shift in (0..length).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let next = match nodes[cursor].next[bit] {
                    Some(next) => next,
                    None => {
                        nodes.push(Node::default());
                        let next = nodes.len() - 1;
                        nodes[cursor].next[bit] = Some(next);
                        next
                    }
                };
                cursor = next;
            }
            nodes[cursor].symbol = Some(symbol as u16);
        }
        nodes
    })
}
fn huffman(input: &[u8], budget: usize) -> Result<Vec<u8>, QpackError> {
    let nodes = trie();
    let mut out = Vec::new();
    let mut node = 0;
    let mut trailing_bits = 0u8;
    let mut trailing_value = 0u8;
    for byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            trailing_bits = trailing_bits.saturating_add(1);
            trailing_value = trailing_value.wrapping_shl(1) | bit as u8;
            node = nodes[node].next[bit].ok_or(QpackError::InvalidHuffman)?;
            if let Some(symbol) = nodes[node].symbol {
                if symbol == 256 {
                    return Err(QpackError::InvalidHuffman);
                }
                if out.len() >= budget {
                    return Err(QpackError::TooLarge);
                }
                out.push(symbol as u8);
                node = 0;
                trailing_bits = 0;
                trailing_value = 0;
            }
        }
    }
    // Padding is at most seven one-bits (the prefix of EOS).
    if node != 0 && (trailing_bits > 7 || trailing_value != ((1u16 << trailing_bits) - 1) as u8) {
        return Err(QpackError::InvalidHuffman);
    }
    Ok(out)
}
fn string(
    input: &[u8],
    offset: &mut usize,
    prefix: u8,
    flag: u8,
    budget: usize,
) -> Result<String, QpackError> {
    let first = *input.get(*offset).ok_or(QpackError::Truncated)?;
    let len = usize::try_from(integer(input, offset, prefix)?).map_err(|_| QpackError::TooLarge)?;
    let end = offset.checked_add(len).ok_or(QpackError::TooLarge)?;
    let bytes = input.get(*offset..end).ok_or(QpackError::Truncated)?;
    *offset = end;
    let decoded = if first & flag != 0 {
        huffman(bytes, budget)?
    } else {
        if len > budget {
            return Err(QpackError::TooLarge);
        }
        bytes.to_vec()
    };
    String::from_utf8(decoded).map_err(|_| QpackError::InvalidUtf8)
}

/// Decode a complete, bounded field section with dynamic table capacity zero.
pub fn decode(input: &[u8]) -> Result<Vec<Field>, QpackError> {
    if input.len() > MAX_ENCODED {
        return Err(QpackError::TooLarge);
    }
    let mut cursor = 0;
    if integer(input, &mut cursor, 8)? != 0 {
        return Err(QpackError::DynamicReference);
    }
    let base_byte = *input.get(cursor).ok_or(QpackError::Truncated)?;
    let _base = integer(input, &mut cursor, 7)?;
    if base_byte & 0x80 != 0 {
        return Err(QpackError::InvalidBase);
    }
    let mut fields = Vec::new();
    let mut used = 0usize;
    while cursor < input.len() {
        if fields.len() >= MAX_FIELDS {
            return Err(QpackError::TooManyFields);
        }
        let first = input[cursor];
        let (name, value, never_indexed) = if first & 0x80 != 0 {
            if first & 0x40 == 0 {
                return Err(QpackError::DynamicReference);
            }
            let index = integer(input, &mut cursor, 6)?;
            let &(name, value) = STATIC
                .get(usize::try_from(index).map_err(|_| QpackError::InvalidIndex)?)
                .ok_or(QpackError::InvalidIndex)?;
            (name.to_owned(), value.to_owned(), false)
        } else if first & 0x40 != 0 {
            if first & 0x10 == 0 {
                return Err(QpackError::DynamicReference);
            }
            let index = integer(input, &mut cursor, 4)?;
            let &(name, _) = STATIC
                .get(usize::try_from(index).map_err(|_| QpackError::InvalidIndex)?)
                .ok_or(QpackError::InvalidIndex)?;
            let remaining = MAX_DECODED.saturating_sub(used).saturating_sub(name.len());
            (
                name.to_owned(),
                string(input, &mut cursor, 7, 0x80, remaining)?,
                first & 0x20 != 0,
            )
        } else if first & 0x20 != 0 {
            let name = string(
                input,
                &mut cursor,
                3,
                0x08,
                MAX_DECODED.saturating_sub(used),
            )?;
            let value = string(
                input,
                &mut cursor,
                7,
                0x80,
                MAX_DECODED.saturating_sub(used).saturating_sub(name.len()),
            )?;
            (name, value, first & 0x10 != 0)
        } else {
            return Err(QpackError::DynamicReference);
        };
        used = used
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(QpackError::TooLarge)?;
        if used > MAX_DECODED {
            return Err(QpackError::TooLarge);
        }
        fields.push(Field {
            name,
            value,
            never_indexed,
        });
    }
    Ok(fields)
}

fn write_integer(out: &mut Vec<u8>, prefix: u8, flags: u8, value: u64) {
    let mask = (1u16 << prefix) - 1;
    if value < u64::from(mask) {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask as u8);
    let mut rest = value - u64::from(mask);
    while rest >= 128 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}
/// Encode literal/static field sections without dynamic state or Huffman.
pub fn encode(fields: &[(&str, &str)]) -> Result<Vec<u8>, QpackError> {
    if fields.len() > MAX_FIELDS {
        return Err(QpackError::TooManyFields);
    }
    let mut out = vec![0, 0];
    let mut used = 0usize;
    for &(name, value) in fields {
        used = used
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(QpackError::TooLarge)?;
        if used > MAX_DECODED {
            return Err(QpackError::TooLarge);
        }
        if let Some(i) = STATIC.iter().position(|&(n, v)| n == name && v == value) {
            write_integer(&mut out, 6, 0xc0, i as u64);
        } else if let Some(i) = STATIC.iter().position(|&(n, _)| n == name) {
            write_integer(&mut out, 4, 0x50, i as u64);
            write_integer(&mut out, 7, 0, value.len() as u64);
            out.extend_from_slice(value.as_bytes());
        } else {
            write_integer(&mut out, 3, 0x20, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
            write_integer(&mut out, 7, 0, value.len() as u64);
            out.extend_from_slice(value.as_bytes());
        }
        if out.len() > MAX_ENCODED {
            return Err(QpackError::TooLarge);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn static_table_and_literal_round_trip() {
        for &(n, v) in &STATIC {
            let section = encode(&[(n, v)]).unwrap();
            let result = decode(&section).unwrap();
            assert_eq!((&*result[0].name, &*result[0].value), (n, v));
        }
        let f = [
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            ("origin", "https://example.com"),
        ];
        let decoded = decode(&encode(&f).unwrap()).unwrap();
        assert_eq!(
            decoded
                .iter()
                .map(|f| (f.name.as_str(), f.value.as_str()))
                .collect::<Vec<_>>(),
            f
        );
    }
    #[test]
    fn rfc7541_huffman_authority_and_bad_padding() {
        let bytes = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(huffman(&bytes, 100).unwrap(), b"www.example.com");
        let mut bad = bytes;
        bad[11] = 0xfe;
        assert_eq!(huffman(&bad, 100), Err(QpackError::InvalidHuffman));
        assert_eq!(
            huffman(&[0xff, 0xff, 0xff, 0xff], 100),
            Err(QpackError::InvalidHuffman)
        );
        assert_eq!(huffman(&bytes, 3), Err(QpackError::TooLarge));
        let mut section = vec![0, 0, 0x50, 0x80 | bytes.len() as u8];
        section.extend_from_slice(&bytes);
        let f = decode(&section).unwrap();
        assert_eq!(
            (&*f[0].name, &*f[0].value),
            (":authority", "www.example.com")
        );
    }
    #[test]
    fn refuses_dynamic_invalid_index_and_budgets() {
        assert_eq!(decode(&[1, 0]), Err(QpackError::DynamicReference));
        assert_eq!(decode(&[0, 0, 0x80]), Err(QpackError::DynamicReference));
        assert_eq!(decode(&[0, 0, 0xff, 36]), Err(QpackError::InvalidIndex));
        assert_eq!(decode(&[0, 0, 0x50, 5, b'x']), Err(QpackError::Truncated));
        assert_eq!(decode(&[0; MAX_ENCODED + 1]), Err(QpackError::TooLarge));
        assert_eq!(
            encode(&vec![("x", "y"); MAX_FIELDS + 1]),
            Err(QpackError::TooManyFields)
        );
    }
}
