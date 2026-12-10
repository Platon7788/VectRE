//! Argument grammar and admission shared by the GUI and CLI.

use super::{MAX_ARGUMENTS, MAX_BUFFER_BYTES, Refusal};

const BUFFER_LIMIT_ERROR: &str = "argument buffer exceeds 64 KiB";

/// A scalar word, copied input buffer or zero-initialized output buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Argument {
    Word(u64),
    Buffer(Vec<u8>),
    Out(usize),
}

pub(super) fn validate(arguments: &[Argument]) -> Result<(), Refusal> {
    if arguments.len() > MAX_ARGUMENTS {
        return Err(Refusal::TooManyArguments);
    }
    let bytes = arguments.iter().fold(0usize, |total, arg| {
        let len = match arg {
            Argument::Word(_) => 0,
            Argument::Buffer(bytes) => bytes.len(),
            Argument::Out(len) => *len,
        };
        total.saturating_add(len)
    });
    if bytes > MAX_BUFFER_BYTES {
        return Err(Refusal::BufferLimit);
    }
    Ok(())
}

/// Parse one explicit argument without file or shell indirection.
/// Errors never include the supplied bytes or text.
pub fn parse_argument(value: &str) -> Result<Argument, &'static str> {
    if let Some(hex) = value.strip_prefix("hex:") {
        if hex.len() / 2 > MAX_BUFFER_BYTES {
            return Err(BUFFER_LIMIT_ERROR);
        }
        if !hex.len().is_multiple_of(2) {
            return Err("hex: expects pairs of hexadecimal digits");
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        for pair in hex.as_bytes().as_chunks::<2>().0 {
            let high = hex_digit(pair[0]).ok_or("hex: expects hexadecimal digits")?;
            let low = hex_digit(pair[1]).ok_or("hex: expects hexadecimal digits")?;
            bytes.push(high << 4 | low);
        }
        return Ok(Argument::Buffer(bytes));
    }
    if let Some(text) = value.strip_prefix("text:") {
        if text.len() >= MAX_BUFFER_BYTES {
            return Err(BUFFER_LIMIT_ERROR);
        }
        let mut bytes = Vec::with_capacity(text.len() + 1);
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
        return Ok(Argument::Buffer(bytes));
    }
    if let Some(text) = value.strip_prefix("utf16:") {
        let units = text.encode_utf16().count();
        if units >= MAX_BUFFER_BYTES / 2 {
            return Err(BUFFER_LIMIT_ERROR);
        }
        let mut bytes = Vec::with_capacity((units + 1) * 2);
        for unit in text.encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        return Ok(Argument::Buffer(bytes));
    }
    if let Some(size) = value.strip_prefix("out:") {
        let size = parse_word(size).ok_or("out: expects an unsigned byte count")?;
        if size > MAX_BUFFER_BYTES as u64 {
            return Err(BUFFER_LIMIT_ERROR);
        }
        return Ok(Argument::Out(size as usize));
    }
    parse_word(value)
        .map(Argument::Word)
        .ok_or("expected an unsigned decimal or 0x number, hex:, text:, utf16:, or out:")
}

/// The argument as [`parse_argument`] reads it back: a number as `0x…`, a
/// buffer as `hex:…`, an output buffer as `out:…`.
pub fn format_argument(argument: &Argument) -> String {
    match argument {
        Argument::Word(value) => format!("{value:#x}"),
        Argument::Buffer(bytes) => {
            let mut text = String::with_capacity(4 + bytes.len() * 2);
            text.push_str("hex:");
            for byte in bytes {
                text.push_str(&format!("{byte:02x}"));
            }
            text
        }
        Argument::Out(size) => format!("out:{size:#x}"),
    }
}

fn parse_word(word: &str) -> Option<u64> {
    if let Some(hex) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        if hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return u64::from_str_radix(hex, 16).ok();
        }
    } else if word.bytes().all(|byte| byte.is_ascii_digit()) {
        return word.parse().ok();
    }
    None
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_formatted_argument_reads_back_the_same() {
        for argument in [
            Argument::Word(0),
            Argument::Word(u64::MAX),
            Argument::Buffer(vec![0, 0xab, 0x10]),
            Argument::Buffer(Vec::new()),
            Argument::Out(0x1000),
        ] {
            assert_eq!(parse_argument(&format_argument(&argument)), Ok(argument));
        }
    }

    #[test]
    fn per_argument_and_total_byte_caps_include_terminators() {
        assert_eq!(parse_argument("out:65536"), Ok(Argument::Out(MAX_BUFFER_BYTES)));
        assert!(parse_argument("out:65537").is_err());
        assert!(parse_argument(&format!("text:{}", "a".repeat(MAX_BUFFER_BYTES))).is_err());
        assert!(parse_argument(&format!("utf16:{}", "a".repeat(MAX_BUFFER_BYTES / 2))).is_err());
        assert!(parse_argument(&format!("hex:{}00", "00".repeat(MAX_BUFFER_BYTES))).is_err());
        assert!(validate(&[Argument::Out(MAX_BUFFER_BYTES)]).is_ok());
        assert!(
            validate(&[Argument::Out(MAX_BUFFER_BYTES), parse_argument("text:").unwrap()]).is_err()
        );
        assert!(validate(&vec![Argument::Word(0); MAX_ARGUMENTS]).is_ok());
        assert!(validate(&vec![Argument::Word(0); MAX_ARGUMENTS + 1]).is_err());
    }
}
