//! Binary-safe Git `pkt-line` framing protocol (used by `filter-process`).

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};

/// Maximum payload bytes per pkt-line (65520 - 4 length bytes = 65516).
pub const MAX_PKT_DATA: usize = 65516;

#[derive(Debug, PartialEq, Eq)]
pub enum Packet {
    /// `0000` flush packet
    Flush,
    /// `0001` delimiter packet
    Delimiter,
    /// Payload packet
    Data(Vec<u8>),
    /// Clean EOF on stream
    Eof,
}

pub fn read_pkt<R: Read>(r: &mut R) -> Result<Packet> {
    let mut len_hex = [0u8; 4];
    let mut read = 0;
    while read < 4 {
        let n = r.read(&mut len_hex[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(Packet::Eof);
            }
            bail!("unexpected EOF while reading pkt-line length");
        }
        read += n;
    }

    let len_str = std::str::from_utf8(&len_hex).context("non-UTF8 pkt-line length prefix")?;
    let len = usize::from_str_radix(len_str, 16)
        .with_context(|| format!("invalid hex pkt-line length: {len_str:?}"))?;

    match len {
        0 => Ok(Packet::Flush),
        1 => Ok(Packet::Delimiter),
        2..=3 => bail!("invalid pkt-line length: {len}"),
        n if n > MAX_PKT_DATA + 4 => bail!("pkt-line exceeds max length: {n}"),
        n => {
            let mut buf = vec![0u8; n - 4];
            r.read_exact(&mut buf)?;
            Ok(Packet::Data(buf))
        }
    }
}

pub fn write_flush<W: Write>(w: &mut W) -> Result<()> {
    w.write_all(b"0000")?;
    Ok(())
}

pub fn write_pkt_data<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    if data.len() > MAX_PKT_DATA {
        bail!("pkt-line payload too large: {}", data.len());
    }
    let total = data.len() + 4;
    let header = format!("{total:04x}");
    w.write_all(header.as_bytes())?;
    w.write_all(data)?;
    Ok(())
}

pub fn write_pkt_line<W: Write>(w: &mut W, line: &str) -> Result<()> {
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    write_pkt_data(w, &buf)
}

/// Read all payload packets until a `0000` flush packet.
pub fn read_stream<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        match read_pkt(r)? {
            Packet::Flush => return Ok(out),
            Packet::Data(chunk) => out.extend_from_slice(&chunk),
            Packet::Delimiter => bail!("unexpected delimiter packet in data stream"),
            Packet::Eof => bail!("unexpected EOF before flush packet"),
        }
    }
}

/// Write arbitrary bytes as a sequence of `pkt-line` chunks terminated by a `0000` flush packet.
pub fn write_stream<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    for chunk in data.chunks(MAX_PKT_DATA) {
        write_pkt_data(w, chunk)?;
    }
    write_flush(w)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn pktline_roundtrip_empty_small_and_large() {
        for payload in [
            vec![],
            b"hello world\n".to_vec(),
            vec![0x5A; MAX_PKT_DATA * 2 + 7],
        ] {
            let mut wire = Vec::new();
            write_stream(&mut wire, &payload).unwrap();
            let mut cursor = Cursor::new(wire);
            let decoded = read_stream(&mut cursor).unwrap();
            assert_eq!(decoded, payload);
        }
    }
}
