//! Long-running Git `filter-process` server (protocol v2) for high-throughput clean/smudge.

use crate::pktline::{self, Packet};
use anyhow::{bail, Result};
use secret_git_core::{decrypt_blob, encrypt_blob, is_encrypted, KeyRing};
use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Read, Write};

pub fn run_filter_process<R: Read, W: Write>(
    reader: R,
    writer: W,
    keyring: &KeyRing,
) -> Result<()> {
    let mut r = BufReader::new(reader);
    let mut w = BufWriter::new(writer);

    // 1. Handshake
    let mut saw_client = false;
    let mut saw_v2 = false;
    loop {
        match pktline::read_pkt(&mut r)? {
            Packet::Flush => break,
            Packet::Data(line) => {
                let s = String::from_utf8_lossy(&line);
                let trimmed = s.trim_end_matches('\n');
                if trimmed == "git-filter-client" {
                    saw_client = true;
                } else if trimmed == "version=2" {
                    saw_v2 = true;
                }
            }
            Packet::Eof => return Ok(()),
            Packet::Delimiter => bail!("unexpected delimiter during handshake"),
        }
    }
    if !saw_client || !saw_v2 {
        bail!("unsupported git filter-process handshake");
    }

    pktline::write_pkt_line(&mut w, "git-filter-server")?;
    pktline::write_pkt_line(&mut w, "version=2")?;
    pktline::write_flush(&mut w)?;
    w.flush()?;

    // 2. Capabilities negotiation
    let mut client_caps = Vec::new();
    loop {
        match pktline::read_pkt(&mut r)? {
            Packet::Flush => break,
            Packet::Data(line) => {
                let s = String::from_utf8_lossy(&line);
                if let Some(cap) = s.trim_end_matches('\n').strip_prefix("capability=") {
                    client_caps.push(cap.to_string());
                }
            }
            Packet::Eof => return Ok(()),
            Packet::Delimiter => bail!("unexpected delimiter during capability negotiation"),
        }
    }

    for cap in ["clean", "smudge"] {
        if client_caps.iter().any(|c| c == cap) {
            pktline::write_pkt_line(&mut w, &format!("capability={cap}"))?;
        }
    }
    pktline::write_flush(&mut w)?;
    w.flush()?;

    // 3. Request loop
    loop {
        let mut headers = HashMap::new();
        loop {
            match pktline::read_pkt(&mut r)? {
                Packet::Eof => return Ok(()),
                Packet::Flush => break,
                Packet::Data(line) => {
                    let s = String::from_utf8_lossy(&line);
                    if let Some((k, v)) = s.trim_end_matches('\n').split_once('=') {
                        headers.insert(k.to_string(), v.to_string());
                    }
                }
                Packet::Delimiter => bail!("unexpected delimiter in request headers"),
            }
        }

        let Some(command) = headers.get("command").map(String::as_str) else {
            return Ok(());
        };

        let payload = pktline::read_stream(&mut r)?;

        let transformed = match command {
            "clean" => {
                // Idempotent: if already encrypted, pass through as-is.
                if is_encrypted(&payload) {
                    Ok(payload)
                } else {
                    keyring
                        .active_key()
                        .and_then(|key| encrypt_blob(key, &payload))
                }
            }
            "smudge" => {
                // Pass-through for unencrypted blobs (e.g., pre-encryption commits).
                if is_encrypted(&payload) {
                    decrypt_blob(keyring, &payload)
                } else {
                    Ok(payload)
                }
            }
            other => {
                pktline::write_pkt_line(&mut w, "status=error")?;
                pktline::write_flush(&mut w)?;
                w.flush()?;
                bail!("unsupported filter command: {other}");
            }
        };

        match transformed {
            Ok(out) => {
                pktline::write_pkt_line(&mut w, "status=success")?;
                pktline::write_flush(&mut w)?;
                pktline::write_stream(&mut w, &out)?;
                pktline::write_flush(&mut w)?; // trailing empty metadata list
                w.flush()?;
            }
            Err(_) => {
                pktline::write_pkt_line(&mut w, "status=error")?;
                pktline::write_flush(&mut w)?;
                w.flush()?;
            }
        }
    }
}
