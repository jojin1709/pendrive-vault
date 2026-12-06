// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

//! PenVault Browser Native Messaging Host (`pv-host`).
//! Reads 4-byte length-prefixed JSON from stdin, forwards registrable-domain
//! credential requests to the running, unlocked `penvault` desktop app over a
//! local Windows named pipe (`\\.\pipe\PenVaultAutofill`) with a per-session token,
//! and writes 4-byte length-prefixed JSON to stdout.
//!
//! Never opens `vault.pv` or `pendrive.key` itself.

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use vault_core::registrable_domain;
use zeroize::Zeroizing;

const MAX_MSG_LEN: usize = 1024 * 1024;
const PIPE_NAME: &str = r"\\.\pipe\PenVaultAutofill";

#[derive(Deserialize)]
struct NativeRequest {
    action: String,
    #[serde(default)]
    domain: String,
}

#[derive(Serialize)]
struct PipeRequest<'a> {
    token: &'a str,
    domain: &'a str,
}

#[derive(Serialize, Deserialize, Default)]
struct CredEntry {
    title: String,
    username: String,
    password: String,
}

#[derive(Serialize, Deserialize, Default)]
struct NativeResponse {
    ok: bool,
    entries: Vec<CredEntry>,
}

fn token_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("PenVault").join("session.token"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_RUNTIME_DIR")
            .or_else(|| std::env::var_os("TMPDIR"))
            .map(|d| PathBuf::from(d).join("penvault-session.token"))
    }
}

fn read_native_msg<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MSG_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid message length"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_native_msg<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = (payload.len() as u32).to_le_bytes();
    w.write_all(&len)?;
    w.write_all(payload)?;
    w.flush()
}

fn query_pipe(token: &str, domain: &str) -> NativeResponse {
    let Ok(mut pipe) = std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) else {
        return NativeResponse::default();
    };
    let req = PipeRequest { token, domain };
    let Ok(mut line) = serde_json::to_string(&req) else {
        return NativeResponse::default();
    };
    line.push('\n');
    let line = Zeroizing::new(line);
    if pipe.write_all(line.as_bytes()).is_err() || pipe.flush().is_err() {
        return NativeResponse::default();
    }
    let mut reader = BufReader::new(pipe);
    let mut resp_line = Zeroizing::new(String::new());
    if reader.read_line(&mut resp_line).is_err() {
        return NativeResponse::default();
    }
    serde_json::from_str(&resp_line).unwrap_or_default()
}

fn handle_request(raw: &[u8]) -> NativeResponse {
    let Ok(req) = serde_json::from_slice::<NativeRequest>(raw) else {
        return NativeResponse::default();
    };
    if req.action != "get_credentials" {
        return NativeResponse::default();
    }
    // Reject explicit http:// or non-https schemes
    let trimmed = req.domain.trim();
    if trimmed.contains("://") && !trimmed.to_ascii_lowercase().starts_with("https://") {
        return NativeResponse::default();
    }
    let Some(reg_domain) = registrable_domain(trimmed) else {
        return NativeResponse::default();
    };
    let Some(tpath) = token_path() else {
        return NativeResponse::default();
    };
    let Ok(tok_raw) = std::fs::read_to_string(tpath) else {
        return NativeResponse::default();
    };
    let token = Zeroizing::new(tok_raw.trim().to_string());
    if token.is_empty() {
        return NativeResponse::default();
    }
    query_pipe(&token, &reg_domain)
}

fn main() {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    while let Ok(Some(raw)) = read_native_msg(&mut stdin) {
        let resp = handle_request(&raw);
        let json = Zeroizing::new(serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false,\"entries\":[]}".to_vec()));
        if write_native_msg(&mut stdout, &json).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip() {
        let payload = br#"{"action":"get_credentials","domain":"github.com"}"#;
        let mut buf = Vec::new();
        write_native_msg(&mut buf, payload).unwrap();
        assert_eq!(&buf[..4], &(payload.len() as u32).to_le_bytes());
        let mut cursor = io::Cursor::new(buf);
        let decoded = read_native_msg(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert!(read_native_msg(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_http_scheme() {
        let raw = br#"{"action":"get_credentials","domain":"http://github.com"}"#;
        let resp = handle_request(raw);
        assert!(!resp.ok);
        assert!(resp.entries.is_empty());
    }
}
