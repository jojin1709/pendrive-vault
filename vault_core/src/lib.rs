// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

//! PenVault core: offline encrypted vault.
//!
//! File layout (header is authenticated as AEAD associated data):
//!   magic "PVLT" | ver u8 | flags u8 | m_kib u32 | t u32 | p u32 | salt[16] | nonce[24] | ciphertext
//! Key = HKDF-SHA256( Argon2id(master password, salt) || keyfile bytes ).
//! Cipher = XChaCha20-Poly1305. No networking code anywhere in this crate.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{fmt, fs, io, path::Path, time::{SystemTime, UNIX_EPOCH}};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"PVLT";
const VERSION: u8 = 1;
const FLAG_KEYFILE: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 1 + 12 + 16 + 24;
pub const KEYFILE_LEN: usize = 32;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Format(&'static str),
    /// Wrong master password, wrong/missing key file, or tampered file.
    Auth,
    Json(serde_json::Error),
    NoSuchEntry,
    Kdf,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Format(m) => write!(f, "bad vault file: {m}"),
            Error::Auth => write!(f, "unlock failed: wrong password, wrong/missing pendrive key, or file tampered"),
            Error::Json(e) => write!(f, "data error: {e}"),
            Error::NoSuchEntry => write!(f, "no such entry"),
            Error::Kdf => write!(f, "key derivation failed"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error { fn from(e: io::Error) -> Self { Error::Io(e) } }
impl From<serde_json::Error> for Error { fn from(e: serde_json::Error) -> Self { Error::Json(e) } }
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug)]
pub struct KdfParams { pub m_kib: u32, pub t: u32, pub p: u32 }
impl Default for KdfParams {
    fn default() -> Self { KdfParams { m_kib: 64 * 1024, t: 3, p: 1 } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EntryKind {
    #[default]
    Login,
    Card,
    SecureNote,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Entry {
    pub id: u64,
    #[serde(default)]
    pub kind: EntryKind,
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    /// Base32 TOTP secret (optional)
    pub totp: String,
    pub notes: String,
    #[serde(default)]
    pub card_holder: String,
    #[serde(default)]
    pub card_number: String,
    #[serde(default)]
    pub card_expiry: String,
    #[serde(default)]
    pub card_cvv: String,
    pub favorite: bool,
    pub created: u64,
    pub modified: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Vault {
    pub next_id: u64,
    pub entries: Vec<Entry>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        for e in self.entries.iter_mut() {
            e.password.zeroize();
            e.totp.zeroize();
            e.notes.zeroize();
            e.card_number.zeroize();
            e.card_cvv.zeroize();
        }
    }
}

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

impl Vault {
    pub fn add(&mut self, mut e: Entry) -> u64 {
        self.next_id += 1;
        e.id = self.next_id;
        e.created = now();
        e.modified = e.created;
        let id = e.id;
        self.entries.push(e);
        id
    }
    pub fn get(&self, id: u64) -> Option<&Entry> { self.entries.iter().find(|e| e.id == id) }
    pub fn update(&mut self, id: u64, f: impl FnOnce(&mut Entry)) -> Result<()> {
        let e = self.entries.iter_mut().find(|e| e.id == id).ok_or(Error::NoSuchEntry)?;
        f(e);
        e.modified = now();
        Ok(())
    }
    pub fn remove(&mut self, id: u64) -> Result<()> {
        let n = self.entries.len();
        self.entries.retain(|e| e.id != id);
        if self.entries.len() == n { Err(Error::NoSuchEntry) } else { Ok(()) }
    }
    /// Case-insensitive match on title / url / username; favorites first.
    pub fn search(&self, q: &str) -> Vec<&Entry> {
        let q = q.to_lowercase();
        let mut v: Vec<&Entry> = self.entries.iter().filter(|e| {
            q.is_empty()
                || e.title.to_lowercase().contains(&q)
                || e.url.to_lowercase().contains(&q)
                || e.username.to_lowercase().contains(&q)
        }).collect();
        v.sort_by(|a, b| b.favorite.cmp(&a.favorite).then(a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        v
    }
}

/// An unlocked vault. Holds the derived key in memory (locked via VirtualLock on Windows, zeroized on drop).
pub struct Unlocked {
    pub vault: Vault,
    key: Box<[u8; 32]>,
    salt: [u8; 16],
    params: KdfParams,
    uses_keyfile: bool,
}

#[cfg(windows)]
mod win_mem {
    use std::ffi::c_void;
    unsafe extern "system" {
        fn VirtualLock(lpAddress: *const c_void, dwSize: usize) -> i32;
        fn VirtualUnlock(lpAddress: *const c_void, dwSize: usize) -> i32;
    }
    pub fn lock(ptr: *const u8, len: usize) {
        unsafe { let _ = VirtualLock(ptr as *const c_void, len); }
    }
    pub fn unlock(ptr: *const u8, len: usize) {
        unsafe { let _ = VirtualUnlock(ptr as *const c_void, len); }
    }
}

#[cfg(not(windows))]
mod win_mem {
    pub fn lock(_ptr: *const u8, _len: usize) {}
    pub fn unlock(_ptr: *const u8, _len: usize) {}
}

impl Drop for Unlocked {
    fn drop(&mut self) {
        self.key.zeroize();
        win_mem::unlock(self.key.as_ptr(), self.key.len());
    }
}

fn lock_key_box(k: Zeroizing<[u8; 32]>) -> Box<[u8; 32]> {
    let b = Box::new(*k);
    win_mem::lock(b.as_ptr(), b.len());
    b
}

fn derive_key(password: &[u8], keyfile: Option<&[u8]>, salt: &[u8; 16], p: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| Error::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password, salt, &mut *stretched).map_err(|_| Error::Kdf)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + KEYFILE_LEN));
    ikm.extend_from_slice(&*stretched);
    if let Some(k) = keyfile { ikm.extend_from_slice(k); }
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"penvault-v1-vault-key", &mut *key).map_err(|_| Error::Kdf)?;
    Ok(key)
}

pub fn generate_keyfile() -> [u8; KEYFILE_LEN] {
    let mut k = [0u8; KEYFILE_LEN];
    OsRng.fill_bytes(&mut k);
    k
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("pv.tmp");
    {
        use io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Unlocked {
    /// Create a brand-new empty vault file and return it unlocked.
    pub fn create(path: &Path, password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<Unlocked> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = lock_key_box(derive_key(password.as_bytes(), keyfile, &salt, params)?);
        let u = Unlocked { vault: Vault::default(), key, salt, params, uses_keyfile: keyfile.is_some() };
        u.save(path)?;
        Ok(u)
    }

    pub fn open(path: &Path, password: &str, keyfile: Option<&[u8]>) -> Result<Unlocked> {
        let data = fs::read(path)?;
        Self::open_bytes(&data, password, keyfile)
    }

    pub fn open_bytes(data: &[u8], password: &str, keyfile: Option<&[u8]>) -> Result<Unlocked> {
        if data.len() < HEADER_LEN + 16 { return Err(Error::Format("file too short")); }
        if &data[0..4] != MAGIC { return Err(Error::Format("not a PenVault file")); }
        if data[4] != VERSION { return Err(Error::Format("unsupported version")); }
        let flags = data[5];
        let rd = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let params = KdfParams { m_kib: rd(6), t: rd(10), p: rd(14) };
        // refuse absurd parameters from a tampered header (DoS guard)
        if params.m_kib > 1024 * 1024 || params.t > 64 || params.p > 16 { return Err(Error::Format("bad KDF params")); }
        let uses_keyfile = flags & FLAG_KEYFILE != 0;
        if uses_keyfile && keyfile.is_none() { return Err(Error::Auth); }
        let salt: [u8; 16] = data[18..34].try_into().unwrap();
        let nonce = XNonce::from_slice(&data[34..58]);
        let key = lock_key_box(derive_key(password.as_bytes(), if uses_keyfile { keyfile } else { None }, &salt, params)?);
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let pt = cipher
            .decrypt(nonce, Payload { msg: &data[HEADER_LEN..], aad: &data[..HEADER_LEN] })
            .map_err(|_| Error::Auth)?;
        let pt = Zeroizing::new(pt);
        let vault: Vault = serde_json::from_slice(&pt)?;
        Ok(Unlocked { vault, key, salt, params, uses_keyfile })
    }

    /// Re-encrypt with a fresh nonce and atomically replace the file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let mut hdr = Vec::with_capacity(HEADER_LEN);
        hdr.extend_from_slice(MAGIC);
        hdr.push(VERSION);
        hdr.push(if self.uses_keyfile { FLAG_KEYFILE } else { 0 });
        hdr.extend_from_slice(&self.params.m_kib.to_le_bytes());
        hdr.extend_from_slice(&self.params.t.to_le_bytes());
        hdr.extend_from_slice(&self.params.p.to_le_bytes());
        hdr.extend_from_slice(&self.salt);
        hdr.extend_from_slice(&nonce);
        let pt = Zeroizing::new(serde_json::to_vec(&self.vault)?);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &pt, aad: &hdr })
            .map_err(|_| Error::Kdf)?;
        hdr.extend_from_slice(&ct);
        write_atomic(path, &hdr)
    }

    /// Change master password (new salt, new key). Keyfile may be rotated too.
    pub fn change_password(&mut self, new_password: &str, keyfile: Option<&[u8]>) -> Result<()> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let new_key = derive_key(new_password.as_bytes(), keyfile, &salt, self.params)?;
        self.key.zeroize();
        *self.key = *new_key;
        self.salt = salt;
        self.uses_keyfile = keyfile.is_some();
        Ok(())
    }
    pub fn uses_keyfile(&self) -> bool { self.uses_keyfile }
}

// ---------------------------------------------------------------- generator

pub fn generate_password(len: usize, symbols: bool) -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+?";
    let len = len.clamp(8, 128);
    let mut sets: Vec<&[u8]> = vec![LOWER, UPPER, DIGIT];
    if symbols { sets.push(SYM); }
    let all: Vec<u8> = sets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut rng = OsRng;
    loop {
        let pw: Vec<u8> = (0..len).map(|_| all[rng.gen_range(0..all.len())]).collect();
        if sets.iter().all(|s| pw.iter().any(|c| s.contains(c))) {
            return String::from_utf8(pw).unwrap();
        }
    }
}

/// Rough strength label from estimated entropy.
pub fn strength(pw: &str) -> &'static str {
    match strength_bits(pw) { 0..=39 => "Weak", 40..=59 => "Fair", 60..=79 => "Good", _ => "Strong" }
}

/// Strength percentage (0..=100) for UI progress bars.
pub fn strength_score(pw: &str) -> u8 {
    let bits = strength_bits(pw);
    ((bits.min(100)) as u8).max(if pw.is_empty() { 0 } else { 15 })
}

fn strength_bits(pw: &str) -> u32 {
    let mut pool = 0f64;
    if pw.chars().any(|c| c.is_ascii_lowercase()) { pool += 26.0; }
    if pw.chars().any(|c| c.is_ascii_uppercase()) { pool += 26.0; }
    if pw.chars().any(|c| c.is_ascii_digit()) { pool += 10.0; }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) { pool += 20.0; }
    if pool > 0.0 { (pw.chars().count() as f64 * pool.log2()) as u32 } else { 0 }
}

// -------------------------------------------------------------------- TOTP

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut nbits = 0;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            'A'..='Z' => c.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    Some(out)
}

/// RFC 6238 TOTP (SHA-1, 6 digits, 30 s). Returns (code, seconds left).
pub fn totp_now(secret_b32: &str) -> Option<(String, u64)> { totp_at(secret_b32, now()) }
pub fn totp_at(secret_b32: &str, unix: u64) -> Option<(String, u64)> {
    use hmac::{Hmac, Mac};
    let key = base32_decode(secret_b32)?;
    if key.is_empty() { return None; }
    let counter = (unix / 30).to_be_bytes();
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).ok()?;
    mac.update(&counter);
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = ((h[o] as u32 & 0x7f) << 24) | ((h[o + 1] as u32) << 16) | ((h[o + 2] as u32) << 8) | h[o + 3] as u32;
    Some((format!("{:06}", bin % 1_000_000), 30 - unix % 30))
}

// ---------------------------------------------------------------- CSV import

/// Parse RFC-4180 CSV into rows of fields.
fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') { chars.next(); }
                    row.push(std::mem::take(&mut field));
                    if !row.iter().all(|s| s.is_empty()) { rows.push(std::mem::take(&mut row)); }
                    else { row.clear(); }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !row.iter().all(|s| s.is_empty()) { rows.push(std::mem::take(&mut row)); }
                    else { row.clear(); }
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !row.iter().all(|s| s.is_empty()) { rows.push(row); }
    }
    rows
}

/// Import entries from Chrome (`name,url,username,password[,note]`) or
/// Bitwarden (`...,type,name,notes,...,login_uri,login_username,login_password,login_totp`) CSV.
pub fn import_csv(csv: &str) -> Result<Vec<Entry>> {
    let csv = csv.strip_prefix('\u{feff}').unwrap_or(csv);
    let rows = parse_csv_rows(csv);
    if rows.is_empty() { return Err(Error::Format("empty CSV")); }
    let hdr: Vec<String> = rows[0].iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    let col = |name: &str| hdr.iter().position(|h| h == name);

    let mut out = Vec::new();
    if col("login_username").is_some() || col("login_password").is_some() {
        // Bitwarden format
        let i_type = col("type");
        let i_fav = col("favorite");
        let i_name = col("name");
        let i_notes = col("notes");
        let i_uri = col("login_uri");
        let i_user = col("login_username");
        let i_pass = col("login_password");
        let i_totp = col("login_totp");
        for r in &rows[1..] {
            let get = |idx: Option<usize>| idx.and_then(|i| r.get(i)).cloned().unwrap_or_default();
            if let Some(t) = i_type.and_then(|i| r.get(i)) {
                if !t.is_empty() && !t.eq_ignore_ascii_case("login") { continue; }
            }
            let title = get(i_name);
            let url = get(i_uri);
            let username = get(i_user);
            let password = get(i_pass);
            let totp: String = get(i_totp).chars().filter(|c| !c.is_whitespace()).collect();
            let notes = get(i_notes);
            let favorite = get(i_fav) == "1" || get(i_fav).eq_ignore_ascii_case("true");
            if title.is_empty() && url.is_empty() && username.is_empty() && password.is_empty() { continue; }
            out.push(Entry {
                title: if title.is_empty() { url.clone() } else { title },
                url, username, password, totp, notes, favorite, ..Default::default()
            });
        }
    } else if col("url").is_some() && col("username").is_some() && col("password").is_some() {
        // Chrome / Edge / standard password CSV
        let i_name = col("name");
        let i_url = col("url");
        let i_user = col("username");
        let i_pass = col("password");
        let i_note = col("note").or_else(|| col("notes"));
        for r in &rows[1..] {
            let get = |idx: Option<usize>| idx.and_then(|i| r.get(i)).cloned().unwrap_or_default();
            let title = get(i_name);
            let url = get(i_url);
            let username = get(i_user);
            let password = get(i_pass);
            let notes = get(i_note);
            if title.is_empty() && url.is_empty() && username.is_empty() && password.is_empty() { continue; }
            out.push(Entry {
                title: if title.is_empty() { url.clone() } else { title },
                url, username, password, notes, ..Default::default()
            });
        }
    } else {
        return Err(Error::Format("unrecognized CSV header (expected Chrome or Bitwarden format)"));
    }
    Ok(out)
}

/// Best-effort secure delete: overwrite file with zeros, sync, then unlink.
pub fn secure_delete(path: &Path) -> io::Result<()> {
    use io::{Seek, SeekFrom, Write};
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0 {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let _ = f.seek(SeekFrom::Start(0));
                let zeros = vec![0u8; len.min(65536)];
                let mut rem = len;
                while rem > 0 {
                    let n = rem.min(zeros.len());
                    if f.write_all(&zeros[..n]).is_err() { break; }
                    rem -= n;
                }
                let _ = f.sync_all();
            }
        }
    }
    fs::remove_file(path)
}

/// Verify a file has a valid PenVault header magic and version.
pub fn is_valid_vault_file(path: &Path) -> bool {
    let Ok(data) = fs::read(path) else { return false };
    data.len() >= HEADER_LEN + 16 && &data[0..4] == MAGIC && data[4] == VERSION
}

// ------------------------------------------------------------ domain matching

/// Extract the registrable domain (eTLD+1) from a URL or hostname using the Public Suffix List.
pub fn registrable_domain(input: &str) -> Option<String> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() { return None; }
    let after_scheme = match s.split_once("://") {
        Some((scheme, rest)) => {
            if scheme != "https" && scheme != "http" { return None; }
            rest
        }
        None => s.as_str(),
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        return None; // IPv6 literal has no registrable domain
    } else {
        host_port.split(':').next()?
    }.trim_end_matches('.');
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let dom = psl::domain_str(host)?;
    Some(dom.to_string())
}

/// Exact registrable-domain match (so paypa1.com never matches paypal.com).
pub fn domains_match(entry_url: &str, request_domain: &str) -> bool {
    match (registrable_domain(entry_url), registrable_domain(request_domain)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    const FAST: KdfParams = KdfParams { m_kib: 256, t: 1, p: 1 };
    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("pv_test_{}_{}", std::process::id(), name))
    }

    #[test]
    fn roundtrip() {
        let p = tmp("rt");
        let kf = generate_keyfile();
        let mut u = Unlocked::create(&p, "hunter2", Some(&kf), FAST).unwrap();
        u.vault.add(Entry { title: "GitHub".into(), username: "jojin".into(), password: "s3cret".into(), ..Default::default() });
        u.save(&p).unwrap();
        let u2 = Unlocked::open(&p, "hunter2", Some(&kf)).unwrap();
        assert_eq!(u2.vault.entries.len(), 1);
        assert_eq!(u2.vault.entries[0].password, "s3cret");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn wrong_password_and_wrong_keyfile_fail() {
        let p = tmp("bad");
        let kf = generate_keyfile();
        Unlocked::create(&p, "right", Some(&kf), FAST).unwrap();
        assert!(matches!(Unlocked::open(&p, "wrong", Some(&kf)), Err(Error::Auth)));
        assert!(matches!(Unlocked::open(&p, "right", Some(&generate_keyfile())), Err(Error::Auth)));
        assert!(matches!(Unlocked::open(&p, "right", None), Err(Error::Auth)));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn tamper_detected() {
        let p = tmp("tamper");
        Unlocked::create(&p, "pw", None, FAST).unwrap();
        let mut d = fs::read(&p).unwrap();
        let last = d.len() - 1;
        d[last] ^= 1;
        fs::write(&p, &d).unwrap();
        assert!(matches!(Unlocked::open(&p, "pw", None), Err(Error::Auth)));
        d[last] ^= 1;
        d[10] ^= 1; // header tamper (KDF param)
        fs::write(&p, &d).unwrap();
        assert!(Unlocked::open(&p, "pw", None).is_err());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn nonce_changes_each_save() {
        let p = tmp("nonce");
        let u = Unlocked::create(&p, "pw", None, FAST).unwrap();
        let a = fs::read(&p).unwrap();
        u.save(&p).unwrap();
        let b = fs::read(&p).unwrap();
        assert_ne!(a[34..58], b[34..58]);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn change_password_works() {
        let p = tmp("chg");
        let mut u = Unlocked::create(&p, "old", None, FAST).unwrap();
        u.change_password("new", None).unwrap();
        u.save(&p).unwrap();
        assert!(Unlocked::open(&p, "old", None).is_err());
        assert!(Unlocked::open(&p, "new", None).is_ok());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn generator_has_all_classes() {
        for _ in 0..50 {
            let pw = generate_password(20, true);
            assert_eq!(pw.len(), 20);
            assert!(pw.chars().any(|c| c.is_ascii_digit()));
            assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn totp_rfc6238_vector() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
        assert_eq!(totp_at(secret, 59).unwrap().0, "287082");
        assert_eq!(totp_at(secret, 1111111109).unwrap().0, "081804");
    }

    #[test]
    fn import_chrome_csv() {
        let csv = "name,url,username,password,note\nGitHub,https://github.com,alice,\"p@ss,word\"\"1\",my note\n";
        let entries = import_csv(csv).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "GitHub");
        assert_eq!(entries[0].url, "https://github.com");
        assert_eq!(entries[0].username, "alice");
        assert_eq!(entries[0].password, "p@ss,word\"1");
        assert_eq!(entries[0].notes, "my note");
    }

    #[test]
    fn import_bitwarden_csv() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   Work,1,login,GitLab,\"line1\nline2\",,0,https://gitlab.com,bob,s3cr3t,JBSW Y3DP\n\
                   Personal,0,note,SecretNote,hello,,,,,,\n";
        let entries = import_csv(csv).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].favorite);
        assert_eq!(entries[0].title, "GitLab");
        assert_eq!(entries[0].notes, "line1\nline2");
        assert_eq!(entries[0].totp, "JBSWY3DP");
    }

    #[test]
    fn domain_matching_exact_registrable() {
        assert_eq!(registrable_domain("https://gist.github.com/login").as_deref(), Some("github.com"));
        assert_eq!(registrable_domain("https://login.live.co.uk:8443/a").as_deref(), Some("live.co.uk"));
        assert!(domains_match("https://gist.github.com", "github.com"));
        assert!(!domains_match("https://paypa1.com", "paypal.com"));
        assert!(!domains_match("https://evil-github.com", "github.com"));
        assert!(!domains_match("https://127.0.0.1/login", "127.0.0.1"));
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(32))]
            #[test]
            fn roundtrip_arbitrary_entry(
                pw in "[ -~]{1,32}",
                title in ".*",
                url in ".*",
                username in ".*",
                password in ".*",
                totp in ".*",
                notes in ".*",
                favorite in any::<bool>(),
                use_kf in any::<bool>(),
            ) {
                let p = tmp("prop_rt");
                let kf = if use_kf { Some(generate_keyfile()) } else { None };
                let mut u = Unlocked::create(&p, &pw, kf.as_ref().map(|k| k.as_slice()), FAST).unwrap();
                u.vault.add(Entry {
                    title: title.clone(), url: url.clone(), username: username.clone(),
                    password: password.clone(), totp: totp.clone(), notes: notes.clone(),
                    favorite, ..Default::default()
                });
                u.save(&p).unwrap();
                let u2 = Unlocked::open(&p, &pw, kf.as_ref().map(|k| k.as_slice())).unwrap();
                prop_assert_eq!(u2.vault.entries.len(), 1);
                let e = &u2.vault.entries[0];
                prop_assert_eq!(&e.title, &title);
                prop_assert_eq!(&e.url, &url);
                prop_assert_eq!(&e.username, &username);
                prop_assert_eq!(&e.password, &password);
                prop_assert_eq!(&e.totp, &totp);
                prop_assert_eq!(&e.notes, &notes);
                prop_assert_eq!(e.favorite, favorite);
                let _ = fs::remove_file(&p);
            }

            #[test]
            fn open_bytes_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
                let _ = Unlocked::open_bytes(&data, "pw", None);
                let _ = Unlocked::open_bytes(&data, "pw", Some(&[0u8; 32]));
            }
        }

        #[test]
        fn old_vault_format_loads_with_default_kind() {
            let old_json = r#"{"next_id":1,"entries":[{"id":1,"title":"GitHub","url":"https://github.com","username":"alice","password":"pw","totp":"","notes":"","favorite":true,"created":100,"modified":100}]}"#;
            let v: Vault = serde_json::from_str(old_json).unwrap();
            assert_eq!(v.entries.len(), 1);
            assert_eq!(v.entries[0].kind, EntryKind::Login);
            assert_eq!(v.entries[0].card_number, "");
        }
    }
}
