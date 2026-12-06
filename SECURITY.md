# PenVault Security & Threat Model

PenVault is an offline-first pendrive password manager. Its security model is designed around keeping your encrypted vault and keyfile on removable media (`vault.pv` + `pendrive.key`) and never touching the network.

## Cryptography & Memory Protection
- **KDF**: Argon2id (`64 MiB`, `t = 3`, `p = 1`) combined with the 32-byte `pendrive.key` via HKDF-SHA256 (`penvault-v1-vault-key`).
- **AEAD**: XChaCha20-Poly1305 with a fresh 24-byte random nonce on every save; the entire file header (magic, version, flags, KDF params, salt, nonce) is authenticated as AEAD associated data.
- **Zeroization & Memory Locking**: Secret key material and decrypted entries are zeroized on drop (`zeroize`). On Windows, the derived vault key is heap-pinned and locked in RAM with `VirtualLock`.
- **Screen Capture Protection**: On Windows 10 2004+, the main window sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` to block screenshots and screen recording.
- **Clipboard Hygiene**: Copied credentials auto-clear after 15 seconds and immediately on lock.

## What PenVault Protects Against
1. **Stolen `vault.pv` without `pendrive.key`**: Cannot be decrypted even if the attacker knows your master password (assuming `pendrive.key` is kept separate or on the pendrive).
2. **File tampering**: Any modification to the header, KDF parameters, nonce, or ciphertext is rejected by XChaCha20-Poly1305 AEAD verification.
3. **Network exfiltration**: Strictly offline; `cargo-deny` bans networking, HTTP, TLS, and socket crates on Windows targets.
4. **Phishing & silent browser autofill**:
   - Exact registrable-domain matching via the Public Suffix List (`psl`), so `paypa1.com` never matches `paypal.com`.
   - `https://` only, top-frame only (no cross-origin iframes), no auto-fill, no auto-submit.
   - Every credential release requires clicking **Allow** in the PenVault desktop app, authenticated over a local Windows named pipe (`\\.\pipe\PenVaultAutofill`) with a per-session random token.

## What PenVault Does NOT Protect Against
1. **Keyloggers, screen-scrapers with kernel/accessibility privileges, or malware/admin access on the host PC** while the vault is unlocked (or while typing your master password).
2. **Stolen pendrive (`vault.pv` + `pendrive.key`) with a weak master password**: If an attacker has both files, security rests on the strength of your master password against offline Argon2id cracking. Use a strong passphrase (10+ characters, ideally 4+ random words).
3. **Cold-boot or physical DMA attacks** against RAM while unlocked.
4. **SSD/flash wear-leveling**: Best-effort `secure_delete` overwrites plaintext CSV files with zeros before unlinking, but modern SSDs and pendrives may retain old flash blocks. Avoid storing plaintext CSV exports on flash media.
