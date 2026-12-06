# PenVault — offline pendrive password vault

Rust + Slint. No networking code, no webview, no cloud.

- `vault_core` — encrypted vault library (Argon2id + HKDF-SHA256 + XChaCha20-Poly1305), CSV import, PSL domain matching, tests & proptests
- `cli` (`pv`) — command line manager
- `gui` (`penvault`) — desktop manager (Slint, clean light UI)
- `host` (`pv-host`) — Chrome/Edge/Firefox native messaging host (talks to unlocked `penvault` over a local Windows named pipe)
- `extension` — Manifest V3 browser autofill extension (Chrome, Edge, Firefox)

## Get the Windows portable folder
1. Push this repo to GitHub -> Actions -> **build-windows** -> download artifact **PenVault-windows**.
   (or install Rust and run `cargo build --release --workspace`)
2. Copy the portable folder (`penvault.exe`, `pv.exe`, `pv-host.exe`, `extension\`) onto your pendrive.
3. Run `penvault.exe` from the pendrive. First run creates `vault.pv` + `pendrive.key` next to the exe.

## Features
- Master password -> Argon2id (64 MiB, t=3) -> mixed with `pendrive.key` via HKDF-SHA256 -> XChaCha20-Poly1305
- Whole header authenticated (tamper = refuse to open), fresh nonce every save, atomic writes
- Add, edit, delete, search, favorites, show/hide, copy (clipboard auto-clears after 15 s), password generator, strength label
- Built-in 2FA (TOTP) codes
- Change master password in GUI (with missing-keyfile warning)
- Encrypted backup export & restore (`vault.pv` + `pendrive.key`), plus Chrome/Bitwarden CSV import with plaintext warning & secure-delete prompt
- Auto-lock after 5 min, and **locks instantly if the pendrive is pulled** (`pendrive.key` disappears)
- Keys + decrypted entries zeroized on lock; Windows `VirtualLock` on key memory and `WDA_EXCLUDEFROMCAPTURE` screenshot blocking
- Offline browser autofill (HTTPS-only, top-frame only, exact registrable domain match via `psl`, explicit **Allow** prompt in `penvault`)

## Browser Autofill Setup
1. Load `extension\` as an unpacked extension in Chrome/Edge (`chrome://extensions` -> Developer mode -> Load unpacked) or temporary/signed add-on in Firefox (`about:debugging`).
2. Run `extension\install-native-host.ps1` (pass `-ChromeExtensionId <id>` for Chrome/Edge) to register `pv-host.exe` in `HKCU`.
3. Keep `penvault.exe` unlocked while using the extension. Every credential request requires clicking **Allow** in PenVault.

## Security & Threat Model
See [SECURITY.md](SECURITY.md) for the full threat model, protections, and limitations.

## Know the limits
- `pendrive.key` sits on the same drive as `vault.pv`. It protects `vault.pv` if someone copies only that file. If someone steals the whole pendrive, your **master password** is the only wall: make it a long passphrase.
- **BACK UP** `vault.pv` + `pendrive.key` to a second offline place using **Export backup**. Lose both = data gone, no recovery.
- PenVault is provided **"as is"** with no warranty of any kind. Always keep offline backups of `vault.pv` and `pendrive.key`.

## Credits
Developed by **JOJIN JOHN**.

## License
Licensed under **GPL-3.0-only**. See [LICENSE](LICENSE) for the full license text.

## Acknowledgements
Thanks to:
- **Rust** and the Rust community
- **Slint** for the native desktop UI framework
- **RustCrypto** (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`)
- **arboard** for cross-platform clipboard support
- **Antigravity**

See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for the complete list of third-party dependencies and their licenses.
