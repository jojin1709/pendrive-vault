<p align="center">
  <img src="gui/ui/icon.png" width="110" height="110" alt="PenVault Logo" />
</p>

<h1 align="center">PenVault</h1>

<p align="center"><em>Your passwords stay on your pendrive. Never in the cloud.</em></p>

<p align="center"><em>An offline-first Windows pendrive password manager with a clean Apple / Windows 11-inspired desktop UI, built in pure Rust &amp; Slint.</em></p>

<p align="center">
  <a href="https://github.com/jojin1709/pendrive-vault/releases/latest"><img src="https://img.shields.io/github/v/release/jojin1709/pendrive-vault?style=flat-square&color=0a84ff" alt="Latest Release"></a>
  <a href="https://github.com/jojin1709/pendrive-vault/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/jojin1709/pendrive-vault/build.yml?branch=main&style=flat-square&label=build" alt="Build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-0a84ff?style=flat-square" alt="License: GPL-3.0-only"></a>
  <a href="https://slint.dev"><img src="https://img.shields.io/badge/Made%20with-Slint-2379F4?style=flat-square" alt="Made with Slint"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Network-100%25%20Offline-1d1d1f?style=flat-square" alt="100% Offline"></a>
  <br>
  <a href="https://github.com/jojin1709/pendrive-vault"><img src="https://img.shields.io/github/stars/jojin1709/pendrive-vault?style=social" alt="GitHub stars"></a>
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/github/sponsors/jojin1709?style=social&label=Sponsor" alt="GitHub Sponsors"></a>
</p>

<p align="center">Pure Rust + Slint · Zero Electron overhead · Argon2id + HKDF-SHA256 + XChaCha20-Poly1305 · Portable USB Vault</p>

<p align="center">
  <a href="https://github.com/jojin1709/pendrive-vault/releases/latest">Download</a> ·
  <a href="SECURITY.md">Threat Model</a> ·
  <a href="THIRD_PARTY_LICENSES.md">Third-Party Licenses</a> ·
  <a href="https://github.com/jojin1709/pendrive-vault/issues">Issues</a>
</p>

<p align="center">Made in India 🇮🇳 by <a href="https://github.com/jojin1709">JOJIN JOHN</a> · <a href="https://github.com/sponsors/jojin1709">❤️ Sponsor me</a> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a></p>

---

## Why PenVault

- **100% Offline, Enforced at Build Time** — Zero networking crates anywhere in the workspace (`cargo-deny` fails CI if `reqwest`, `hyper`, `tokio`, `rustls`, etc. ever enter the Windows dependency graph).
- **Hardware-Bound Keyfile (`pendrive.key`)** — Master password is stretched with **Argon2id** (`64 MiB`, `t = 3`, `p = 1`) and mixed with a 32-byte `pendrive.key` via **HKDF-SHA256** to derive the **XChaCha20-Poly1305** key. Pull the pendrive and PenVault locks immediately.
- **Windows Memory & Capture Hardening** — Key material is heap-pinned with `VirtualLock` on Windows, zeroized on lock/drop (`zeroize`), and the window sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` to block screenshots and screen recording.
- **Logins, Cards, Secure Notes & Live 2FA** — Built-in RFC 6238 TOTP codes with a 30-second countdown ring, masked payment cards, secure notes, password generator, and Chrome/Bitwarden CSV import with secure-delete prompt.
- **Zero-Trust Browser Autofill (MV3)** — Chrome, Edge, and Firefox extension talks to `pv-host` over stdio, which talks to the unlocked `penvault` app over a local Windows named pipe (`\\.\pipe\PenVaultAutofill`) with a per-session token. `https://` only, top-frame only, exact registrable-domain match (`psl`), and every release requires clicking **Allow** in PenVault.

---

## Screenshots

| All Items &amp; Login Detail | Payment Cards |
| :---: | :---: |
| <img src="docs/screens/logins.png" alt="PenVault Login Detail" width="100%" /> | <img src="docs/screens/cards.png" alt="PenVault Payment Cards" width="100%" /> |
| **Live 2FA Codes** | **Password Generator** |
| <img src="docs/screens/2fa.png" alt="PenVault 2FA Codes" width="100%" /> | <img src="docs/screens/generator.png" alt="PenVault Password Generator" width="100%" /> |
| **Settings** | **About &amp; Licenses** |
| <img src="docs/screens/settings.png" alt="PenVault Settings" width="100%" /> | <img src="docs/screens/about.png" alt="PenVault About Dialog" width="100%" /> |

---

## Download &amp; Install

Download from **[GitHub Releases](https://github.com/jojin1709/pendrive-vault/releases/latest)**:

- **Windows Installer (`PenVault-Setup.exe`)** — Installs PenVault (`penvault.exe`, `pv.exe`, `pv-host.exe`), bundles the browser extension, and optionally registers the Chrome/Edge/Firefox native messaging host automatically.
- **Portable Pendrive ZIP (`PenVault-portable.zip`)** — Unzip directly onto your USB pendrive and run `penvault.exe` (no installation required).
- **Browser Extension ZIP (`PenVault-extension.zip`)** — Unzip and load into Chrome/Edge (`chrome://extensions` → Developer mode → **Load unpacked**) or Firefox (`about:debugging`).

On first launch, create your master passphrase — PenVault creates `vault.pv` and `pendrive.key` beside the executable.

### Browser Autofill Setup

1. Download **`PenVault-extension.zip`** (or use the `extension\` folder included in `PenVault-Setup.exe` / `PenVault-portable.zip`).
2. Load it as an unpacked extension in Chrome/Edge (`chrome://extensions` → Developer mode → **Load unpacked**) or as an add-on in Firefox (`about:debugging`).
3. If using the portable ZIP, run `extension\install-native-host.ps1` (pass `-ChromeExtensionId <id>` for Chrome/Edge) to register `pv-host.exe` in `HKCU`. (`PenVault-Setup.exe` does this automatically.)
4. Keep `penvault.exe` unlocked while browsing. Every credential request requires clicking **Allow** in PenVault.

---

## Architecture

```mermaid
flowchart LR
    GUI["gui (penvault · Slint)"] --> CORE["vault_core (Argon2id + HKDF + XChaCha20)"]
    CLI["cli (pv)"] --> CORE
    EXT["extension (MV3 Chrome/Firefox)"] -- "stdio 4-byte JSON" --> HOST["host (pv-host)"]
    HOST -- "Named Pipe + Session Token" --> GUI
    HOST --> CORE
```

| Crate / Folder | Responsibility |
| --- | --- |
| [`vault_core`](vault_core) | Encrypted `vault.pv` format, Argon2id + HKDF-SHA256 + XChaCha20-Poly1305, `VirtualLock`, TOTP, CSV import, `psl` domain matching, `proptest` suite. |
| [`gui`](gui) | Slint desktop UI (`penvault.exe`), `WDA_EXCLUDEFROMCAPTURE`, clipboard auto-clear, named pipe autofill server, backup/restore. |
| [`cli`](cli) | Command-line vault manager (`pv.exe`). |
| [`host`](host) | Browser Native Messaging host (`pv-host.exe`) — never opens `vault.pv` itself. |
| [`extension`](extension) | Manifest V3 extension for Chrome, Edge, and Firefox + HKCU installer script. |
| [`fuzz`](fuzz) | `cargo-fuzz` target (`parse_vault`) for the vault file parser. |

---

## Know the Limits

- `pendrive.key` sits on the same drive as `vault.pv`. It protects `vault.pv` if someone copies only that file. If someone steals the whole pendrive, your **master password** is the only wall — use a strong passphrase.
- PenVault is provided **"as is"** with no warranty of any kind. Always keep offline backups of `vault.pv` and `pendrive.key` (use **Settings → Export backup**).
- See [SECURITY.md](SECURITY.md) for the full threat model and limitations.

---

## Sponsors

<p align="center">
  <strong>PenVault</strong> is free and open-source under GPL-3.0-only. If it helps keep your credentials safer, please consider sponsoring development.
</p>

<p align="center">
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/badge/Sponsor_on_GitHub-%E2%9D%A4-db61a2?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub"></a>
  <a href="https://buymeacoffee.com/jojin1709"><img src="https://img.shields.io/badge/Buy_me_a_coffee-%E2%98%95-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
</p>

---

## Credits, License &amp; Acknowledgements

- **Credits**: Developed by **JOJIN JOHN** ([GitHub](https://github.com/jojin1709) · [LinkedIn](https://www.linkedin.com/in/jojin-john/)).
- **License**: Licensed under **GPL-3.0-only**. See [LICENSE](LICENSE) for the full license text.
- **Acknowledgements**: Thanks to **Rust** and the Rust community, **Slint**, **RustCrypto** (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`), **arboard**, and **Antigravity**.
- See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for the complete list of third-party dependencies and their licenses.

<p align="center">
  <sub>Developed by <strong>JOJIN JOHN</strong> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a> · <a href="https://github.com/sponsors/jojin1709">GitHub Sponsors</a></sub>
</p>
