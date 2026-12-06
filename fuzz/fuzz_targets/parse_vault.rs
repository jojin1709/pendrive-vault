// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::Unlocked;

fuzz_target!(|data: &[u8]| {
    let _ = Unlocked::open_bytes(data, "fuzz-password", None);
    let _ = Unlocked::open_bytes(data, "fuzz-password", Some(&[0u8; 32]));
});
