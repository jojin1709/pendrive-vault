// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

// PenVault desktop manager (Slint). Fully offline: no networking crates in this workspace.
#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]
slint::include_modules!();

use slint::{ComponentHandle, ModelRc, VecModel};
use std::{cell::RefCell, path::PathBuf, rc::Rc, sync::mpsc, time::{Duration, Instant}};
use vault_core::*;
use zeroize::{Zeroize, Zeroizing};

const VAULT_FILE: &str = "vault.pv";
const KEY_FILE: &str = "pendrive.key";

struct AutofillCred {
    title: String,
    username: String,
    password: String,
}

impl Drop for AutofillCred {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(serde::Serialize)]
struct PipeCredOut {
    title: String,
    username: String,
    password: String,
}

#[derive(serde::Serialize, Default)]
struct PipeResponse {
    ok: bool,
    entries: Vec<PipeCredOut>,
}

struct PendingAutofill {
    reply: mpsc::SyncSender<PipeResponse>,
    entries: Vec<AutofillCred>,
}

struct State {
    dir: PathBuf,
    un: Option<Unlocked>,
    selected: Option<u64>,
    reveal: bool,
    query: String,
    last_activity: Instant,
    clip_set: Option<Instant>,
    toast_until: Option<Instant>,
    clipboard: Option<arboard::Clipboard>,
    pending_csv_delete: Option<PathBuf>,
    session_token: Option<Zeroizing<String>>,
    pending_autofill: Option<PendingAutofill>,
    active_nav: i32,
    autolock_dur: Duration,
    clip_clear_dur: Duration,
}

type Shared = Rc<RefCell<State>>;

fn load_key(dir: &PathBuf) -> Option<Vec<u8>> {
    std::fs::read(dir.join(KEY_FILE)).ok().filter(|k| k.len() == KEYFILE_LEN)
}

fn toast(ui: &AppWindow, st: &mut State, msg: &str) {
    ui.set_toast(msg.into());
    st.toast_until = Some(Instant::now() + Duration::from_secs(3));
}

fn copy_text(ui: &AppWindow, st: &mut State, text: String, what: &str) {
    if st.clipboard.is_none() { st.clipboard = arboard::Clipboard::new().ok(); }
    match st.clipboard.as_mut().map(|c| c.set_text(text)) {
        Some(Ok(())) => {
            st.clip_set = Some(Instant::now());
            let secs = st.clip_clear_dur.as_secs();
            toast(ui, st, &format!("{what} copied — clears in {secs}s"));
        }
        _ => toast(ui, st, "Could not access clipboard"),
    }
}

fn avatar_color(title: &str) -> slint::Color {
    const PALETTE: [(u8, u8, u8); 7] = [
        (10, 132, 255),  // Blue
        (88, 86, 214),   // Indigo
        (175, 82, 222),  // Purple
        (255, 45, 85),   // Pink
        (255, 59, 48),   // Red
        (255, 149, 0),   // Orange
        (48, 176, 199),  // Teal
    ];
    let h = title.bytes().fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
    let (r, g, b) = PALETTE[h % PALETTE.len()];
    slint::Color::from_rgb_u8(r, g, b)
}

fn format_modified(unix: u64) -> String {
    if unix == 0 { return "Just now".into(); }
    // Civil date from unix seconds (UTC)
    let days = (unix / 86400) as i64;
    let rem = unix % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const MONTHS: [&str; 12] = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    let (h12, ampm) = if hour == 0 { (12, "AM") } else if hour < 12 { (hour, "AM") } else if hour == 12 { (12, "PM") } else { (hour - 12, "PM") };
    format!("{mon} {d}, {y} · {h12}:{min:02} {ampm} UTC")
}

fn mask_card_number(num: &str) -> String {
    let digits: String = num.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
        format!("•••• •••• •••• {}", &digits[digits.len() - 4..])
    } else if num.is_empty() {
        "".into()
    } else {
        "•••• ••••".into()
    }
}

fn refresh_list(ui: &AppWindow, st: &State) {
    let nav = st.active_nav;
    let rows: Vec<Row> = match &st.un {
        Some(u) => u.vault.search(&st.query).into_iter().filter(|e| match nav {
            1 => e.favorite,
            2 => e.kind == EntryKind::Login,
            3 => e.kind == EntryKind::Card,
            4 => e.kind == EntryKind::SecureNote,
            5 => !e.totp.is_empty(),
            _ => true,
        }).map(|e| {
            let subtitle = match e.kind {
                EntryKind::Login => e.username.clone(),
                EntryKind::Card => mask_card_number(&e.card_number),
                EntryKind::SecureNote => "Secure Note".into(),
            };
            let (totp_code, totp_left) = totp_now(&e.totp)
                .map(|(c, l)| (format!("{} {}", &c[..3], &c[3..]), l as i32))
                .unwrap_or_else(|| ("".into(), 30));
            let kind = match e.kind { EntryKind::Login => 0, EntryKind::Card => 1, EntryKind::SecureNote => 2 };
            Row {
                id: e.id as i32,
                title: e.title.clone().into(),
                subtitle: subtitle.into(),
                initial: e.title.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into()).into(),
                avatar_color: avatar_color(&e.title),
                favorite: e.favorite,
                totp_code: totp_code.into(),
                totp_left,
                kind,
            }
        }).collect(),
        None => vec![],
    };
    ui.set_rows(ModelRc::new(VecModel::from(rows)));
    ui.set_count(st.un.as_ref().map(|u| u.vault.entries.len() as i32).unwrap_or(0));
}

fn refresh_detail(ui: &AppWindow, st: &State) {
    let entry = st.un.as_ref().and_then(|u| st.selected.and_then(|id| u.vault.get(id)));
    match entry {
        Some(e) => {
            ui.set_selected_id(e.id as i32);
            ui.set_d_kind(match e.kind { EntryKind::Login => 0, EntryKind::Card => 1, EntryKind::SecureNote => 2 });
            ui.set_d_title(e.title.clone().into());
            ui.set_d_initial(e.title.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into()).into());
            ui.set_d_avatar_color(avatar_color(&e.title));
            ui.set_d_user(e.username.clone().into());
            ui.set_d_url(e.url.clone().into());
            ui.set_d_notes(e.notes.clone().into());
            ui.set_d_strength(strength(&e.password).into());
            ui.set_d_strength_pct(strength_score(&e.password) as i32);
            ui.set_d_modified(format_modified(e.modified).into());
            ui.set_d_fav(e.favorite);
            ui.set_d_reveal(st.reveal);
            // secrets only enter the UI while revealed
            ui.set_d_pass(if st.reveal { e.password.clone() } else { "•".repeat(e.password.chars().count().min(16)) }.into());
            ui.set_d_card_holder(e.card_holder.clone().into());
            ui.set_d_card_number(if st.reveal { e.card_number.clone() } else { mask_card_number(&e.card_number) }.into());
            ui.set_d_card_expiry(e.card_expiry.clone().into());
            ui.set_d_card_cvv(if st.reveal { e.card_cvv.clone() } else if e.card_cvv.is_empty() { "".into() } else { "•••".into() }.into());
            match totp_now(&e.totp) {
                Some((c, left)) => {
                    ui.set_d_totp(format!("{} {}", &c[..3], &c[3..]).into());
                    ui.set_d_totp_left(left as i32);
                }
                None => {
                    ui.set_d_totp("".into());
                    ui.set_d_totp_left(30);
                }
            }
        }
        None => {
            ui.set_selected_id(-1);
            ui.set_d_title("".into());
            ui.set_d_pass("".into());
            ui.set_d_user("".into());
            ui.set_d_totp("".into());
            ui.set_d_notes("".into());
            ui.set_d_url("".into());
            ui.set_d_card_holder("".into());
            ui.set_d_card_number("".into());
            ui.set_d_card_expiry("".into());
            ui.set_d_card_cvv("".into());
        }
    }
}

fn token_path() -> Option<PathBuf> {
    #[cfg(windows)]
    { std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("PenVault").join("session.token")) }
    #[cfg(not(windows))]
    { std::env::var_os("XDG_RUNTIME_DIR").or_else(|| std::env::var_os("TMPDIR")).map(|d| PathBuf::from(d).join("penvault-session.token")) }
}

fn write_session_token(st: &mut State) {
    use rand::RngCore;
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    raw.zeroize();
    if let Some(p) = token_path() {
        if let Some(parent) = p.parent() { let _ = std::fs::create_dir_all(parent); }
        let _ = std::fs::write(&p, hex.as_bytes());
    }
    st.session_token = Some(Zeroizing::new(hex));
}

fn clear_session_token(st: &mut State) {
    st.session_token = None;
    if let Some(p) = token_path() { let _ = std::fs::remove_file(p); }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}

fn do_lock(ui: &AppWindow, st: &mut State, note: &str) {
    st.un = None; // key + decrypted entries are zeroized on drop
    clear_session_token(st);
    if let Some(pending) = st.pending_autofill.take() {
        let _ = pending.reply.send(PipeResponse::default());
    }
    ui.set_autofill_prompt("".into());
    st.selected = None;
    st.reveal = false;
    st.query.clear();
    ui.set_adding(false);
    ui.set_editing_id(-1);
    for f in [
        AppWindow::set_n_title, AppWindow::set_n_url, AppWindow::set_n_user,
        AppWindow::set_n_pass, AppWindow::set_n_totp, AppWindow::set_n_notes,
        AppWindow::set_n_card_holder, AppWindow::set_n_card_number, AppWindow::set_n_card_expiry, AppWindow::set_n_card_cvv,
    ] { f(ui, "".into()); }
    ui.set_gen_pw("".into());
    ui.set_active_nav(0);
    st.active_nav = 0;
    ui.set_changing_pw(false);
    ui.set_cp_pw1("".into());
    ui.set_cp_pw2("".into());
    ui.set_cp_msg("".into());
    ui.set_csv_warn(false);
    ui.set_csv_delete_prompt("".into());
    ui.set_show_about(false);
    ui.set_show_licenses(false);
    st.pending_csv_delete = None;
    ui.set_confirm_delete(false);
    refresh_list(ui, st);
    refresh_detail(ui, st);
    ui.set_message(note.into());
    ui.set_unlocked(false);
    // wipe clipboard on lock
    if let Some(c) = st.clipboard.as_mut() { let _ = c.set_text(String::new()); }
    st.clip_set = None;
}

fn save(ui: &AppWindow, st: &mut State) {
    let path = st.dir.join(VAULT_FILE);
    if let Some(u) = &st.un {
        if let Err(e) = u.save(&path) { let m = format!("Save failed: {e}"); toast(ui, st, &m); }
    }
}

fn main() {
    let dir = std::env::var_os("PV_DIR").map(PathBuf::from).unwrap_or_else(|| {
        std::env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())).unwrap_or_else(|| PathBuf::from("."))
    });
    let ui = AppWindow::new().unwrap();
    let state: Shared = Rc::new(RefCell::new(State {
        dir: dir.clone(), un: None, selected: None, reveal: false, query: String::new(),
        last_activity: Instant::now(), clip_set: None, toast_until: None, clipboard: None,
        pending_csv_delete: None, session_token: None, pending_autofill: None,
        active_nav: 0, autolock_dur: Duration::from_secs(300), clip_clear_dur: Duration::from_secs(15),
    }));
    ui.set_vault_exists(dir.join(VAULT_FILE).exists());
    ui.set_key_present(dir.join(KEY_FILE).exists());
    ui.set_app_version(env!("CARGO_PKG_VERSION").into());
    ui.set_licenses_text(include_str!("../../THIRD_PARTY_LICENSES.md").into());

    // unlock
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_unlock(move |pw| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            let path = s.dir.join(VAULT_FILE);
            match Unlocked::open(&path, &pw, load_key(&s.dir).as_deref()) {
                Ok(u) => {
                    s.un = Some(u);
                    write_session_token(&mut s);
                    s.last_activity = Instant::now();
                    ui.set_message("".into());
                    ui.set_unlocked(true);
                    refresh_list(&ui, &s);
                    refresh_detail(&ui, &s);
                }
                Err(e) => ui.set_message(e.to_string().into()),
            }
        });
    }
    // create vault
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_create_vault(move |p1, p2| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            if p1.chars().count() < 10 { ui.set_message("Use at least 10 characters — a passphrase works great.".into()); return; }
            if p1 != p2 { ui.set_message("Passwords do not match.".into()); return; }
            let kp = s.dir.join(KEY_FILE);
            let key = match load_key(&s.dir) {
                Some(k) => k,
                None => {
                    let k = generate_keyfile().to_vec();
                    if let Err(e) = std::fs::write(&kp, &k) { ui.set_message(format!("Cannot write key file: {e}").into()); return; }
                    k
                }
            };
            match Unlocked::create(&s.dir.join(VAULT_FILE), &p1, Some(&key), KdfParams::default()) {
                Ok(u) => {
                    s.un = Some(u);
                    write_session_token(&mut s);
                    s.last_activity = Instant::now();
                    ui.set_vault_exists(true);
                    ui.set_key_present(true);
                    ui.set_message("".into());
                    ui.set_unlocked(true);
                    refresh_list(&ui, &s);
                    refresh_detail(&ui, &s);
                    toast(&ui, &mut s, "Vault created — back up pendrive.key offline");
                }
                Err(e) => ui.set_message(e.to_string().into()),
            }
        });
    }
    // lock
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_lock(move || { let ui = w.upgrade().unwrap(); do_lock(&ui, &mut st.borrow_mut(), ""); });
    }
    // nav + select / search
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_set_nav(move |nav| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.active_nav = nav;
            s.last_activity = Instant::now();
            ui.set_active_nav(nav);
            if nav == 6 && ui.get_gen_pw().is_empty() {
                let pw = generate_password(ui.get_gen_len() as usize, ui.get_gen_symbols());
                ui.set_gen_strength(strength(&pw).into());
                ui.set_gen_strength_pct(strength_score(&pw) as i32);
                ui.set_gen_pw(pw.into());
            }
            if nav >= 5 { s.selected = None; }
            refresh_list(&ui, &s);
            refresh_detail(&ui, &s);
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_select(move |id| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.selected = Some(id as u64); s.reveal = false; s.last_activity = Instant::now();
            ui.set_confirm_delete(false);
            refresh_detail(&ui, &s);
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_search(move |q| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.query = q.to_string(); s.last_activity = Instant::now();
            refresh_list(&ui, &s);
        });
    }
    // copy buttons + reveal + favorite + delete
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_user(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let v = s.un.as_ref().and_then(|u| s.selected.and_then(|i| u.vault.get(i))).map(|e| e.username.clone());
            if let Some(v) = v { copy_text(&ui, &mut s, v, "Username"); }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_pass(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let v = s.un.as_ref().and_then(|u| s.selected.and_then(|i| u.vault.get(i))).map(|e| e.password.clone());
            if let Some(v) = v { copy_text(&ui, &mut s, v, "Password"); }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_totp(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let v = s.un.as_ref().and_then(|u| s.selected.and_then(|i| u.vault.get(i))).and_then(|e| totp_now(&e.totp)).map(|(c, _)| c);
            if let Some(v) = v { copy_text(&ui, &mut s, v, "2FA code"); }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_card_num(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let v = s.un.as_ref().and_then(|u| s.selected.and_then(|i| u.vault.get(i))).map(|e| e.card_number.clone());
            if let Some(v) = v { copy_text(&ui, &mut s, v, "Card number"); }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_card_cvv(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let v = s.un.as_ref().and_then(|u| s.selected.and_then(|i| u.vault.get(i))).map(|e| e.card_cvv.clone());
            if let Some(v) = v { copy_text(&ui, &mut s, v, "CVV"); }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_copy_text_val(move |val, what| {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            copy_text(&ui, &mut s, val.to_string(), &what);
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_open_url(move |url| {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let u = url.trim();
            if !u.to_ascii_lowercase().starts_with("https://") {
                toast(&ui, &mut s, "Only https:// URLs can be opened");
                return;
            }
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("rundll32.exe").args(["url.dll,FileProtocolHandler", u]).spawn();
            }
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_toggle_reveal(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut();
            s.reveal = !s.reveal; s.last_activity = Instant::now();
            refresh_detail(&ui, &s);
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_toggle_fav(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            if let (Some(id), Some(u)) = (s.selected, s.un.as_mut()) {
                let _ = u.vault.update(id, |e| e.favorite = !e.favorite);
            }
            save(&ui, &mut s); refresh_list(&ui, &s); refresh_detail(&ui, &s);
        });
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_delete_selected(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            if let (Some(id), Some(u)) = (s.selected, s.un.as_mut()) { let _ = u.vault.remove(id); }
            s.selected = None; s.reveal = false;
            save(&ui, &mut s); refresh_list(&ui, &s); refresh_detail(&ui, &s);
            toast(&ui, &mut s, "Entry deleted");
        });
    }
    // generator + settings + add/edit
    ui.on_generate(|| generate_password(20, true).into());
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_refresh_gen(move || {
            let ui = w.upgrade().unwrap();
            st.borrow_mut().last_activity = Instant::now();
            let pw = generate_password(ui.get_gen_len() as usize, ui.get_gen_symbols());
            ui.set_gen_strength(strength(&pw).into());
            ui.set_gen_strength_pct(strength_score(&pw) as i32);
            ui.set_gen_pw(pw.into());
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_apply_settings(move |autolock_min, clip_sec| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.autolock_dur = Duration::from_secs((autolock_min.max(1) as u64) * 60);
            s.clip_clear_dur = Duration::from_secs(clip_sec.max(5) as u64);
            s.last_activity = Instant::now();
            ui.set_set_autolock_min(autolock_min);
            ui.set_set_clip_sec(clip_sec);
            toast(&ui, &mut s, "Settings updated");
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_start_edit(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            if let Some(e) = s.un.as_ref().and_then(|u| s.selected.and_then(|id| u.vault.get(id))) {
                ui.set_editing_id(e.id as i32);
                ui.set_n_kind(match e.kind { EntryKind::Login => 0, EntryKind::Card => 1, EntryKind::SecureNote => 2 });
                ui.set_n_title(e.title.clone().into());
                ui.set_n_url(e.url.clone().into());
                ui.set_n_user(e.username.clone().into());
                ui.set_n_pass(e.password.clone().into());
                ui.set_n_totp(e.totp.clone().into());
                ui.set_n_notes(e.notes.clone().into());
                ui.set_n_card_holder(e.card_holder.clone().into());
                ui.set_n_card_number(e.card_number.clone().into());
                ui.set_n_card_expiry(e.card_expiry.clone().into());
                ui.set_n_card_cvv(e.card_cvv.clone().into());
                ui.set_adding(true);
            }
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_save_entry(move || {
            let ui = w.upgrade().unwrap(); let mut s = st.borrow_mut(); s.last_activity = Instant::now();
            let title = ui.get_n_title().to_string();
            if title.trim().is_empty() { toast(&ui, &mut s, "Title is required"); return; }
            let kind = match ui.get_n_kind() { 1 => EntryKind::Card, 2 => EntryKind::SecureNote, _ => EntryKind::Login };
            let url = ui.get_n_url().to_string();
            let user = ui.get_n_user().to_string();
            let pass = ui.get_n_pass().to_string();
            let totp_clean: String = ui.get_n_totp().chars().filter(|c| !c.is_whitespace()).collect();
            let notes = ui.get_n_notes().to_string();
            let card_holder = ui.get_n_card_holder().to_string();
            let card_number = ui.get_n_card_number().to_string();
            let card_expiry = ui.get_n_card_expiry().to_string();
            let card_cvv = ui.get_n_card_cvv().to_string();
            let edit_id = ui.get_editing_id();
            let (selected_id, msg) = if edit_id >= 0 {
                let id = edit_id as u64;
                if let Some(u) = s.un.as_mut() {
                    let _ = u.vault.update(id, |e| {
                        e.kind = kind;
                        e.title = title.trim().to_string();
                        e.url = url; e.username = user; e.password = pass; e.totp = totp_clean; e.notes = notes;
                        e.card_holder = card_holder; e.card_number = card_number; e.card_expiry = card_expiry; e.card_cvv = card_cvv;
                    });
                }
                (Some(id), "Updated")
            } else {
                let id = s.un.as_mut().map(|u| u.vault.add(Entry {
                    kind, title: title.trim().to_string(), url, username: user, password: pass,
                    totp: totp_clean, notes, card_holder, card_number, card_expiry, card_cvv,
                    ..Default::default()
                }));
                (id, "Saved")
            };
            save(&ui, &mut s);
            s.selected = selected_id; s.reveal = false;
            for f in [
                AppWindow::set_n_title, AppWindow::set_n_url, AppWindow::set_n_user,
                AppWindow::set_n_pass, AppWindow::set_n_totp, AppWindow::set_n_notes,
                AppWindow::set_n_card_holder, AppWindow::set_n_card_number, AppWindow::set_n_card_expiry, AppWindow::set_n_card_cvv,
            ] { f(&ui, "".into()); }
            ui.set_editing_id(-1);
            ui.set_adding(false);
            refresh_list(&ui, &s); refresh_detail(&ui, &s);
            toast(&ui, &mut s, msg);
        });
    }

    // change master password
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_change_master_pw(move |p1, p2| {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            if p1.chars().count() < 10 {
                ui.set_cp_msg("Use at least 10 characters — a passphrase works great.".into());
                return;
            }
            if p1 != p2 {
                ui.set_cp_msg("Passwords do not match.".into());
                return;
            }
            let kf = load_key(&s.dir);
            let path = s.dir.join(VAULT_FILE);
            let res = if let Some(u) = s.un.as_mut() {
                u.change_password(&p1, kf.as_deref()).and_then(|()| u.save(&path))
            } else {
                return;
            };
            match res {
                Ok(()) => {
                    ui.set_changing_pw(false);
                    ui.set_cp_pw1("".into());
                    ui.set_cp_pw2("".into());
                    ui.set_cp_msg("".into());
                    toast(&ui, &mut s, "Master password updated");
                }
                Err(e) => ui.set_cp_msg(e.to_string().into()),
            }
        });
    }

    // encrypted backup & restore
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_export_backup(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            save(&ui, &mut s);
            let Some(dest) = rfd::FileDialog::new().set_title("Choose backup folder").pick_folder() else { return };
            let src_vault = s.dir.join(VAULT_FILE);
            let src_key = s.dir.join(KEY_FILE);
            if let Err(e) = std::fs::copy(&src_vault, dest.join(VAULT_FILE)) {
                toast(&ui, &mut s, &format!("Backup failed: {e}"));
                return;
            }
            if src_key.exists() {
                if let Err(e) = std::fs::copy(&src_key, dest.join(KEY_FILE)) {
                    toast(&ui, &mut s, &format!("Keyfile backup failed: {e}"));
                    return;
                }
                toast(&ui, &mut s, "Encrypted backup exported (vault.pv + pendrive.key)");
            } else {
                toast(&ui, &mut s, "Encrypted backup exported (vault.pv)");
            }
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_restore_backup(move || {
            let ui = w.upgrade().unwrap();
            let s = st.borrow_mut();
            let Some(src) = rfd::FileDialog::new().set_title("Choose backup folder to restore").pick_folder() else { return };
            let src_vault = src.join(VAULT_FILE);
            if !is_valid_vault_file(&src_vault) {
                ui.set_message("Selected folder does not contain a valid vault.pv file.".into());
                return;
            }
            if let Err(e) = std::fs::copy(&src_vault, s.dir.join(VAULT_FILE)) {
                ui.set_message(format!("Restore failed: {e}").into());
                return;
            }
            let src_key = src.join(KEY_FILE);
            if src_key.exists() {
                if let Err(e) = std::fs::copy(&src_key, s.dir.join(KEY_FILE)) {
                    ui.set_message(format!("Keyfile restore failed: {e}").into());
                    return;
                }
            }
            ui.set_vault_exists(s.dir.join(VAULT_FILE).exists());
            ui.set_key_present(s.dir.join(KEY_FILE).exists());
            ui.set_message("Backup restored — enter master password to unlock.".into());
        });
    }

    // CSV import + secure-delete prompt
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_import_csv(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            let Some(path) = rfd::FileDialog::new()
                .set_title("Select Chrome or Bitwarden CSV")
                .add_filter("CSV files", &["csv"])
                .pick_file()
            else { return };
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => { toast(&ui, &mut s, &format!("Cannot read CSV: {e}")); return; }
            };
            let entries = match import_csv(&text) {
                Ok(v) => v,
                Err(e) => { toast(&ui, &mut s, &format!("Import failed: {e}")); return; }
            };
            let count = entries.len();
            if count == 0 {
                toast(&ui, &mut s, "No login entries found in CSV");
                return;
            }
            if let Some(u) = s.un.as_mut() {
                for e in entries { u.vault.add(e); }
            }
            save(&ui, &mut s);
            refresh_list(&ui, &s);
            refresh_detail(&ui, &s);
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("file.csv").to_string();
            s.pending_csv_delete = Some(path);
            ui.set_csv_delete_prompt(format!(
                "Imported {count} entries from {fname}.\n\nSecurely overwrite and delete the plaintext CSV file now?"
            ).into());
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_confirm_csv_delete(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            if let Some(path) = s.pending_csv_delete.take() {
                match secure_delete(&path) {
                    Ok(()) => toast(&ui, &mut s, "Plaintext CSV securely deleted"),
                    Err(e) => toast(&ui, &mut s, &format!("Delete failed: {e}")),
                }
            }
            ui.set_csv_delete_prompt("".into());
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_dismiss_csv_delete(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            s.pending_csv_delete = None;
            ui.set_csv_delete_prompt("".into());
        });
    }

    // browser autofill Allow / Deny
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_autofill_allow(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            s.last_activity = Instant::now();
            ui.set_autofill_prompt("".into());
            if let Some(pending) = s.pending_autofill.take() {
                let entries = pending.entries.iter().map(|c| PipeCredOut {
                    title: c.title.clone(), username: c.username.clone(), password: c.password.clone(),
                }).collect();
                let _ = pending.reply.send(PipeResponse { ok: true, entries });
            }
        });
    }
    {
        let (w, st) = (ui.as_weak(), state.clone());
        ui.on_autofill_deny(move || {
            let ui = w.upgrade().unwrap();
            let mut s = st.borrow_mut();
            ui.set_autofill_prompt("".into());
            if let Some(pending) = s.pending_autofill.take() {
                let _ = pending.reply.send(PipeResponse::default());
            }
        });
    }

    #[cfg(windows)]
    start_pipe_server(ui.as_weak(), state.clone());

    // 1-second housekeeping: pendrive removal, auto-lock, TOTP, clipboard wipe, toast expiry
    let timer = slint::Timer::default();
    {
        let (w, st) = (ui.as_weak(), state.clone());
        timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(ui) = w.upgrade() else { return };
            let mut s = st.borrow_mut();
            let key_present = s.dir.join(KEY_FILE).exists();
            ui.set_key_present(key_present);
            if s.un.is_some() {
                if !key_present && s.un.as_ref().map(|u| u.uses_keyfile()).unwrap_or(false) {
                    do_lock(&ui, &mut s, "Pendrive removed — vault locked.");
                } else if s.last_activity.elapsed() >= s.autolock_dur {
                    do_lock(&ui, &mut s, "Locked due to inactivity.");
                } else {
                    let left = (s.autolock_dur - s.last_activity.elapsed()).as_secs();
                    ui.set_lock_left(format!("{:02}:{:02}", left / 60, left % 60).into());
                    refresh_detail(&ui, &s);
                    if s.active_nav == 5 { refresh_list(&ui, &s); }
                }
            }
            if let Some(t) = s.clip_set { if t.elapsed() >= s.clip_clear_dur {
                if let Some(c) = s.clipboard.as_mut() { let _ = c.set_text(String::new()); }
                s.clip_set = None;
            } }
            if let Some(t) = s.toast_until { if Instant::now() >= t { ui.set_toast("".into()); s.toast_until = None; } }
        });
    }
    ui.show().unwrap();
    #[cfg(windows)]
    exclude_from_capture(&ui);
    slint::run_event_loop().unwrap();
    clear_session_token(&mut state.borrow_mut());
}

#[cfg(windows)]
fn start_pipe_server(w: slint::Weak<AppWindow>, st: Shared) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::io::{FromRawHandle, RawHandle};

    #[derive(serde::Deserialize)]
    struct PipeReq { token: String, domain: String }

    unsafe extern "system" {
        fn CreateNamedPipeW(
            lpName: *const u16, dwOpenMode: u32, dwPipeMode: u32, nMaxInstances: u32,
            nOutBufferSize: u32, nInBufferSize: u32, nDefaultTimeOut: u32, lpSecurityAttributes: *const std::ffi::c_void,
        ) -> isize;
        fn ConnectNamedPipe(hNamedPipe: isize, lpOverlapped: *const std::ffi::c_void) -> i32;
        fn DisconnectNamedPipe(hNamedPipe: isize) -> i32;
        fn GetLastError() -> u32;
    }
    const INVALID_HANDLE_VALUE: isize = -1;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    let pipe_name: Vec<u16> = r"\\.\pipe\PenVaultAutofill".encode_utf16().chain(Some(0)).collect();

    // Send shared Rc via raw pointer? No, Slint invoke_from_event_loop runs on the UI thread,
    // so we pass Weak<AppWindow> and a static thread-safe bridge? Wait: Shared is Rc<RefCell<State>>,
    // which is !Send! Instead, we store a thread_local or use a channel to the UI timer/event loop.
    let (req_tx, req_rx) = mpsc::channel::<(String, String, mpsc::SyncSender<PipeResponse>)>();
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(50), move || {
        while let Ok((token, domain, reply)) = req_rx.try_recv() {
            let Some(ui) = w.upgrade() else { let _ = reply.send(PipeResponse::default()); continue; };
            let mut s = st.borrow_mut();
            let valid_tok = s.session_token.as_ref().map(|t| ct_eq(t.as_bytes(), token.as_bytes())).unwrap_or(false);
            let key_ok = s.dir.join(KEY_FILE).exists();
            let unlocked_ok = s.un.as_ref().map(|u| !u.uses_keyfile() || key_ok).unwrap_or(false);
            if !valid_tok || !unlocked_ok {
                let _ = reply.send(PipeResponse::default());
                continue;
            }
            let Some(reg_dom) = registrable_domain(&domain) else {
                let _ = reply.send(PipeResponse::default());
                continue;
            };
            let matches: Vec<AutofillCred> = s.un.as_ref().unwrap().vault.entries.iter()
                .filter(|e| domains_match(&e.url, &reg_dom))
                .map(|e| AutofillCred {
                    title: e.title.clone(), username: e.username.clone(), password: e.password.clone(),
                })
                .collect();
            if matches.is_empty() {
                let _ = reply.send(PipeResponse { ok: true, entries: vec![] });
                continue;
            }
            if let Some(old) = s.pending_autofill.take() {
                let _ = old.reply.send(PipeResponse::default());
            }
            let n = matches.len();
            s.pending_autofill = Some(PendingAutofill { reply, entries: matches });
            ui.set_autofill_prompt(format!(
                "Browser requests credentials for {reg_dom} ({n} matching {}).\n\nAllow?",
                if n == 1 { "entry" } else { "entries" }
            ).into());
        }
    });
    // Leak timer handle intentionally so it lives for the app lifetime
    std::mem::forget(timer);

    std::thread::spawn(move || {
        loop {
            let h = unsafe {
                CreateNamedPipeW(
                    pipe_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4, 65536, 65536, 0, std::ptr::null(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            if connected {
                let mut file = unsafe { std::fs::File::from_raw_handle(h as RawHandle) };
                let mut line = Zeroizing::new(String::new());
                let mut reader = BufReader::new(&mut file);
                let resp = if reader.read_line(&mut line).is_ok() {
                    if let Ok(req) = serde_json::from_str::<PipeReq>(&line) {
                        let (tx, rx) = mpsc::sync_channel(1);
                        if req_tx.send((req.token, req.domain, tx)).is_ok() {
                            rx.recv_timeout(Duration::from_secs(30)).unwrap_or_default()
                        } else {
                            PipeResponse::default()
                        }
                    } else {
                        PipeResponse::default()
                    }
                } else {
                    PipeResponse::default()
                };
                if let Ok(mut json) = serde_json::to_string(&resp) {
                    json.push('\n');
                    let json = Zeroizing::new(json);
                    let _ = file.write_all(json.as_bytes());
                    let _ = file.flush();
                }
                unsafe { let _ = DisconnectNamedPipe(h); }
                // file is dropped here, closing the pipe handle
            }
        }
    });
}

#[cfg(windows)]
fn exclude_from_capture(ui: &AppWindow) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    unsafe extern "system" {
        fn SetWindowDisplayAffinity(hwnd: isize, dw_affinity: u32) -> i32;
    }
    if let Ok(wh) = ui.window().window_handle().window_handle() {
        if let RawWindowHandle::Win32(h) = wh.as_raw() {
            unsafe {
                let _ = SetWindowDisplayAffinity(h.hwnd.get(), WDA_EXCLUDEFROMCAPTURE);
            }
        }
    }
}
