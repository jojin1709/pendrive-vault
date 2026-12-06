// PenVault - Copyright (C) 2026 JOJIN JOHN - Licensed under GPL-3.0-only

//! pv — PenVault command line manager. Fully offline.
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use vault_core::*;

const VAULT_FILE: &str = "vault.pv";
const KEY_FILE: &str = "pendrive.key";

fn usage() -> ! {
    eprintln!(
"pv — offline pendrive password vault

USAGE: pv [--dir PATH] <command>

  init [--no-key]        create vault (+ pendrive.key second factor) in the dir
  add <title> [--gen N]  add an entry (prompts for fields; --gen makes a password)
  list [query]           list / search entries
  get <id> [--show]      show an entry (password hidden unless --show)
  totp <id>              current 2FA code
  rm <id>                delete an entry
  gen [len] [--nosym]    generate a password
  passwd                 change master password

The dir defaults to $PV_DIR, else the folder this program sits in (the pendrive).");
    std::process::exit(2)
}

fn die(msg: impl std::fmt::Display) -> ! { eprintln!("error: {msg}"); std::process::exit(1) }

fn read_secret(prompt: &str) -> String {
    if io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).unwrap_or_else(|e| die(e))
    } else {
        let mut s = String::new();
        io::stdin().lock().read_line(&mut s).ok();
        s.trim_end_matches(['\r', '\n']).to_string()
    }
}
fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().ok();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).ok();
    s.trim_end_matches(['\r', '\n']).to_string()
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir: Option<PathBuf> = std::env::var_os("PV_DIR").map(PathBuf::from);
    if let Some(i) = args.iter().position(|a| a == "--dir") {
        if i + 1 >= args.len() { usage(); }
        dir = Some(PathBuf::from(args.remove(i + 1)));
        args.remove(i);
    }
    let dir = dir.unwrap_or_else(|| {
        std::env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())).unwrap_or_else(|| PathBuf::from("."))
    });
    let vault_path = dir.join(VAULT_FILE);
    let key_path = dir.join(KEY_FILE);
    if args.is_empty() { usage(); }
    let cmd = args.remove(0);

    let load_key = || std::fs::read(&key_path).ok().filter(|k| k.len() == KEYFILE_LEN);
    let open = || -> Unlocked {
        if !vault_path.exists() { die(format!("no vault at {} — run `pv init`", vault_path.display())); }
        let pw = read_secret("Master password: ");
        Unlocked::open(&vault_path, &pw, load_key().as_deref()).unwrap_or_else(|e| die(e))
    };
    let find = |u: &Unlocked, s: &str| -> u64 {
        let id: u64 = s.parse().unwrap_or_else(|_| die("id must be a number (see `pv list`)"));
        if u.vault.get(id).is_none() { die("no such entry"); }
        id
    };

    match cmd.as_str() {
        "init" => {
            if vault_path.exists() { die("vault already exists here"); }
            let no_key = args.iter().any(|a| a == "--no-key");
            let p1 = read_secret("New master password: ");
            if p1.chars().count() < 10 { die("master password must be at least 10 characters (use a passphrase)"); }
            let p2 = read_secret("Repeat master password: ");
            if p1 != p2 { die("passwords do not match"); }
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(e));
            let kf = if no_key { None } else {
                let k = if key_path.exists() { std::fs::read(&key_path).unwrap_or_else(|e| die(e)) } else {
                    let k = generate_keyfile().to_vec();
                    std::fs::write(&key_path, &k).unwrap_or_else(|e| die(e));
                    k
                };
                Some(k)
            };
            eprintln!("Deriving key (Argon2id, 64 MiB)...");
            Unlocked::create(&vault_path, &p1, kf.as_deref(), KdfParams::default()).unwrap_or_else(|e| die(e));
            println!("Vault created: {}", vault_path.display());
            if !no_key {
                println!("Key file    : {}  <- 2nd factor. BACK IT UP somewhere safe & offline.", key_path.display());
            }
        }
        "add" => {
            let mut u = open();
            let title = args.first().filter(|a| !a.starts_with("--")).cloned().unwrap_or_else(|| read_line("Title: "));
            let url = read_line("URL: ");
            let username = read_line("Username: ");
            let password = if let Some(i) = args.iter().position(|a| a == "--gen") {
                let n = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(20);
                let p = generate_password(n, true);
                println!("Generated password ({}): {p}", strength(&p));
                p
            } else { read_secret("Password: ") };
            let totp = read_line("2FA secret (base32, optional): ");
            let notes = read_line("Notes: ");
            let id = u.vault.add(Entry { title, url, username, password, totp, notes, ..Default::default() });
            u.save(&vault_path).unwrap_or_else(|e| die(e));
            println!("Saved entry #{id}");
        }
        "list" => {
            let u = open();
            let q = args.first().cloned().unwrap_or_default();
            for e in u.vault.search(&q) {
                println!("{:>4}  {}{:<28} {:<28} {}", e.id, if e.favorite { "★ " } else { "  " }, e.title, e.username, e.url);
            }
        }
        "get" => {
            let u = open();
            let id = find(&u, args.first().map(String::as_str).unwrap_or_else(|| usage()));
            let e = u.vault.get(id).unwrap();
            println!("Title   : {}\nURL     : {}\nUsername: {}", e.title, e.url, e.username);
            if args.iter().any(|a| a == "--show") { println!("Password: {}", e.password); }
            else { println!("Password: ••••••••  ({}; use --show)", strength(&e.password)); }
            if !e.notes.is_empty() { println!("Notes   : {}", e.notes); }
        }
        "totp" => {
            let u = open();
            let id = find(&u, args.first().map(String::as_str).unwrap_or_else(|| usage()));
            match totp_now(&u.vault.get(id).unwrap().totp) {
                Some((c, left)) => println!("{c}  (expires in {left}s)"),
                None => die("this entry has no valid 2FA secret"),
            }
        }
        "rm" => {
            let mut u = open();
            let id = find(&u, args.first().map(String::as_str).unwrap_or_else(|| usage()));
            u.vault.remove(id).unwrap_or_else(|e| die(e));
            u.save(&vault_path).unwrap_or_else(|e| die(e));
            println!("Deleted #{id}");
        }
        "gen" => {
            let n = args.iter().find_map(|a| a.parse().ok()).unwrap_or(20);
            let p = generate_password(n, !args.iter().any(|a| a == "--nosym"));
            println!("{p}   ({})", strength(&p));
        }
        "passwd" => {
            let mut u = open();
            let p1 = read_secret("New master password: ");
            if p1.chars().count() < 10 { die("master password must be at least 10 characters"); }
            if p1 != read_secret("Repeat: ") { die("passwords do not match"); }
            let kf = load_key();
            u.change_password(&p1, if u.uses_keyfile() { kf.as_deref() } else { None }).unwrap_or_else(|e| die(e));
            u.save(&vault_path).unwrap_or_else(|e| die(e));
            println!("Master password changed.");
        }
        _ => usage(),
    }
}
