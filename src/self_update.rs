//! Zero-dependency GitHub Releases self-update and 24h background auto-update (on by default).
//!
//! System `curl` / `tar` (or PowerShell / `.NET` on Windows) only move bytes. This module verifies
//! the full FIPS 180-4 SHA-256 digest in pure Rust against `SHA256SUMS`, rejects symlinks, reparse
//! points, and path traversal before unpacking, proves the candidate binary executes (`--ztree-version`
//! — automatically falling back from `-gnu` to pure-static `-musl` on older Debian/RHEL systems),
//! and atomically swaps `ztree` + `zwt` in place. Staging lives strictly inside `~/.cache/ztree`,
//! never `/tmp`.

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    sys::{
        atomic_write_private, create_private_dir_all, env_path, hex_lower, is_safe_non_tmp_path,
        is_symlink_or_reparse, is_ztree_self_binary, user_home_dir, ztree_root_dir,
    },
    tools::VERSION,
};

const DEFAULT_REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const STAMP: &str = "autoupdate.stamp";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
pub const STALE_AFTER: Duration = Duration::from_secs(600);
const EXE: &str = env::consts::EXE_SUFFIX;
const CURL: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

/// Published release targets; `-gnu` precedes `-musl` so older Debian/Ubuntu/RHEL hosts whose
/// `glibc` predates the build runner automatically fall back to the pure-static `-musl` binary!
const RELEASE_TARGETS: &str = "\
    x86_64-unknown-linux-gnu x86_64-unknown-linux-musl \
    aarch64-unknown-linux-gnu aarch64-unknown-linux-musl \
    x86_64-apple-darwin aarch64-apple-darwin \
    x86_64-pc-windows-msvc aarch64-pc-windows-msvc";

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

fn env_bool(key: &str) -> Option<bool> {
    parse_bool(&env::var_os(key)?.to_string_lossy())
}

fn resolve_repo_url() -> Result<String, String> {
    if let Ok(slug) = env::var("ZTREE_REPO_SLUG") {
        let s = slug.trim();
        if s.is_empty() {
            return Ok(DEFAULT_REPO_URL.to_string());
        }
        if !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
            || s.matches('/').count() != 1
            || s.starts_with('/')
            || s.ends_with('/')
        {
            return Err(format!("invalid ZTREE_REPO_SLUG '{s}' (expected owner/repo)"));
        }
        return Ok(format!("https://github.com/{s}"));
    }
    Ok(DEFAULT_REPO_URL.to_string())
}

fn modified_within(path: &Path, window: Duration) -> Option<bool> {
    let mtime = fs::symlink_metadata(path).ok()?.modified().ok()?;
    let elapsed = SystemTime::now().duration_since(mtime).unwrap_or(Duration::ZERO);
    Some(elapsed < window)
}

fn read_small_regular_file(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&m) || !m.file_type().is_file() {
        return Err(io::Error::new(ErrorKind::InvalidData, "not a regular file"));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take((cap + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds size cap"));
    }
    Ok(buf)
}

fn ztree_config_dir() -> Option<PathBuf> {
    if let Some(dir) = env_path("ZTREE_CONFIG_DIR").filter(|p| is_safe_non_tmp_path(p)) {
        return Some(dir);
    }
    #[cfg(windows)]
    if let Some(appdata) = env_path("APPDATA").filter(|p| p.is_absolute()) {
        return Some(appdata.join("ztree"));
    }
    let xdg = env_path("XDG_CONFIG_HOME").filter(|p| is_safe_non_tmp_path(p));
    Some(
        xdg.or_else(|| Some(user_home_dir().filter(|p| is_safe_non_tmp_path(p))?.join(".config")))?
            .join("ztree"),
    )
}

pub fn autoupdate_config_path() -> Option<PathBuf> {
    Some(ztree_config_dir()?.join("autoupdate"))
}

fn autoupdate_policy() -> (bool, &'static str) {
    if env_bool("ZTREE_NO_AUTO_UPDATE") == Some(true) {
        return (false, "ZTREE_NO_AUTO_UPDATE");
    }
    if let Some(on) = env_bool("ZTREE_AUTO_UPDATE") {
        return (on, "ZTREE_AUTO_UPDATE");
    }
    let Some(cfg) = autoupdate_config_path() else {
        return (false, "no config directory");
    };
    match read_small_regular_file(&cfg, 256) {
        Ok(raw) => match parse_bool(&String::from_utf8_lossy(&raw)) {
            Some(on) => (on, "config file"),
            None => (false, "unrecognized config file"),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (true, "default"),
        Err(_) => (false, "unreadable config file"),
    }
}

pub fn is_autoupdate_enabled() -> bool {
    autoupdate_policy().0
}

fn lower_slash_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_ascii_lowercase()
}

pub fn is_package_managed_binary(exe: &Path) -> bool {
    const PREFIXES: &str = "/nix/store/ /opt/homebrew/ /usr/bin/ /bin/ /sbin/ /usr/sbin/";
    const PARTS: &str = "/cellar/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ \
        /microsoft/winget/";
    let canon = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = lower_slash_path(&canon);
    if PREFIXES.split_ascii_whitespace().any(|p| s.starts_with(p))
        || PARTS.split_ascii_whitespace().any(|p| s.contains(p))
    {
        return true;
    }
    canon
        .parent()
        .and_then(Path::parent)
        .and_then(|root| read_small_regular_file(&root.join(".crates.toml"), 262_144).ok())
        .is_some_and(|raw| String::from_utf8_lossy(&raw).contains("zentree "))
}

fn is_build_artifact(exe: &Path) -> bool {
    if lower_slash_path(exe)
        .split_once("/target/")
        .is_some_and(|(_, r)| r.contains("debug/") || r.contains("release/"))
    {
        return true;
    }
    exe.parent().is_some_and(|p| p.join("deps").is_dir() && p.join(".fingerprint").is_dir())
}

pub fn doctor_autoupdate_summary(exe: &Path) -> String {
    if is_package_managed_binary(exe) {
        return "off (installed by a package manager; update through it)".into();
    }
    if is_build_artifact(exe) {
        return "off (local build output)".into();
    }
    let (on, why) = autoupdate_policy();
    if on {
        format!("on ({why}; checks GitHub Releases every 24h, `ztree --auto-update off` to stop)")
    } else {
        format!("off ({why}; `ztree --auto-update on` to enable)")
    }
}

/// `ztree --auto-update [on | off | status]`.
pub fn run_autoupdate_cli(args: &[OsString]) -> i32 {
    const USAGE: &str = "usage: ztree --auto-update [on | off | status]";
    let mode = match args {
        [] => "status".into(),
        [one] => one.to_string_lossy(),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let Some(cfg) = autoupdate_config_path() else {
        eprintln!("ztree auto-update: cannot resolve a safe config directory (is HOME set?)");
        return 1;
    };
    let shown = cfg.display();
    let on = match mode.as_ref() {
        "on" | "enable" | "--enable" => true,
        "off" | "disable" | "--disable" => false,
        "status" | "--status" => {
            let exe = env::current_exe().unwrap_or_default();
            let exe = fs::canonicalize(&exe).unwrap_or(exe);
            println!(
                "ztree auto-update: {}\n  config file: {shown}",
                doctor_autoupdate_summary(&exe)
            );
            return 0;
        }
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let body: &[u8] = if on { b"on\n" } else { b"off\n" };
    if let Err(e) = atomic_write_private(&cfg, "autoupd", body, false) {
        eprintln!("ztree auto-update: cannot write {shown}: {e}");
        return 1;
    }
    if on && let Some(root) = ztree_root_dir() {
        let _ = fs::remove_file(root.join(STAMP));
    }
    let mut msg = format!("ztree auto-update turned {} ({shown})", if on { "on" } else { "off" });
    let (effective, why) = autoupdate_policy();
    if effective != on {
        let _ = write!(msg, "\nnote: {why} is set in this environment and overrides it");
    }
    println!("{msg}");
    0
}

fn touch_stamp(root: &Path) -> io::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    atomic_write_private(&root.join(STAMP), "stamp", format!("{now}\n").as_bytes(), false)
}

fn claim_daily_slot(root: &Path) -> bool {
    let lock = root.join("autoupdate.lock");
    if modified_within(&lock, STALE_AFTER) == Some(false) {
        let _ = fs::remove_file(&lock);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    if create_private_dir_all(root).is_err() || opts.open(&lock).is_err() {
        return false;
    }
    let won = modified_within(&root.join(STAMP), CHECK_INTERVAL) != Some(true)
        && touch_stamp(root).is_ok();
    let _ = fs::remove_file(&lock);
    won
}

fn background_updatable_exe() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    if is_build_artifact(&exe) || !is_safe_non_tmp_path(&exe) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let dir = std::ffi::CString::new(exe.parent()?.as_os_str().as_bytes()).ok()?;
        if fs::metadata(&exe).ok()?.uid() != crate::sys::euid()
            || unsafe { libc::access(dir.as_ptr(), libc::W_OK) } != 0
        {
            return None;
        }
    }
    Some(exe)
}

/// Spawns a detached `ztree --update --quiet-auto` at most once per 24h without blocking the caller.
pub fn maybe_spawn_background_autoupdate() {
    const SKIP_ENV: &str = "CI RUST_TEST_THREADS NEXTEST NEXTEST_RUN_ID CARGO_MANIFEST_DIR \
        ZTREE_BYPASS ZTREE_AUTOUPDATE_CHILD ZTREE_HELD_REPO_LOCKS ZTREE_HELD_WS_LOCKS";
    if cfg!(test) || cfg!(not(any(unix, windows))) {
        return;
    }
    let Some(root) = ztree_root_dir() else {
        return;
    };
    // Fast path: 1 `stat` on `~/.cache/ztree/autoupdate.stamp` in the common (< 24h) case.
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || SKIP_ENV.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    if !is_autoupdate_enabled() || env::current_exe().is_ok_and(|e| is_package_managed_binary(&e)) {
        if env_bool("ZTREE_NO_AUTO_UPDATE") != Some(true) && env_bool("ZTREE_AUTO_UPDATE").is_none()
        {
            let _ = claim_daily_slot(&root);
        }
        return;
    }
    let Some(exe) = background_updatable_exe() else {
        if !env::current_exe().is_ok_and(|e| is_build_artifact(&e)) {
            let _ = claim_daily_slot(&root);
        }
        return;
    };
    if !claim_daily_slot(&root) {
        return;
    }
    let mut cmd = Command::new(exe);
    cmd.current_dir(&root)
        .env("ZTREE_AUTOUPDATE_CHILD", "1")
        .env("ZTREE_NO_STATS", "1")
        .args(["--update", "--quiet-auto"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        let _ = cmd.spawn();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
        let _ = crate::sys::spawn_detached_windows(&mut cmd);
    }
}

/// Pure-Rust streaming FIPS 180-4 SHA-256 over a file (`64 KiB` stack buffer, `0` external CLI
/// dependencies — works identically on Linux, macOS, FreeBSD, NetBSD, illumos, and Windows 7–11).
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    sha256_reader_hex(&mut file)
}

pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut cursor = io::Cursor::new(bytes);
    sha256_reader_hex(&mut cursor).expect("in-memory SHA-256")
}

fn sha256_reader_hex<R: Read>(reader: &mut R) -> io::Result<String> {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let compress = |st: &mut [u32; 8], blk: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(blk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    };

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut rem_blk = [0u8; 64];
    let mut rem_len = 0usize;
    let mut total_bytes = 0u64;
    let mut io_buf = [0u8; 65_536];
    loop {
        let n = match reader.read(&mut io_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total_bytes = total_bytes
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "SHA-256 length overflow"))?;
        let mut slice = &io_buf[..n];
        if rem_len > 0 {
            let take = (64 - rem_len).min(slice.len());
            rem_blk[rem_len..rem_len + take].copy_from_slice(&slice[..take]);
            rem_len += take;
            slice = &slice[take..];
            if rem_len < 64 {
                continue;
            }
            compress(&mut state, &rem_blk);
        }
        let (chunks, tail) = slice.as_chunks::<64>();
        for ch in chunks {
            compress(&mut state, ch);
        }
        rem_blk[..tail.len()].copy_from_slice(tail);
        rem_len = tail.len();
    }
    rem_blk[rem_len] = 0x80;
    rem_len += 1;
    if rem_len > 56 {
        rem_blk[rem_len..64].fill(0);
        compress(&mut state, &rem_blk);
        rem_len = 0;
    }
    rem_blk[rem_len..56].fill(0);
    rem_blk[56..64].copy_from_slice(&(total_bytes * 8).to_be_bytes());
    compress(&mut state, &rem_blk);
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    Ok(hex_lower(&out))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PreIdent {
    Number(u64),
    Word(String),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SemverKey {
    core: [u64; 3],
    is_release: bool,
    pre: Vec<PreIdent>,
}

fn parse_semver(raw: &str) -> Option<SemverKey> {
    let idents_ok = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let t = raw.strip_prefix('v').unwrap_or(raw);
    let (rest, build) = t.split_once('+').map_or((t, None), |(r, b)| (r, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    if t.len() > 64 || [build, pre].into_iter().flatten().any(|s| !idents_ok(s)) {
        return None;
    }
    let nums = core.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
    let ident = |s: &str| s.parse().map_or_else(|_| PreIdent::Word(s.into()), PreIdent::Number);
    let pre_idents = pre.map_or_else(Vec::new, |p| p.split('.').map(ident).collect());
    Some(SemverKey { core: nums.try_into().ok()?, is_release: pre.is_none(), pre: pre_idents })
}

pub fn is_valid_release_tag(tag: &str) -> bool {
    parse_semver(tag).is_some()
}

fn lookup_expected_sha256(sums: &str, archive: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, file) = line.trim().split_once([' ', '\t'])?;
        let hit = file.trim_start_matches([' ', '\t', '*']) == archive
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit());
        hit.then(|| hash.to_ascii_lowercase())
    })
}

fn extract_json_tag_name(json: &str) -> Option<&str> {
    json.split("\"tag_name\"").skip(1).find_map(|rest| {
        let val = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        val.split_once('"').map(|(tag, _)| tag).filter(|t| is_valid_release_tag(t))
    })
}

fn extract_tag_from_url(url: &str) -> Option<&str> {
    let (_, tag) = url.trim().split(['?', '#']).next()?.rsplit_once("/releases/tag/")?;
    Some(tag.trim_end_matches('/')).filter(|t| is_valid_release_tag(t))
}

#[cfg(any(not(windows), test))]
fn is_safe_archive_entry(entry: &str) -> bool {
    !entry.is_empty()
        && !entry.starts_with(['/', '\\', ' '])
        && !entry.contains(':')
        && !entry.bytes().any(|b| b < 0x20)
        && !entry.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

fn release_targets() -> Result<Vec<&'static str>, String> {
    let (os, mut arch) = (env::consts::OS, env::consts::ARCH);
    if (os, arch) == ("macos", "x86_64")
        && run(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]))
            .is_some_and(|o| o.trim() == "1")
    {
        arch = "aarch64";
    }
    let native = match os {
        "linux" if cfg!(target_env = "musl") => format!("{arch}-unknown-linux-musl"),
        "linux" => format!("{arch}-unknown-linux-"),
        "macos" => format!("{arch}-apple-darwin"),
        _ => format!("{arch}-pc-{os}-msvc"),
    };
    let want = env::var("ZTREE_UPDATE_TARGET").unwrap_or(native);
    let hits: Vec<_> =
        RELEASE_TARGETS.split_ascii_whitespace().filter(|t| t.starts_with(want.trim())).collect();
    if hits.is_empty() || want.trim().is_empty() {
        return Err(format!(
            "no prebuilt release for '{want}'; build from source with `cargo install --git {DEFAULT_REPO_URL}`"
        ));
    }
    Ok(hits)
}

fn run(cmd: &mut Command) -> Option<String> {
    let out =
        cmd.env("LC_ALL", "C").env_remove("TAR_OPTIONS").stdin(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn powershell(script: &str) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    cmd
}

/// Downloads over HTTPS only (`file://` is permitted strictly for local/offline release tests).
fn download(url: &str, dest: &Path) -> Result<(), String> {
    const TOOLS: [(bool, &str, &str); 4] = [
        (true, CURL, "-fsSL --proto =https --tlsv1.2 --connect-timeout 10 --max-time 180 -o"),
        (cfg!(unix), "wget", "-q --https-only -T 30 -O"),
        (cfg!(any(target_os = "freebsd", target_os = "dragonfly")), "fetch", "-q -T 30 -o"),
        (cfg!(target_os = "openbsd"), "ftp", "-V -o"),
    ];
    if let Some(local) = url.strip_prefix("file://") {
        let local = if cfg!(windows) { local.trim_start_matches('/') } else { local };
        return fs::copy(local, dest).map(drop).map_err(|e| format!("cannot read {local}: {e}"));
    }
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS update URL: {url}"));
    }
    let fetched = TOOLS.into_iter().filter(|t| t.0).any(|(_, tool, args)| {
        run(Command::new(tool).args(args.split_ascii_whitespace()).arg(dest).arg(url)).is_some()
    });
    #[cfg(windows)]
    let fetched = fetched
        || {
            // Numeric `3072` enables TLS 1.2 even on older Windows 7/8/Server 2012 (.NET 4.0 / PS 2.0-3.0)
            // where `[Net.SecurityProtocolType]::Tls12` enum member was not yet defined, and `WebClient`
            // backs up `Invoke-WebRequest` on PowerShell < 3.0!
            const PS_GET: &str = r"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
            if (Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue) {
                Invoke-WebRequest -UseBasicParsing -Headers @{'User-Agent'='ztree-updater'} -TimeoutSec 180 -Uri $env:ZTREE_UPD_URL -OutFile $env:ZTREE_UPD_OUT
            } else {
                $wc = New-Object Net.WebClient
                $wc.Headers.Add('User-Agent', 'ztree-updater')
                $wc.DownloadFile($env:ZTREE_UPD_URL, $env:ZTREE_UPD_OUT)
            }";
            run(powershell(PS_GET).env("ZTREE_UPD_URL", url).env("ZTREE_UPD_OUT", dest)).is_some()
        };
    if fetched { Ok(()) } else { Err(format!("download failed: {url}")) }
}

fn latest_release_tag(repo_url: &str, staging: &Path) -> Result<String, String> {
    if let Ok(tag) = env::var("ZTREE_UPDATE_LATEST_TAG") {
        let tag = Some(tag.trim().to_owned()).filter(|t| is_valid_release_tag(t));
        return tag.ok_or_else(|| "ZTREE_UPDATE_LATEST_TAG is not a valid release tag".into());
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut head = Command::new(CURL);
    head.args(["-fsSLI", "--proto", "=https", "--tlsv1.2", "--max-time", "20", "-o", null])
        .args(["-w", "%{url_effective}"])
        .arg(format!("{repo_url}/releases/latest"));
    if let Some(tag) = run(&mut head).as_deref().and_then(extract_tag_from_url) {
        return Ok(tag.to_owned());
    }
    let api = repo_url.replace("https://github.com/", "https://api.github.com/repos/");
    let json = staging.join("latest.json");
    download(&format!("{api}/releases/latest"), &json)?;
    let body = fs::read(&json).map_err(|e| e.to_string())?;
    extract_json_tag_name(&String::from_utf8_lossy(&body))
        .map(str::to_owned)
        .ok_or_else(|| "GitHub returned no usable release tag".into())
}

struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sweep_stale_update_dirs(root: &Path) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if name.to_string_lossy().starts_with("update-tmp.")
            && modified_within(&ent.path(), STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_dir_all(ent.path());
        }
    }
}

#[cfg(windows)]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    // `.NET 4.5+` `ZipFile` first (standard on Win 8/8.1/10/11 & Server 2012+), with recursive-counted
    // + exclusive-read-handle verified `Shell.Application` fallback for stock Windows 7 `.NET 3.5/4.0`!
    const PS_UNZIP: &str = r"$ErrorActionPreference = 'Stop'
        $zipPath = [IO.Path]::GetFullPath($env:ZTREE_UPD_ZIP)
        $dstPath = [IO.Path]::GetFullPath($env:ZTREE_UPD_DEST)
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            $z = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
            try { foreach ($e in $z.Entries) {
                if ($e.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') { throw 'unsafe entry' }
            } } finally { $z.Dispose() }
            [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $dstPath)
        } catch {
            if ($_.Exception.Message -eq 'unsafe entry') { throw }
            function Inspect-ZipFolder($f) {
                $cnt = 0
                foreach ($it in $f.Items()) {
                    if ($it.Name -match '^[\\/ ]|:|\.\.') { throw 'unsafe entry' }
                    $cnt = $cnt + 1
                    if ($it.IsFolder) {
                        $sub = $it.GetFolder
                        if ($sub) { $cnt = $cnt + (Inspect-ZipFolder $sub) }
                    }
                }
                return $cnt
            }
            $sh = New-Object -ComObject Shell.Application
            $ns = $sh.NameSpace($zipPath)
            $dstNs = $sh.NameSpace($dstPath)
            if ((-not $ns) -or (-not $dstNs)) { throw 'cannot open zip' }
            $wantTotal = Inspect-ZipFolder $ns
            $dstNs.CopyHere($ns.Items(), 0x14)
            $deadline = (Get-Date).AddSeconds(60)
            while ((Get-Date) -lt $deadline) {
                $items = @(Get-ChildItem -LiteralPath $dstPath -Recurse -Force -ErrorAction SilentlyContinue)
                $exe = $items | Where-Object { $_.Name -eq 'ztree.exe' -and -not $_.PSIsContainer } | Select-Object -First 1
                if (($items.Count -ge $wantTotal) -and $exe -and ($exe.Length -gt 0)) {
                    try {
                        $fs = [IO.File]::Open($exe.FullName, 'Open', 'Read', 'None')
                        $fs.Dispose()
                        break
                    } catch {}
                }
                Start-Sleep -Milliseconds 50
            }
            $finalItems = @(Get-ChildItem -LiteralPath $dstPath -Recurse -Force -ErrorAction SilentlyContinue)
            if ($finalItems.Count -lt $wantTotal) { throw 'zip unpack timeout' }
        }";
    run(powershell(PS_UNZIP).env("ZTREE_UPD_ZIP", archive).env("ZTREE_UPD_DEST", dest))
        .map(drop)
        .ok_or_else(|| "refusing release archive: unsafe entries or corrupt zip".into())
}

#[cfg(not(windows))]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let list = |flags: &str| {
        run(Command::new("tar").arg(flags).arg(archive))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "release archive is corrupt or `tar` is unavailable".to_string())
    };
    if !list("-tvzf")?.lines().all(|l| l.starts_with(['-', 'd'])) {
        return Err(
            "refusing release archive: it contains symlinks, hardlinks, or special files".into()
        );
    }
    if !list("-tzf")?.lines().all(is_safe_archive_entry) {
        return Err("refusing release archive: it contains unsafe paths".into());
    }
    run(Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(dest))
        .map(drop)
        .ok_or_else(|| "cannot unpack release archive".into())
}

fn only_files_and_dirs(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut rd| {
        rd.all(|ent| {
            let Ok(e) = ent else { return false };
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else { return false };
            if is_symlink_or_reparse(&m) {
                return false;
            }
            m.file_type().is_file() || (m.file_type().is_dir() && only_files_and_dirs(&p))
        })
    })
}

fn stage_target(
    (base, ver, target): (&str, &str, &str),
    sums: &str,
    staging: &Path,
) -> Result<Result<PathBuf, String>, String> {
    let ext = if target.contains("windows") { "zip" } else { "tar.gz" };
    let stem = format!("zentree-{ver}-{target}");
    let versioned_name = format!("{stem}.{ext}");
    let flat_name = format!("ztree-{target}.{ext}");
    let (name, want) = if let Some(w) = lookup_expected_sha256(sums, &versioned_name) {
        (versioned_name, w)
    } else if let Some(w) = lookup_expected_sha256(sums, &flat_name) {
        (flat_name, w)
    } else {
        return Ok(Err(format!("SHA256SUMS has no entry for {versioned_name}")));
    };
    let (archive, unpacked) = (staging.join(&name), staging.join(target));
    download(&format!("{base}/{name}"), &archive)?;
    let got = sha256_file_hex(&archive).map_err(|e| format!("cannot read {name}: {e}"))?;
    if got != want {
        return Err(format!("SHA-256 mismatch for {name}: expected {want}, got {got}"));
    }
    create_private_dir_all(&unpacked).map_err(|e| e.to_string())?;
    unpack_archive(&archive, &unpacked)?;
    if !only_files_and_dirs(&unpacked) {
        return Err(format!("refusing {name}: unpacked links or reparse points"));
    }
    let nested_bin = unpacked.join(&stem).join(format!("ztree{EXE}"));
    let flat_bin = unpacked.join(format!("ztree{EXE}"));
    let bin = if nested_bin.is_file() {
        nested_bin
    } else if flat_bin.is_file() {
        flat_bin
    } else {
        return Err(format!("{name} does not contain ztree{EXE}"));
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o755));
    }
    let mut probe = Command::new(&bin);
    probe.env_remove("ZTREE_BYPASS").env("ZTREE_NO_STATS", "1").env("ZTREE_NO_AUTO_UPDATE", "1");
    let runs = run(probe.arg("--ztree-version")).is_some();
    Ok(if runs {
        Ok(bin)
    } else {
        Err(format!("the {target} build cannot execute on this host (trying static fallback)"))
    })
}

fn sweep_retired_binaries(dir: &Path) {
    const OURS: &str = ".ztree.new. .zwt.new. .git-ztree.new. .git-zwt.new. .git.new. \
        .ztree.exe.new. .zwt.exe.new. .git-ztree.exe.new. .git-zwt.exe.new. .git.exe.new. \
        ztree.exe.old. zwt.exe.old. git-ztree.exe.old. git-zwt.exe.old. git.exe.old.";
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if OURS.split_ascii_whitespace().any(|o| o == stem)
            && modified_within(&ent.path(), STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

fn replace_binary(src: &Path, dir: &Path, name: &str) -> Result<(), String> {
    let (dst, pid) = (dir.join(name), std::process::id());
    let tmp = dir.join(format!(".{name}.new.{pid}"));
    let _ = fs::remove_file(&tmp);
    let swap = || -> io::Result<()> {
        fs::copy(src, &tmp)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
        #[cfg(windows)]
        if dst.exists() {
            let old = dir.join(format!("{name}.old.{pid}"));
            let _ = fs::remove_file(&old);
            fs::rename(&dst, &old)?;
            if let Err(e) = fs::rename(&tmp, &dst) {
                let _ = fs::rename(&old, &dst);
                return Err(e);
            }
            let _ = fs::remove_file(&old);
            return Ok(());
        }
        fs::rename(&tmp, &dst)
    };
    swap().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dst.display())
    })
}

fn install_dir(force: bool) -> Result<PathBuf, String> {
    if let Some(dir) =
        env_path("ZTREE_UPDATE_INSTALL_DIR").or_else(|| env_path("ZTREE_INSTALL_DIR"))
    {
        return if is_safe_non_tmp_path(&dir) {
            Ok(dir)
        } else {
            Err(format!("unsafe or relative install directory: {}", dir.display()))
        };
    }
    let exe = env::current_exe().and_then(fs::canonicalize).map_err(|e| e.to_string())?;
    if !force && is_package_managed_binary(&exe) {
        return Err(format!(
            "{} was installed by a package manager; update through it, or pass --force",
            exe.display()
        ));
    }
    exe.parent()
        .filter(|d| is_safe_non_tmp_path(d))
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot resolve safe parent folder for running ztree executable".into())
}

fn perform_update(check_only: bool, force: bool) -> Result<String, String> {
    let repo_url = resolve_repo_url()?;
    let root = ztree_root_dir().ok_or("cannot resolve a private ~/.cache/ztree directory")?;
    sweep_stale_update_dirs(&root);
    let staging = Staging(root.join(format!("update-tmp.{}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0)
        .map_err(|e| format!("cannot stage in {}: {e}", root.display()))?;
    let tag = latest_release_tag(&repo_url, &staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    let newer = parse_semver(ver) > parse_semver(VERSION);
    let _ = touch_stamp(&root);
    if !newer && (check_only || !force) {
        return Ok(format!("ztree {VERSION} is up to date (latest release: {ver})"));
    }
    if check_only {
        return Ok(format!("Update available: ztree {VERSION} -> {ver} (run `ztree --update`)"));
    }

    let dir = install_dir(force)?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let base = env::var("ZTREE_UPDATE_BASE_URL")
        .unwrap_or_else(|_| format!("{repo_url}/releases/download/{tag}"));
    let sums_file = staging.0.join("SHA256SUMS");
    download(&format!("{base}/SHA256SUMS"), &sums_file)?;
    let sums = fs::read_to_string(&sums_file).map_err(|e| format!("bad SHA256SUMS: {e}"))?;
    let (mut targets, mut reasons) = (release_targets()?.into_iter(), Vec::new());
    let new_bin = loop {
        let Some(target) = targets.next() else {
            return Err(reasons.join("; "));
        };
        match stage_target((&base, ver, target), &sums, &staging.0)? {
            Ok(bin) => break bin,
            Err(why) => reasons.push(why),
        }
    };

    sweep_retired_binaries(&dir);
    let mut updated_companions = Vec::new();
    // Replace any copied/hardlinked companion shims (`zwt.exe`, `git-ztree`, `git`) BEFORE `ztree`
    // (Unix symlinks pointing at `ztree` automatically resolve to the newly swapped `ztree`).
    for stem in ["zwt", "git-ztree", "git-zwt", "git"] {
        let name = format!("{stem}{EXE}");
        let shim = dir.join(&name);
        let is_copied_self = fs::symlink_metadata(&shim)
            .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_file())
            && is_ztree_self_binary(&shim);
        if is_copied_self {
            replace_binary(&new_bin, &dir, &name)?;
            updated_companions.push(name);
        }
    }
    let ztree_name = format!("ztree{EXE}");
    replace_binary(&new_bin, &dir, &ztree_name)?;
    let _ = crate::sys::fsync_dir(&dir);
    let also = if updated_companions.is_empty() {
        String::new()
    } else {
        format!(" + {}", updated_companions.join(", "))
    };
    Ok(format!(
        "Updated ztree {VERSION} -> {ver} in {} ({ztree_name}{also}, SHA-256 verified)",
        dir.display()
    ))
}

/// `ztree --update [--check] [--force] [--quiet-auto]`.
pub fn run_update_cli(args: &[OsString]) -> i32 {
    const FLAGS: [&str; 3] = ["--check", "--force", "--quiet-auto"];
    for a in args {
        if !FLAGS.iter().any(|f| a == f) {
            eprintln!("usage: ztree --update [--check] [--force]");
            return 2;
        }
    }
    let [check, force, quiet] = FLAGS.map(|f| args.iter().any(|a| a == f));
    match perform_update(check, force) {
        _ if quiet => 0,
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("ztree update: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_semver_and_archive_safety_invariants() {
        let cases: &[(&[u8], &str)] = &[
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (data, want) in cases {
            assert_eq!(sha256_bytes_hex(data), *want);
        }
        assert_eq!(
            sha256_bytes_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        let scratch = crate::confinement::TestScratchDir::create("sha256-vecs").unwrap();
        for len in [55usize, 56, 57, 63, 64, 65, 127, 128, 65_535, 65_536, 65_537, 131_079] {
            let payload: Vec<u8> = (0..len).map(|k| (k.wrapping_mul(31) & 0xff) as u8).collect();
            let bp = scratch.path().join(format!("b_{len}.bin"));
            fs::write(&bp, &payload).unwrap();
            let got = sha256_file_hex(&bp).unwrap();
            assert_eq!(got, sha256_bytes_hex(&payload));
        }

        let order = ["0.1.0-rc.2", "0.1.0-rc.10", "v0.1.0", "0.1.1+b.1", "0.2.0", "1.0.0"];
        assert!(order.windows(2).all(|w| parse_semver(w[0]) < parse_semver(w[1])));
        assert!(order.into_iter().all(is_valid_release_tag));
        let bad = ["", "v1.2", "1.2.3.4", "1.2.3-", "1.2.3+", "v1.0.0/../../x", "1..2", "1.2.x"];
        assert!(!bad.into_iter().any(is_valid_release_tag));

        let json = r#"{"body":"\"tag_name\":\"v9.9.9\"","tag_name" : "v0.2.0"}"#;
        assert_eq!(extract_json_tag_name(json), Some("v0.2.0"));
        assert_eq!(
            extract_tag_from_url(
                "https://github.com/PedroACFerreira/ZenTree/releases/tag/v0.2.0?a#b"
            ),
            Some("v0.2.0")
        );
        assert!(is_safe_archive_entry("zentree-0.2.0-x86_64-unknown-linux-gnu/ztree"));
        let bad_paths = ["/etc/passwd", "a/../../b", " ../x", "C:\\x", "..", ""];
        assert!(!bad_paths.into_iter().any(is_safe_archive_entry));
        assert!(is_package_managed_binary(Path::new(r"C:\ProgramData\chocolatey\bin\ztree.exe")));
        assert!(!is_package_managed_binary(Path::new("/home/alice/.local/bin/ztree")));
        assert!(is_build_artifact(Path::new("/w/target/x86_64-unknown-linux-musl/release/ztree")));
    }
}
