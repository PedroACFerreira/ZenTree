//! Cross-platform OS primitives, `0600`/`0700` private cache operations, `/tmp` & umbrella
//! guards, crash-safe `fsync` atomic writers, and loop-safe stock `git` binary resolution.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Embedded `.rodata` self-marker so `ztree` / `zwt` shims never recurse into themselves.
#[used]
pub static ZTREE_SELF_MARKER: [u8; 16] = *b"ZTREE_SELF_8E2B9";

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);

#[inline(always)]
pub fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

#[inline(always)]
pub fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn le_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[inline(always)]
pub fn be_u32_slice(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

#[cfg(unix)]
#[inline]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// True when running setuid, setgid, or `AT_SECURE`.
#[inline]
pub fn is_elevated_setid() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::getuid() != libc::geteuid()
            || libc::getgid() != libc::getegid()
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    unsafe {
        libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(not(unix))]
    false
}

#[inline]
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        is_elevated_setid() || euid() == 0
    }
    #[cfg(not(unix))]
    false
}

#[inline]
pub fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[inline]
pub fn now_epoch_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let (first, limit, mut off) = (needle[0], haystack.len() - needle.len() + 1, 0usize);
    while off < limit {
        #[cfg(unix)]
        let rel = unsafe {
            let base = haystack.as_ptr().add(off);
            let found = libc::memchr(base.cast(), i32::from(first), limit - off);
            (!found.is_null()).then(|| (found as usize) - (base as usize))
        };
        #[cfg(not(unix))]
        let rel = haystack[off..limit].iter().position(|&b| b == first);
        let Some(r) = rel else { return false };
        let idx = off + r;
        if &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        off = idx + 1;
    }
    false
}

pub fn path_from_os_bytes(raw: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    std::str::from_utf8(raw).ok().map(PathBuf::from)
}

pub fn os_bytes_from_path(p: &Path) -> &[u8] {
    p.as_os_str().as_encoded_bytes()
}

/// Hard-blocks `/tmp` and volatile RAM `tmpfs` prefixes (never call `std::env::temp_dir()`),
/// while permitting real external disks mounted at `/run/media/<user>/<volume>/...` on Fedora/Linux.
pub fn is_ramdisk_prefix(p: &Path) -> bool {
    if p.starts_with("/run/media") {
        // `/run/media` and `/run/media/<user>` are tmpfs mount umbrellas; `<volume>/...` (`>= 5`
        // components including `/`) is an actual mounted drive.
        return p.components().count() < 5;
    }
    const PREFIXES: &[&str] =
        &["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/run", "/var/run"];
    PREFIXES.iter().any(|x| p.starts_with(x))
}

/// Strips Windows extended-length verbatim prefixes (`\\?\C:\...` -> `C:\...` and
/// `\\?\UNC\srv\share` -> `\\srv\share`) unconditionally across all path lengths so `starts_with`
/// and `strip_prefix` never mismatch between `< 248`-char roots and `>= 248`-char junction targets
/// (raw Win32 `CreateFileW` callers re-apply `\\?\` via `encode_win32_verbatim_wide`).
pub fn strip_windows_verbatim_prefix(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = p.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{rest}"));
            }
            if let Some(rest) = s.strip_prefix(r"\\?\")
                && rest.len() >= 3
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b':'
                && (rest.as_bytes()[2] == b'\\' || rest.as_bytes()[2] == b'/')
            {
                return PathBuf::from(rest);
            }
        }
        p
    }
    #[cfg(not(windows))]
    {
        p
    }
}

/// Reads a Git pointer file (`.git` `gitdir: ...`, `.git/worktrees/<id>/gitdir`, or `commondir`)
/// as raw OS bytes, stripping AT MOST ONE trailing `\r?\n` so repository paths containing
/// non-UTF8 bytes (`0xE9`) or embedded newlines (`\n`) round-trip losslessly.
pub fn read_git_pointer_path(file_path: &Path, prefix: Option<&[u8]>) -> Option<PathBuf> {
    let raw = fs::read(file_path).ok()?;
    let mut s = raw.as_slice();
    if let Some(b) = s.strip_suffix(b"\n") {
        s = b.strip_suffix(b"\r").unwrap_or(b);
    }
    if let Some(pre) = prefix {
        s = s.strip_prefix(pre)?;
        while let Some((&first, rest)) = s.split_first() {
            if first == b' ' || first == b'\t' {
                s = rest;
            } else {
                break;
            }
        }
    }
    if s.is_empty() { None } else { path_from_os_bytes(s) }
}

#[cfg(windows)]
fn normalize_windows_lexical_abs(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf())
    };
    let mut lex = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pre) => lex.push(pre.as_os_str()),
            Component::RootDir => lex.push(r"\"),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = lex.pop();
            }
            Component::Normal(seg) => lex.push(seg),
        }
    }
    lex
}

#[cfg(windows)]
fn encode_win32_verbatim_wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let lex = normalize_windows_lexical_abs(p);
    let raw: Vec<u16> = lex.as_os_str().encode_wide().collect();
    if raw.len() < 240 || raw.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16])
    {
        let mut out = raw;
        out.push(0);
        return out;
    }
    let norm: Vec<u16> =
        raw.into_iter().map(|u| if u == b'/' as u16 { b'\\' as u16 } else { u }).collect();
    let is_unc = norm.starts_with(&[b'\\' as u16, b'\\' as u16]);
    let mut out = Vec::with_capacity(norm.len() + 10);
    if is_unc {
        out.extend_from_slice(&[
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ]);
        out.extend_from_slice(&norm[2..]);
    } else {
        out.extend_from_slice(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
        out.extend_from_slice(&norm);
    }
    out.push(0);
    out
}

/// Canonicalizes `p` and strips Windows extended-length verbatim prefixes (`\\?\C:\...` ->
/// `C:\...` and `\\?\UNC\srv\share` -> `\\srv\share` when within standard path limits) so
/// `.bat`/`.cmd` shims, NTFS junctions, and `.venv` path relocation work seamlessly on Windows MSVC.
pub fn canonicalize_portable(p: &Path) -> io::Result<PathBuf> {
    Ok(strip_windows_verbatim_prefix(fs::canonicalize(p)?))
}

/// Resolves symlinks in the deepest existing ancestor of `p`, re-attaching non-existent tail
/// components so symlinked parents (`~/link/sub` -> `~/.cache/kache/sub` or `/tmp/sub`) cannot
/// bypass protected-path or `/tmp` checks.
pub fn canonicalize_deepest_existing(p: &Path) -> PathBuf {
    fn resolve_rec(p: &Path, hops_left: usize) -> PathBuf {
        let mut tail = Vec::new();
        let mut cur = p;
        while fs::symlink_metadata(cur).is_err() {
            let Some(name) = cur.file_name() else {
                return p.to_path_buf();
            };
            tail.push(name.to_os_string());
            let Some(parent) = cur.parent() else {
                return p.to_path_buf();
            };
            cur = parent;
        }
        let mut resolved = match canonicalize_portable(cur) {
            Ok(r) => r,
            Err(_) => {
                // `cur` exists via `lstat` yet `canonicalize` failed (e.g. dangling symlink
                // pointing into `/tmp/nonexistent` or `~/.cache/kache/nonexistent`!): follow
                // `read_link(cur)` lexically so protected-path and `/tmp` guards CANNOT be bypassed!
                if hops_left > 0
                    && let Ok(tgt_raw) = fs::read_link(cur)
                {
                    let tgt = strip_windows_verbatim_prefix(tgt_raw);
                    let next = if tgt.is_absolute() {
                        tgt
                    } else if let Some(parent) = cur.parent() {
                        parent.join(tgt)
                    } else {
                        return p.to_path_buf();
                    };
                    resolve_rec(&next, hops_left - 1)
                } else if let (Some(parent), Some(leaf)) = (cur.parent(), cur.file_name()) {
                    resolve_rec(parent, hops_left).join(leaf)
                } else {
                    return p.to_path_buf();
                }
            }
        };
        for seg in tail.into_iter().rev() {
            resolved.push(seg);
        }
        resolved
    }
    resolve_rec(p, 16)
}

/// Checks both lexical path and deepest existing canonical ancestor against volatile `/tmp` mounts.
pub fn is_safe_non_tmp_path(p: &Path) -> bool {
    if !p.is_absolute() || is_ramdisk_prefix(p) {
        return false;
    }
    if p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return false;
    }
    !is_ramdisk_prefix(&canonicalize_deepest_existing(p))
}

/// Rejects root, system umbrellas, `$HOME` itself, `~/.cache`, `~/.cache/kache`, and live Canvas runtime.
pub fn is_protected_path(p: &Path) -> bool {
    if !is_safe_non_tmp_path(p) {
        return true;
    }
    let check_one = |cand: &Path| -> bool {
        let comps: Vec<_> = cand.components().collect();
        if comps.len() <= 2 {
            return true;
        }
        #[cfg(windows)]
        if let Some(std::path::Component::Normal(top)) = comps.get(2) {
            let t = top.to_string_lossy();
            if t.eq_ignore_ascii_case("windows")
                || t.eq_ignore_ascii_case("program files")
                || t.eq_ignore_ascii_case("program files (x86)")
                || t.eq_ignore_ascii_case("programdata")
                || t.eq_ignore_ascii_case("system volume information")
                || t.eq_ignore_ascii_case("$recycle.bin")
                || (comps.len() == 3 && t.eq_ignore_ascii_case("users"))
            {
                return true;
            }
        }
        if is_ramdisk_prefix(cand) {
            return true;
        }
        if let Some(home) = user_home_dir() {
            let hc = canonicalize_portable(&home).unwrap_or(home);
            if cand == hc
                || cand == hc.join("Desktop")
                || cand == hc.join("Desktop/Personal_Projects")
                || cand == hc.join(".cache")
                || cand == hc.join(".local")
                || cand == hc.join(".local/bin")
                || cand.starts_with(hc.join(".cache/kache"))
                || cand.starts_with(hc.join("Desktop/Personal_Projects/Canvas/app"))
                || cand.starts_with(hc.join("Desktop/Personal_Projects/Canvas/workspace"))
            {
                return true;
            }
            // Allow subpaths strictly inside a valid multi-segment user home directory (such as
            // FreeBSD `/usr/home/<user>` or CI `/var/lib/jenkins`) before `/usr/` & `/var/lib/`
            // system-umbrella checks!
            if hc.components().count() >= 3 && cand.starts_with(&hc) {
                return false;
            }
        }
        let s = cand.to_string_lossy();
        matches!(
            s.as_ref(),
            "/home"
                | "/Users"
                | "/usr"
                | "/var"
                | "/etc"
                | "/opt"
                | "/boot"
                | "/bin"
                | "/sbin"
                | "/lib"
                | "/lib64"
                | "/proc"
                | "/sys"
                | "/dev"
                | "/run"
                | "/run/media"
        ) || s.starts_with("/proc/")
            || s.starts_with("/sys/")
            || s.starts_with("/dev/")
            || (s.starts_with("/run/") && !s.starts_with("/run/media/"))
            || s.starts_with("/etc/")
            || s.starts_with("/usr/")
            || s.starts_with("/boot/")
            || s.starts_with("/bin/")
            || s.starts_with("/sbin/")
            || s.starts_with("/lib/")
            || s.starts_with("/lib64/")
            || s.starts_with("/var/lib/")
            || s.starts_with("/var/log/")
            || s.starts_with("/var/spool/")
    };
    if check_one(p) {
        return true;
    }
    check_one(&canonicalize_deepest_existing(p))
}

pub fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// Consistent boolean environment-flag parser: treats empty, `"0"`, `"false"`, `"no"`, `"off"`
/// (ASCII case-insensitive) as disabled, and any other non-empty value (`"1"`, `"true"`, `"yes"`,
/// `"on"`) as enabled.
pub fn env_flag_enabled(key: &str) -> bool {
    let Some(val) = env::var_os(key) else {
        return false;
    };
    let s = val.to_string_lossy();
    let t = s.trim();
    !(t.is_empty()
        || t == "0"
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off"))
}

pub fn user_home_dir() -> Option<PathBuf> {
    env_path("HOME")
        .filter(|p| p.is_absolute())
        .or_else(|| env_path("USERPROFILE").filter(|p| p.is_absolute()))
}

static CACHE_DIR_OVERRIDE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

pub fn set_cache_dir_override(dir: Option<PathBuf>) {
    if let Ok(mut g) = CACHE_DIR_OVERRIDE.lock() {
        *g = dir;
    }
}

/// Resolves the private `ZenTree` root directory (`~/.cache/ztree` or `ZTREE_CACHE_DIR`).
pub fn ztree_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Ok(g) = CACHE_DIR_OVERRIDE.lock()
        && let Some(ref ov) = *g
    {
        return is_safe_non_tmp_path(ov).then(|| ov.clone());
    }
    if let Some(custom) = env_path("ZTREE_CACHE_DIR") {
        // Fail closed when `ZTREE_CACHE_DIR` is explicitly set to `/tmp`, system roots, relative,
        // or symlinked: NEVER silently fall through to mutating the user's live `~/.cache/ztree`!
        if !is_safe_non_tmp_path(&custom) || is_protected_path(&custom) {
            return None;
        }
        #[cfg(unix)]
        if let Ok(dm) = fs::symlink_metadata(&custom)
            && (dm.file_type().is_symlink() || !dm.file_type().is_dir() || dm.uid() != euid())
        {
            return None;
        }
        return Some(custom);
    }
    static DEFAULT_ROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    DEFAULT_ROOT
        .get_or_init(|| {
            if let Some(xdg) = env_path("XDG_CACHE_HOME").filter(|p| is_safe_non_tmp_path(p)) {
                return Some(xdg.join("ztree"));
            }
            #[cfg(windows)]
            if let Some(la) = env_path("LOCALAPPDATA").filter(|p| is_safe_non_tmp_path(p)) {
                return Some(la.join("ztree"));
            }
            Some(user_home_dir().filter(|p| is_safe_non_tmp_path(p))?.join(".cache").join("ztree"))
        })
        .clone()
}

pub fn state_v1_dir() -> Option<PathBuf> {
    Some(ztree_root_dir()?.join("v1"))
}

pub fn leases_dir() -> Option<PathBuf> {
    Some(state_v1_dir()?.join("leases"))
}

pub fn workspaces_dir() -> Option<PathBuf> {
    Some(ztree_root_dir()?.join("workspaces"))
}

pub fn attic_dir() -> Option<PathBuf> {
    Some(ztree_root_dir()?.join("attic"))
}

/// Resolves a scratch directory strictly outside `/tmp`.
pub fn safe_scratch_dir() -> Option<PathBuf> {
    if let Some(td) = env_path("TMPDIR").filter(|p| is_safe_non_tmp_path(p)) {
        return Some(td);
    }
    if let Some(home) = user_home_dir().filter(|p| is_safe_non_tmp_path(p)) {
        return Some(home.join(".cache/scratch"));
    }
    ztree_root_dir().map(|r| r.join("scratch"))
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if !is_safe_non_tmp_path(dir) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing volatile or relative directory {}", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        if let Ok(m) = fs::symlink_metadata(dir) {
            if m.file_type().is_symlink() || !m.file_type().is_dir() || m.uid() != euid() {
                return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted private dir"));
            }
            if (m.permissions().mode() & 0o077) != 0 {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

pub fn open_nonblocking_ro(p: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    opts.open(p)
}

pub fn open_private_ro(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file())?;
    #[cfg(not(unix))]
    let _ = &m;
    #[cfg(unix)]
    {
        if m.uid() != euid() {
            return None;
        }
        if (m.permissions().mode() & 0o077) != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Some(f)
}

pub fn open_private_rw(path: &Path, truncate: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted private file"));
        }
        if (m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "non-regular private file"));
    }
    if truncate {
        f.set_len(0)?;
    }
    Ok(f)
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    let pid = std::process::id();
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "target missing parent"))?;
    let stem = target.file_name().and_then(|n| n.to_str()).unwrap_or("ztree");
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{stem}.{tag}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp slots"))
}

pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_RDONLY | libc::O_NOFOLLOW);
        let df = opts.open(dir)?;
        df.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

pub fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == ErrorKind::PermissionDenied && target.exists() => {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let retired = target.with_extension(format!("retire.{}.{seq}", std::process::id()));
            let _ = fs::remove_file(&retired);
            fs::rename(target, &retired)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&retired);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&retired, target);
                    Err(re)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Crash-atomically writes `payload` into a `0600` sibling temp file, optionally `fsync`s file
/// and parent directory, and atomically renames onto `target`.
pub fn atomic_write_private(
    target: &Path,
    tag: &str,
    payload: &[u8],
    durable_sync: bool,
) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let write_res =
        f.write_all(payload).and_then(|()| if durable_sync { f.sync_all() } else { Ok(()) });
    drop(f);
    let res = write_res.and_then(|()| atomic_replace_file(&tmp, target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        return res;
    }
    if durable_sync && let Some(parent) = target.parent() {
        let _ = fsync_dir(parent);
    }
    Ok(())
}

/// Validates a sandbox/workspace name: ASCII/UTF-8 safe slug without `/`, `\`, `..`, control chars, or leading `-`/`.`.
pub fn validate_workspace_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 96 {
        return Err("workspace name must be 1..=96 characters");
    }
    if name.starts_with('-') || name.starts_with('.') {
        return Err("workspace name must not start with '-' or '.'");
    }
    if name.ends_with('.') || name.ends_with(".lock") || name.contains("..") || name.contains("@{")
    {
        return Err("workspace name contains disallowed Git ref sequence");
    }
    for b in name.bytes() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err("workspace name may only contain [A-Za-z0-9._-]");
        }
    }
    let p = Path::new(name);
    if p.components().count() != 1 || !matches!(p.components().next(), Some(Component::Normal(_))) {
        return Err("workspace name must be a single path segment");
    }
    Ok(())
}

pub fn file_dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

/// Queries `(device_or_volume_id, inode_or_file_index)` without following leaf reparse/symlinks.
pub fn path_dev_ino(p: &Path) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        let m = fs::symlink_metadata(p)?;
        Ok((m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        type Handle = *mut core::ffi::c_void;
        const INVALID_HANDLE: Handle = (-1isize) as Handle;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            dw_file_attributes: u32,
            ft_creation_time: [u32; 2],
            ft_last_access_time: [u32; 2],
            ft_last_write_time: [u32; 2],
            dw_volume_serial_number: u32,
            n_file_size_high: u32,
            n_file_size_low: u32,
            n_number_of_links: u32,
            n_file_index_high: u32,
            n_file_index_low: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                sec: *mut core::ffi::c_void,
                disp: u32,
                flags: u32,
                tmpl: Handle,
            ) -> Handle;
            fn GetFileInformationByHandle(h: Handle, info: *mut ByHandleFileInformation) -> i32;
            fn CloseHandle(h: Handle) -> i32;
        }
        let wide = encode_win32_verbatim_wide(p);
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                7,
                std::ptr::null_mut(),
                3,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE {
            return Err(io::Error::last_os_error());
        }
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) != 0 };
        let err = io::Error::last_os_error();
        unsafe {
            let _ = CloseHandle(h);
        }
        if !ok {
            return Err(err);
        }
        let ino = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        Ok((info.dw_volume_serial_number as u64, ino))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fs::symlink_metadata(p)?;
        Ok((0, 0))
    }
}

pub fn is_ztree_self_binary(p: &Path) -> bool {
    const MAX_SCAN_BYTES: u64 = 128 * 1024 * 1024;
    let Ok(meta) = fs::symlink_metadata(p) else { return false };
    if !meta.file_type().is_file() || !(16..=MAX_SCAN_BYTES).contains(&meta.len()) {
        return false;
    }
    let Ok(mut f) = open_nonblocking_ro(p) else { return false };
    let (mut chunk, mut carry, mut total) = ([0u8; 64 * 1024], 0usize, 0u64);
    while total <= MAX_SCAN_BYTES {
        match f.read(&mut chunk[carry..]) {
            Ok(0) => return false,
            Ok(n) => {
                total += n as u64;
                let filled = carry + n;
                if contains_subslice(&chunk[..filled], &ZTREE_SELF_MARKER) {
                    return true;
                }
                let keep = filled.min(16);
                chunk.copy_within(filled - keep..filled, 0);
                carry = keep;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    false
}

#[inline]
fn meta_is_exec(m: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        m.is_file() && (m.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        m.is_file()
    }
}

/// Parses `"git version X.Y..."` into `(major, minor)`.
pub fn parse_git_version_tuple(ver_out: &str) -> Option<(u32, u32)> {
    let idx = ver_out.find("version ")?;
    let rest = ver_out[idx + "version ".len()..].trim_start();
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    Some((maj, min))
}

#[cfg(unix)]
fn maybe_upgrade_legacy_rhel_scl_git<F>(chosen: PathBuf, is_self: &F) -> PathBuf
where
    F: Fn(&Path, &fs::Metadata) -> bool,
{
    // Zero-subprocess fast check on 99.9% of hosts where `/opt/rh` does not exist!
    if (chosen == Path::new("/usr/bin/git") || chosen == Path::new("/bin/git"))
        && Path::new("/opt/rh").is_dir()
    {
        for scl in [
            "/opt/rh/rh-git227/root/usr/bin/git",
            "/opt/rh/rh-git218/root/usr/bin/git",
            "/opt/rh/rh-git29/root/usr/bin/git",
        ] {
            let sp = Path::new(scl);
            if let Ok(m) = fs::metadata(sp)
                && meta_is_exec(&m)
                && !is_self(sp, &m)
            {
                let old_ver = std::process::Command::new(&chosen)
                    .arg("--version")
                    .output()
                    .ok()
                    .and_then(|o| parse_git_version_tuple(&String::from_utf8_lossy(&o.stdout)));
                if old_ver.is_some_and(|v| v < (2, 5)) {
                    return sp.to_path_buf();
                }
                break;
            }
        }
    }
    chosen
}

/// Resolves a real `git` binary (or `zgit` wrapper) while never looping back into `ztree` itself.
pub fn resolve_git_binary() -> Option<PathBuf> {
    let self_exe = env::current_exe().ok();
    #[cfg(unix)]
    let self_id = self_exe.as_deref().and_then(|p| fs::metadata(p).ok()).map(|m| file_dev_ino(&m));
    let is_self = |cand: &Path, m: &fs::Metadata| -> bool {
        #[cfg(unix)]
        if self_id.is_some_and(|id| id == file_dev_ino(m)) {
            return true;
        }
        #[cfg(not(unix))]
        let _ = m;
        let cand_canon = canonicalize_portable(cand).ok();
        if self_exe
            .as_deref()
            .and_then(|me| canonicalize_portable(me).ok())
            .zip(cand_canon.as_ref())
            .is_some_and(|(a, b)| &a == b)
        {
            return true;
        }
        is_ztree_self_binary(cand_canon.as_deref().unwrap_or(cand))
    };

    if let Some(ov) = env_path("ZTREE_GIT_BIN")
        && let Ok(m) = fs::metadata(&ov)
        && meta_is_exec(&m)
        && !is_self(&ov, &m)
    {
        return Some(ov);
    }
    let bin_name = if cfg!(windows) { "git.exe" } else { "git" };
    let mut shim_fallback: Option<PathBuf> = None;
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if let Ok(m) = fs::metadata(&cand)
                && meta_is_exec(&m)
                && !is_self(&cand, &m)
            {
                let is_zgit_shim = canonicalize_portable(&cand)
                    .ok()
                    .and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .is_some_and(|n| n == "zgit" || n == "zgit.exe");
                if is_zgit_shim {
                    if shim_fallback.is_none() {
                        shim_fallback = Some(cand);
                    }
                    continue;
                }
                #[cfg(unix)]
                return Some(maybe_upgrade_legacy_rhel_scl_git(cand, &is_self));
                #[cfg(not(unix))]
                return Some(cand);
            }
        }
    }
    if let Some(shim) = shim_fallback {
        return Some(shim);
    }
    #[cfg(unix)]
    for fb in [
        "/opt/rh/rh-git227/root/usr/bin/git",
        "/opt/rh/rh-git218/root/usr/bin/git",
        "/opt/rh/rh-git29/root/usr/bin/git",
        "/usr/local/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/bin/git",
        "/bin/git",
    ] {
        let p = Path::new(fb);
        if let Ok(m) = fs::metadata(p)
            && meta_is_exec(&m)
            && !is_self(p, &m)
        {
            return Some(maybe_upgrade_legacy_rhel_scl_git(p.to_path_buf(), &is_self));
        }
    }
    None
}

pub fn json_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", b / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", b / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Returns `true` if `meta` is a symlink OR a Windows NTFS reparse point / directory junction
/// (`FILE_ATTRIBUTE_REPARSE_POINT`), ensuring directory junctions (`pnpm`, `npm`, `virtualenv`)
/// are never recursively traversed as real directories!
#[inline]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Removes a regular file, symlink, or Windows NTFS directory junction/reparse point while
/// clearing any read-only attribute first and NEVER traversing into directory targets.
pub fn remove_reparse_or_file_clearing_readonly(p: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(p)?;
    #[cfg(not(unix))]
    if m.permissions().readonly() {
        let mut perms = m.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(p, perms);
    }
    if is_symlink_or_reparse(&m) {
        fs::remove_dir(p).or_else(|_| fs::remove_file(p))
    } else {
        fs::remove_file(p)
    }
}

/// Normalizes Windows verbatim `\\?\` prefixes on `fs::read_link` outputs and rebases any
/// absolute intra-tree link target (such as Windows NTFS directory junctions!) from `old_root`
/// onto `new_root` while preserving relative and external link targets verbatim.
pub fn rebase_intra_tree_link_target(
    raw_tgt: PathBuf,
    old_root: &Path,
    new_root: &Path,
) -> PathBuf {
    let norm = strip_windows_verbatim_prefix(raw_tgt);
    let clean_old = strip_windows_verbatim_prefix(old_root.to_path_buf());
    if norm.is_absolute()
        && let Ok(rel) = norm.strip_prefix(&clean_old)
    {
        return strip_windows_verbatim_prefix(new_root.to_path_buf()).join(rel);
    }
    norm
}

#[cfg(windows)]
fn create_ntfs_directory_junction(dst: &Path, abs_target_dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    type Handle = *mut std::ffi::c_void;
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sa: *mut std::ffi::c_void,
            disp: u32,
            flags: u32,
            tmpl: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            hDevice: Handle,
            dwIoControlCode: u32,
            lpInBuffer: *const core::ffi::c_void,
            nInBufferSize: u32,
            lpOutBuffer: *mut core::ffi::c_void,
            nOutBufferSize: u32,
            lpBytesReturned: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    let norm_abs = normalize_windows_lexical_abs(abs_target_dir);
    let raw_target_s = norm_abs.to_string_lossy().replace('/', r"\");
    let (subst_s, print_s) = if let Some(unc_rest) = raw_target_s.strip_prefix(r"\\?\UNC\") {
        (format!(r"\??\UNC\{unc_rest}"), format!(r"\\{unc_rest}"))
    } else if let Some(dos_rest) = raw_target_s.strip_prefix(r"\\?\") {
        (format!(r"\??\{dos_rest}"), dos_rest.to_string())
    } else if let Some(unc_rest) = raw_target_s.strip_prefix(r"\\") {
        (format!(r"\??\UNC\{unc_rest}"), format!(r"\\{unc_rest}"))
    } else {
        (format!(r"\??\{raw_target_s}"), raw_target_s)
    };
    let subst_u16: Vec<u16> = std::ffi::OsStr::new(&subst_s).encode_wide().collect();
    let print_u16: Vec<u16> = std::ffi::OsStr::new(&print_s).encode_wide().collect();
    let subst_byte_len = u16::try_from(subst_u16.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction path too long"))?;
    let print_byte_len = u16::try_from(print_u16.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction print path too long"))?;
    let reparse_data_len = 8u16
        .checked_add(subst_byte_len)
        .and_then(|v| v.checked_add(2))
        .and_then(|v| v.checked_add(print_byte_len))
        .and_then(|v| v.checked_add(2))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "reparse buffer overflow"))?;

    let mut buf = Vec::with_capacity(8 + reparse_data_len as usize);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&reparse_data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buf.extend_from_slice(&subst_byte_len.to_le_bytes());
    buf.extend_from_slice(&(subst_byte_len + 2).to_le_bytes()); // PrintNameOffset
    buf.extend_from_slice(&print_byte_len.to_le_bytes());
    for u in subst_u16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    for u in print_u16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());

    fs::create_dir(dst)?;
    let dst_w = encode_win32_verbatim_wide(dst);
    let h = unsafe {
        CreateFileW(
            dst_w.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        let _ = fs::remove_dir(dst);
        return Err(err);
    }
    let mut bytes_ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr().cast(),
            buf.len() as u32,
            core::ptr::null_mut(),
            0,
            &mut bytes_ret,
            core::ptr::null_mut(),
        )
    };
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_dir(dst);
        return Err(err);
    }
    Ok(())
}

/// Creates a symlink across Unix and Windows, with automatic unprivileged Windows fallback
/// when `CreateSymbolicLinkW` returns `ERROR_PRIVILEGE_NOT_HELD (1314)` (using direct Win32
/// `FSCTL_SET_REPARSE_POINT` NTFS directory junctions — zero `cmd.exe` — for directory targets,
/// and isolated `fs::copy` — never donor `hard_link` — for regular file targets).
pub fn create_symlink_or_fallback(
    orig_src: Option<&Path>,
    link_tgt: &Path,
    dst: &Path,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = orig_src;
        std::os::unix::fs::symlink(link_tgt, dst)
    }
    #[cfg(windows)]
    {
        let resolved = if link_tgt.is_absolute() {
            link_tgt.to_path_buf()
        } else {
            dst.parent().unwrap_or_else(|| Path::new(".")).join(link_tgt)
        };
        let raw_s = link_tgt.to_string_lossy();
        let looks_dir = orig_src.is_some_and(|p| p.is_dir())
            || resolved.is_dir()
            || raw_s.ends_with('/')
            || raw_s.ends_with('\\');
        let res = if looks_dir {
            std::os::windows::fs::symlink_dir(link_tgt, dst)
        } else {
            std::os::windows::fs::symlink_file(link_tgt, dst)
        };
        match res {
            Ok(()) => Ok(()),
            // `ERROR_PRIVILEGE_NOT_HELD (1314)` on unprivileged NTFS, OR `ERROR_INVALID_FUNCTION (1)` /
            // `ERROR_NOT_SUPPORTED (50)` on FAT32/ExFAT/SMB even when Developer Mode or Admin is active!
            Err(e) if matches!(e.raw_os_error(), Some(1314 | 1 | 50)) => {
                if resolved.is_dir() || orig_src.is_some_and(|p| p.is_dir()) {
                    let abs_dir = canonicalize_portable(&resolved).unwrap_or_else(|_| {
                        if resolved.is_absolute() {
                            resolved
                        } else {
                            env::current_dir().map(|c| c.join(&resolved)).unwrap_or(resolved)
                        }
                    });
                    match create_ntfs_directory_junction(dst, &abs_dir) {
                        Ok(()) => Ok(()),
                        // FAT32 / ExFAT / SMB shares without NTFS reparse points return
                        // `ERROR_INVALID_FUNCTION (1)` or `ERROR_NOT_SUPPORTED (50)`: fall back
                        // cleanly to an isolated directory copy on older/removable Windows mounts!
                        Err(je) if matches!(je.raw_os_error(), Some(1 | 50)) => {
                            let copy_src = if abs_dir.is_dir() {
                                Some(abs_dir.as_path())
                            } else {
                                orig_src.filter(|p| p.is_dir())
                            };
                            if let Some(sd) = copy_src {
                                copy_dir_fallback_windows(sd, dst, 0)
                            } else {
                                Err(je)
                            }
                        }
                        Err(je) => Err(je),
                    }
                } else if resolved.is_file() {
                    fs::copy(&resolved, dst).map(|_| ())
                } else if let Some(src) = orig_src.filter(|p| p.is_file()) {
                    fs::copy(src, dst).map(|_| ())
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (orig_src, link_tgt, dst);
        Err(io::Error::new(io::ErrorKind::Unsupported, "symlinks unsupported"))
    }
}

#[cfg(windows)]
fn copy_dir_fallback_windows(src: &Path, dst: &Path, depth: usize) -> io::Result<()> {
    if depth > 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "excessive fallback copy depth"));
    }
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        let m = fs::symlink_metadata(&sp)?;
        if is_symlink_or_reparse(&m) {
            if let Ok(t) = fs::read_link(&sp) {
                create_symlink_or_fallback(Some(&sp), &strip_windows_verbatim_prefix(t), &dp)?;
            }
        } else if m.file_type().is_dir() {
            copy_dir_fallback_windows(&sp, &dp, depth + 1)?;
        } else if m.file_type().is_file() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

/// Spawns a detached background child on Windows with `HANDLE_FLAG_INHERIT` cleared on standard
/// handles so callers capturing `ztree` stdout/stderr via pipes never block waiting on the child!
#[cfg(windows)]
pub fn spawn_detached_windows(cmd: &mut std::process::Command) -> bool {
    type Handle = *mut core::ffi::c_void;
    const INVALID_HANDLE: Handle = (-1isize) as Handle;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const STD_IDS: [u32; 3] = [(-10i32) as u32, (-11i32) as u32, (-12i32) as u32];
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> Handle;
        fn GetHandleInformation(h: Handle, flags: *mut u32) -> i32;
        fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> i32;
    }
    static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = SPAWN_LOCK.lock().ok();
    let mut saved: Vec<(Handle, u32)> = Vec::with_capacity(3);
    unsafe {
        for id in STD_IDS {
            let h = GetStdHandle(id);
            if !h.is_null() && h != INVALID_HANDLE {
                let mut flags = 0u32;
                if GetHandleInformation(h, &mut flags) != 0 && (flags & HANDLE_FLAG_INHERIT) != 0 {
                    let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                    saved.push((h, flags));
                }
            }
        }
    }
    let ok = cmd.spawn().is_ok();
    unsafe {
        for (h, flags) in saved {
            let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, flags & HANDLE_FLAG_INHERIT);
        }
    }
    ok
}

/// Temporarily enables `+rx` (`0o500`) on same-UID `-x`/`-r` ancestor directories of `rel_paths`
/// inside `worktree_root`, restoring exact original modes in reverse post-order on `Drop`.
pub struct TempAncestorSearchGuard {
    #[cfg(unix)]
    restores: Vec<(PathBuf, u32)>,
}

impl TempAncestorSearchGuard {
    pub fn enable_for_paths(worktree_root: &Path, rel_paths: &[PathBuf]) -> Self {
        #[cfg(unix)]
        {
            let mut seen = std::collections::BTreeSet::new();
            for rel in rel_paths {
                let mut cur = rel.parent();
                while let Some(p) = cur {
                    if p.as_os_str().is_empty() || !seen.insert(p.to_path_buf()) {
                        break;
                    }
                    cur = p.parent();
                }
            }
            let mut restores = Vec::new();
            for anc in seen {
                let full = worktree_root.join(anc);
                if let Ok(m) = fs::symlink_metadata(&full)
                    && !is_symlink_or_reparse(&m)
                    && m.file_type().is_dir()
                    && m.uid() == euid()
                {
                    let orig = m.permissions().mode() & 0o7777;
                    if (orig & 0o500) != 0o500
                        && fs::set_permissions(&full, fs::Permissions::from_mode(orig | 0o500))
                            .is_ok()
                    {
                        restores.push((full, orig));
                    }
                }
            }
            Self { restores }
        }
        #[cfg(not(unix))]
        {
            let _ = (worktree_root, rel_paths);
            Self {}
        }
    }
}

impl Drop for TempAncestorSearchGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        for (p, orig) in self.restores.drain(..).rev() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(orig));
        }
    }
}

pub fn lock_file_exclusive_portable(f: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::ENOLCK | libc::EOPNOTSUPP)) {
                return Ok(());
            }
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    #[cfg(not(unix))]
    {
        match f.lock() {
            Ok(()) => Ok(()),
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub fn try_lock_file_exclusive_portable(f: &fs::File) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(libc::ENOLCK | libc::EOPNOTSUPP)) {
            return Ok(true);
        }
        if e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Ok(false);
        }
        Err(e)
    }
    #[cfg(not(unix))]
    {
        match f.try_lock() {
            Ok(()) => Ok(true),
            Err(fs::TryLockError::WouldBlock) => Ok(false),
            Err(fs::TryLockError::Error(e)) if matches!(e.raw_os_error(), Some(1 | 50)) => Ok(true),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }
}

pub fn unlock_file_portable(f: &fs::File) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = f.unlock();
    }
}

/// Dynamically resolves macOS `clonefile(2)` via `dlsym(RTLD_DEFAULT, "clonefile")` so binaries
/// run cleanly even on older macOS (< 10.12) without APFS `dyld` symbol errors, automatically
/// falling back on HFS+ / non-APFS volumes!
#[cfg(target_os = "macos")]
pub fn macos_clonefile_nofollow(src: &std::ffi::CStr, dst: &std::ffi::CStr) -> Option<libc::c_int> {
    use std::sync::OnceLock;
    type ClonefileFn =
        unsafe extern "C" fn(*const libc::c_char, *const libc::c_char, u32) -> libc::c_int;
    static FN_PTR: OnceLock<Option<ClonefileFn>> = OnceLock::new();
    let f = (*FN_PTR.get_or_init(|| {
        let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"clonefile".as_ptr()) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*mut libc::c_void, ClonefileFn>(sym) })
        }
    }))?;
    Some(unsafe { f(src.as_ptr(), dst.as_ptr(), 0x0001) })
}
