//! Lock-free Git inspection (`GIT_OPTIONAL_LOCKS=0`), byte-exact `porcelain=v1 -z` parsing,
//! `O(1)` `.git` mtime status memoization, and clean-room `merge-tree` diff/harvest operations.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Mutex,
};

use crate::{
    auth::{keyed_fast_hash64, load_or_init_secret, xxh64},
    sys::{
        be_u32_slice, create_private_dir_all, hex_lower, lock_file_exclusive_portable,
        open_private_ro, open_private_rw, os_bytes_from_path, path_from_os_bytes, state_v1_dir,
        try_lock_file_exclusive_portable, unlock_file_portable,
    },
};

pub use crate::harvest::{
    DiffReceipt, HarvestStrategy, compute_diff_receipt, harvest_into_worktree, which_in_path,
};

thread_local! {
    static HELD_REPO_LOCKS: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
    static HELD_WS_LOCKS: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
}

fn lock_ws_shard<T>(shard: u64, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let already_held = HELD_WS_LOCKS.with(|set| !set.borrow_mut().insert(shard));
    if already_held {
        return f();
    }
    struct UnregisterWs(u64);
    impl Drop for UnregisterWs {
        fn drop(&mut self) {
            HELD_WS_LOCKS.with(|set| {
                set.borrow_mut().remove(&self.0);
            });
        }
    }
    let _unreg = UnregisterWs(shard);

    let Some(v1) = state_v1_dir() else {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "invalid or unsafe ZTREE_CACHE_DIR; refusing unlocked workspace mutation",
        ));
    };
    let locks_dir = v1.join("locks");
    create_private_dir_all(&locks_dir)?;
    let lock_path = locks_dir.join(format!("ws-{shard:03x}.lock"));
    let lock_file = open_private_rw(&lock_path, false)?;
    let ws_token = format!("{shard:03x}");
    let inside_hook_holding_locks =
        std::env::var("ZTREE_HELD_REPO_LOCKS").ok().is_some_and(|s| !s.trim().is_empty())
            || std::env::var("ZTREE_HELD_WS_LOCKS")
                .ok()
                .is_some_and(|s| s.split(',').any(|t| t == ws_token));
    if inside_hook_holding_locks {
        if !try_lock_file_exclusive_portable(&lock_file)? {
            return Err(io::Error::new(
                ErrorKind::WouldBlock,
                "refusing recursive ztree workspace mutation from inside an active Git hook (would deadlock)",
            ));
        }
    } else {
        lock_file_exclusive_portable(&lock_file)?;
    }
    let res = f();
    unlock_file_portable(&lock_file);
    res
}

/// Serializes mutating lifecycle operations (`new`, `close`, `gc`, `compact`, `harvest`, `restore`)
/// on a single `workspace_id` across concurrent swarm processes. Always acquire BEFORE
/// `with_repo_git_mutation_lock` (`ws_lock -> repo_lock` strict lock ordering). Sharded across
/// 4,096 fixed lockfiles (`ws-XXX.lock`) so `~/.cache/ztree/v1/locks/` stays strictly bounded!
pub fn with_workspace_mutation_lock<T>(
    workspace_id: &str,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let shard = xxh64(workspace_id.as_bytes(), 0x7A74_7265_655F_7773) & 0x0fff;
    lock_ws_shard(shard, f)
}

/// Acquires one or two workspace shard locks in strict ascending shard order (`lo -> hi`) BEFORE
/// `with_repo_git_mutation_lock` so two-sandbox operations (`ztree harvest child --into parent_sb`)
/// are 100% deadlock-free across concurrent swarms and never leave the target sandbox unlocked!
pub fn with_ordered_workspace_locks<T>(
    ws_a: &str,
    ws_b: Option<&str>,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let shard_a = xxh64(ws_a.as_bytes(), 0x7A74_7265_655F_7773) & 0x0fff;
    let Some(b) = ws_b.filter(|b| *b != ws_a) else {
        return lock_ws_shard(shard_a, f);
    };
    let shard_b = xxh64(b.as_bytes(), 0x7A74_7265_655F_7773) & 0x0fff;
    if shard_a == shard_b {
        return lock_ws_shard(shard_a, f);
    }
    let (lo, hi) = if shard_a < shard_b { (shard_a, shard_b) } else { (shard_b, shard_a) };
    let out_of_order = HELD_WS_LOCKS.with(|set| {
        let s = set.borrow();
        !s.contains(&lo) && s.iter().any(|&held| held > lo)
    });
    if out_of_order {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "out-of-order multi-workspace lock acquisition refused",
        ));
    }
    lock_ws_shard(lo, || lock_ws_shard(hi, f))
}

/// Serializes mutating `.git/config`, `.git/worktrees`, and `packed-refs` operations per
/// repository across massive concurrent agent swarms while allowing CoW cloning, Attic snapshots,
/// `/proc` scanning, `diff`, and `compact` to run 100% lock-free in parallel.
pub fn with_repo_git_mutation_lock<T>(
    common_git_dir: &Path,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let canon = crate::sys::canonicalize_portable(common_git_dir)
        .unwrap_or_else(|_| common_git_dir.to_path_buf());
    let key_hash = xxh64(os_bytes_from_path(&canon), 0x7A74_7265_655F_6C6B);
    let already_held = HELD_REPO_LOCKS.with(|set| !set.borrow_mut().insert(key_hash));
    if already_held {
        return f();
    }
    struct Unregister(u64);
    impl Drop for Unregister {
        fn drop(&mut self) {
            HELD_REPO_LOCKS.with(|set| {
                set.borrow_mut().remove(&self.0);
            });
        }
    }
    let _unreg = Unregister(key_hash);

    let Some(v1) = state_v1_dir() else {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "invalid or unsafe ZTREE_CACHE_DIR; refusing unlocked repository mutation",
        ));
    };
    let locks_dir = v1.join("locks");
    create_private_dir_all(&locks_dir)?;
    let key_hex = hex_lower(&key_hash.to_le_bytes());
    let lock_path = locks_dir.join(format!("{key_hex}.git.lock"));
    let lock_file = open_private_rw(&lock_path, false)?;
    if std::env::var("ZTREE_HELD_REPO_LOCKS")
        .ok()
        .is_some_and(|s| s.split(',').any(|t| t == key_hex))
    {
        if !try_lock_file_exclusive_portable(&lock_file)? {
            return Err(io::Error::new(
                ErrorKind::WouldBlock,
                "refusing recursive ztree repository mutation from inside an active Git hook (would deadlock)",
            ));
        }
    } else {
        lock_file_exclusive_portable(&lock_file)?;
    }
    let res = f();
    unlock_file_portable(&lock_file);
    res
}

#[derive(Clone, Debug)]
pub struct RepoContext {
    pub worktree_root: PathBuf,
    pub git_dir: PathBuf,
    pub common_git_dir: PathBuf,
    pub head_oid: String,
    pub head_branch: Option<String>,
}

#[derive(Clone, Debug)]
pub struct GitWorktreeEntry {
    pub path: PathBuf,
    pub head_oid: String,
    pub branch: String,
    pub is_bare: bool,
    pub is_detached: bool,
    pub locked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PorcelainEntry {
    pub x: u8,
    pub y: u8,
    pub path: PathBuf,
    pub orig_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct WorktreeDirtyReport {
    pub staged_count: usize,
    pub unstaged_count: usize,
    pub untracked_count: usize,
    pub dirty_or_untracked_paths: Vec<PathBuf>,
    pub deleted_tracked_paths: Vec<PathBuf>,
    pub has_unmerged_commits: bool,
    pub commits_ahead_of_base: usize,
    pub has_git_state_or_stash: bool,
    pub is_locked: bool,
    pub branch_tip_oid: Option<String>,
    pub state_fingerprint: u64,
}

impl WorktreeDirtyReport {
    pub fn is_clean(&self) -> bool {
        self.staged_count == 0 && self.unstaged_count == 0 && self.untracked_count == 0
    }
}

/// Ambient Git hook, submodule, quarantine, and namespace environment variables scrubbed on every
/// `git` subprocess and supervised `ztree run` child so parent hooks never contaminate sandboxes.
pub const SCRUBBED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_SUPER_PREFIX",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
];

/// Constructs a `Command` for `git` scrubbed of ambient `GIT_*` hook/submodule/quarantine
/// overrides so `-C` / `--git-dir` always inspect the exact intended worktree.
pub fn git_cmd_clean(git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("ZGIT_BYPASS", "1")
        .env("ZGIT_NO_STATS", "1");
    #[cfg(windows)]
    {
        cmd.args(["-c", "core.longpaths=true"]);
    }
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    let repo_tokens: Vec<String> = HELD_REPO_LOCKS.with(|set| {
        let mut v: Vec<String> = set.borrow().iter().map(|h| hex_lower(&h.to_le_bytes())).collect();
        if let Ok(prev) = std::env::var("ZTREE_HELD_REPO_LOCKS") {
            for tok in prev.split(',').filter(|t| !t.is_empty()) {
                if !v.iter().any(|x| x == tok) {
                    v.push(tok.to_string());
                }
            }
        }
        v
    });
    if !repo_tokens.is_empty() {
        cmd.env("ZTREE_HELD_REPO_LOCKS", repo_tokens.join(","));
    }
    let ws_tokens: Vec<String> = HELD_WS_LOCKS.with(|set| {
        let mut v: Vec<String> = set.borrow().iter().map(|s| format!("{s:03x}")).collect();
        if let Ok(prev) = std::env::var("ZTREE_HELD_WS_LOCKS") {
            for tok in prev.split(',').filter(|t| !t.is_empty()) {
                if !v.iter().any(|x| x == tok) {
                    v.push(tok.to_string());
                }
            }
        }
        v
    });
    if !ws_tokens.is_empty() {
        cmd.env("ZTREE_HELD_WS_LOCKS", ws_tokens.join(","));
    }
    cmd
}

pub fn run_git_ro<I, S>(git_bin: &Path, cwd: Option<&Path>, args: I) -> io::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = git_cmd_clean(git_bin);
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output()
}

pub fn run_git_rw<I, S>(git_bin: &Path, cwd: Option<&Path>, args: I) -> io::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = git_cmd_clean(git_bin);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.args(args).stdin(Stdio::null());
    // Route mutating `git` stdout/stderr to private `0600` scratch files (unlinked immediately on
    // Unix!) so `cmd.status()` returns the instant `git` exits — even if a `post-checkout` or
    // `post-merge` hook spawned a background daemon that inherited stdout/stderr!
    if let Some(sc_base) = crate::sys::safe_scratch_dir()
        && crate::sys::create_private_dir_all(&sc_base).is_ok()
    {
        let open_rw_tmp = |tag: &str| -> io::Result<(fs::File, PathBuf)> {
            let pid = std::process::id();
            for seq in 0..32u32 {
                let p = sc_base.join(format!(
                    ".git-rw.{tag}.{pid}.{}.{seq}",
                    crate::sys::now_epoch_nanos() & 0xffff_ffff
                ));
                let mut opts = fs::OpenOptions::new();
                opts.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                match opts.open(&p) {
                    Ok(f) => return Ok((f, p)),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted git-rw scratch slots"))
        };
        if let (Ok((mut out_f, out_p)), Ok((mut err_f, err_p))) =
            (open_rw_tmp("out"), open_rw_tmp("err"))
        {
            #[cfg(unix)]
            {
                let _ = fs::remove_file(&out_p);
                let _ = fs::remove_file(&err_p);
            }
            if let (Ok(out_dup), Ok(err_dup)) = (out_f.try_clone(), err_f.try_clone()) {
                cmd.stdout(Stdio::from(out_dup)).stderr(Stdio::from(err_dup));
                let status_res = cmd.status();
                let read_bounded = |f: &mut fs::File| -> Vec<u8> {
                    use std::io::{Read, Seek, SeekFrom};
                    let _ = f.seek(SeekFrom::Start(0));
                    let mut buf = Vec::new();
                    let _ = f.take(16 * 1024 * 1024).read_to_end(&mut buf);
                    buf
                };
                let stdout = read_bounded(&mut out_f);
                let stderr = read_bounded(&mut err_f);
                #[cfg(not(unix))]
                {
                    drop(out_f);
                    drop(err_f);
                    let _ = fs::remove_file(&out_p);
                    let _ = fs::remove_file(&err_p);
                }
                return status_res.map(|status| Output { status, stdout, stderr });
            }
            let _ = fs::remove_file(&out_p);
            let _ = fs::remove_file(&err_p);
        }
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output()
}

pub fn git_rev_parse_single_path(git_bin: &Path, cwd: &Path, flag: &str) -> io::Result<PathBuf> {
    let out = run_git_ro(git_bin, Some(cwd), ["rev-parse", flag])?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("not a Git repository ({}): {}", cwd.display(), err.trim()),
        ));
    }
    let mut s = out.stdout.as_slice();
    if let Some(b) = s.strip_suffix(b"\n") {
        s = b.strip_suffix(b"\r").unwrap_or(b);
    }
    if s == flag.as_bytes() {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            format!(
                "Git >= 2.5 is required for linked worktrees (found legacy git at {}; on RHEL/CentOS 7 install rh-git227 or git2u)",
                git_bin.display()
            ),
        ));
    }
    if s.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "empty git rev-parse path output"));
    }
    let p = crate::sys::path_from_os_bytes(s)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid git rev-parse path"))?;
    let joined = if p.is_absolute() { p } else { cwd.join(p) };
    Ok(crate::sys::canonicalize_portable(&joined).unwrap_or(joined))
}

pub fn resolve_repo_context(git_bin: &Path, target_dir: Option<&Path>) -> io::Result<RepoContext> {
    let dir = match target_dir {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    if let Some(ctx) = try_resolve_repo_context_fast(&dir) {
        return Ok(ctx);
    }
    let head_out = run_git_ro(git_bin, Some(&dir), ["rev-parse", "HEAD"])?;
    if !head_out.status.success() {
        let err = String::from_utf8_lossy(&head_out.stderr);
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("not a Git repository with commits ({}): {}", dir.display(), err.trim()),
        ));
    }
    let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    let worktree_root = git_rev_parse_single_path(git_bin, &dir, "--show-toplevel")?;
    let git_dir = git_rev_parse_single_path(git_bin, &dir, "--git-dir")?;
    let common_git_dir = git_rev_parse_single_path(git_bin, &dir, "--git-common-dir")?;

    let head_branch =
        run_git_ro(git_bin, Some(&worktree_root), ["symbolic-ref", "-q", "--short", "HEAD"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

    Ok(RepoContext { worktree_root, git_dir, common_git_dir, head_oid, head_branch })
}

pub fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_packed_refs_map(common_git_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = fs::read(common_git_dir.join("packed-refs")) else {
        return map;
    };
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line[0] == b'#' || line[0] == b'^' {
            continue;
        }
        if let Some(sp) = line.iter().position(|&b| b == b' ')
            && let Ok(oid) = std::str::from_utf8(&line[..sp])
            && is_hex_oid(oid)
            && let Ok(rname) = std::str::from_utf8(line[sp + 1..].trim_ascii())
        {
            map.insert(rname.to_string(), oid.to_ascii_lowercase());
        }
    }
    map
}

fn lookup_loose_or_packed_ref(common_git_dir: &Path, refname: &str) -> Option<String> {
    let loose = common_git_dir.join(refname);
    if loose.symlink_metadata().is_ok() {
        // Never fall through to a stale `packed-refs` entry when a loose ref/symref exists!
        let raw = fs::read(&loose).ok()?;
        let trimmed = std::str::from_utf8(raw.trim_ascii()).ok()?;
        return is_hex_oid(trimmed).then(|| trimmed.to_ascii_lowercase());
    }
    let packed = common_git_dir.join("packed-refs");
    if let Ok(raw) = fs::read(&packed) {
        let want = refname.as_bytes();
        for raw_line in raw.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.is_empty() || line[0] == b'#' || line[0] == b'^' {
                continue;
            }
            if let Some(sp) = line.iter().position(|&b| b == b' ')
                && line[sp + 1..].trim_ascii() == want
                && let Ok(oid) = std::str::from_utf8(&line[..sp])
                && is_hex_oid(oid)
            {
                return Some(oid.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Reads `.git/index` ONLY after verifying file size `<= max_bytes` and `DIRC` v2..=v4 header
/// entry count `<= max_entries` in the first 12 bytes, preventing 100–300 MiB heap allocations
/// on giant monorepo indexes when a fast-path cap will reject them!
fn read_dirc_index_bounded(path: &Path, max_entries: usize, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut f = crate::sys::open_nonblocking_ro(path).ok()?;
    let m = f.metadata().ok()?;
    let len = m.len();
    if !m.is_file() || !(32..=max_bytes).contains(&len) {
        return None;
    }
    let mut hdr = [0u8; 12];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[..4] != b"DIRC" {
        return None;
    }
    let ver = u32::from_be_bytes(hdr[4..8].try_into().ok()?);
    let count = u32::from_be_bytes(hdr[8..12].try_into().ok()?) as usize;
    if !(2..=4).contains(&ver) || count > max_entries {
        return None;
    }
    let mut buf = Vec::with_capacity(len as usize);
    buf.extend_from_slice(&hdr);
    f.take(max_bytes).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 == len).then_some(buf)
}

/// Pure-Rust zero-subprocess check for whether a branch ref exists in standard `files` ref-store.
/// Returns `None` if the repo uses `reftable` so the caller can fall back to `git show-ref`.
pub fn try_branch_exists_fast(common_git_dir: &Path, branch: &str) -> Option<bool> {
    if common_git_dir.join("reftable").exists() {
        return None;
    }
    let refname = format!("refs/heads/{branch}");
    match common_git_dir.join(&refname).symlink_metadata() {
        Ok(_) => return Some(true),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let packed = common_git_dir.join("packed-refs");
    match fs::read(&packed) {
        Ok(raw) => {
            let want = refname.as_bytes();
            for raw_line in raw.split(|&b| b == b'\n') {
                let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                if line.is_empty() || line[0] == b'#' || line[0] == b'^' {
                    continue;
                }
                if let Some(sp) = line.iter().position(|&b| b == b' ')
                    && line[sp + 1..].trim_ascii() == want
                    && let Ok(oid) = std::str::from_utf8(&line[..sp])
                    && is_hex_oid(oid)
                {
                    return Some(true);
                }
            }
            Some(false)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn try_resolve_repo_context_fast(start_dir: &Path) -> Option<RepoContext> {
    let canon_start = crate::sys::canonicalize_portable(start_dir).ok()?;
    let mut cur: &Path = &canon_start;
    let (worktree_root, git_dir) = loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() {
                // Delegate symlinked `.git` to `git rev-parse` instead of walking up to an outer repo!
                return None;
            } else if meta.is_dir() {
                let gd = crate::sys::canonicalize_portable(&dot_git).unwrap_or(dot_git);
                break (cur.to_path_buf(), gd);
            } else if meta.is_file() {
                let p = crate::sys::read_git_pointer_path(&dot_git, Some(b"gitdir:"))?;
                let joined = if p.is_absolute() { p } else { cur.join(p) };
                let gd = crate::sys::canonicalize_portable(&joined).ok()?;
                break (cur.to_path_buf(), gd);
            }
        }
        if cur.join("HEAD").is_file() && cur.join("objects").is_dir() && cur.join("refs").is_dir() {
            return None; // Bare repository boundary -> delegate to `git` instead of walking above it!
        }
        cur = cur.parent()?;
    };
    if git_dir.join("reftable").exists() {
        return None;
    }
    let common_git_dir =
        if let Some(p) = crate::sys::read_git_pointer_path(&git_dir.join("commondir"), None) {
            let joined = if p.is_absolute() { p } else { git_dir.join(p) };
            crate::sys::canonicalize_portable(&joined).ok()?
        } else {
            git_dir.clone()
        };
    if common_git_dir.join("reftable").exists() {
        return None;
    }
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_trimmed = head_raw.trim();
    let (head_oid, head_branch) = if let Some(sym) = head_trimmed.strip_prefix("ref:") {
        let refname = sym.trim();
        let oid = lookup_loose_or_packed_ref(&common_git_dir, refname)?;
        let short = refname.strip_prefix("refs/heads/").map(ToOwned::to_owned);
        (oid, short)
    } else if is_hex_oid(head_trimmed) {
        (head_trimmed.to_ascii_lowercase(), None)
    } else {
        return None;
    };
    Some(RepoContext { worktree_root, git_dir, common_git_dir, head_oid, head_branch })
}

/// Parses `git status --porcelain=v1 -z` WITHOUT `.trim()` so leading `' M '` space is preserved
/// byte-for-byte, and `R`/`C` `XY new_path\0old_path\0` pairs are consumed accurately.
pub fn parse_porcelain_v1_z(raw: &[u8]) -> Vec<PorcelainEntry> {
    if raw.is_empty() {
        return Vec::new();
    }
    let toks: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let ent = toks[i];
        if ent.len() < 4 || ent[2] != b' ' {
            i += 1;
            continue;
        }
        let (x, y) = (ent[0], ent[1]);
        let rel_bytes = &ent[3..];
        let Some(path) = path_from_os_bytes(rel_bytes) else {
            i += 1;
            continue;
        };
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let orig =
                toks.get(i + 1).copied().filter(|s| !s.is_empty()).and_then(path_from_os_bytes);
            out.push(PorcelainEntry { x, y, path, orig_path: orig });
            i += 2;
        } else {
            out.push(PorcelainEntry { x, y, path, orig_path: None });
            i += 1;
        }
    }
    out
}

/// Resolves the actual per-worktree gitdir (handling `.git` file `gitdir: ...` indirection).
pub fn resolve_worktree_gitdir(worktree_root: &Path) -> Option<PathBuf> {
    let dot_git = worktree_root.join(".git");
    let m = fs::symlink_metadata(&dot_git).ok()?;
    if m.file_type().is_symlink() {
        let resolved = crate::sys::canonicalize_portable(&dot_git).ok()?;
        if resolved.is_dir() {
            return Some(resolved);
        }
        if resolved.is_file() {
            let p = crate::sys::read_git_pointer_path(&resolved, Some(b"gitdir:"))?;
            let base = resolved.parent().unwrap_or(worktree_root);
            let full = if p.is_absolute() { p } else { base.join(p) };
            return Some(crate::sys::canonicalize_portable(&full).unwrap_or(full));
        }
        return None;
    }
    if m.file_type().is_dir() {
        return Some(dot_git);
    }
    if m.file_type().is_file() {
        let p = crate::sys::read_git_pointer_path(&dot_git, Some(b"gitdir:"))?;
        let full = if p.is_absolute() { p } else { worktree_root.join(p) };
        return Some(crate::sys::canonicalize_portable(&full).unwrap_or(full));
    }
    None
}

/// Computes a zero-subprocess 128-bit metadata stamp over `(worktree_root, gitdir/HEAD, gitdir/index,
/// logs/HEAD, every DIRC parent directory, and every DIRC tracked file's lstat)` so untouched clean
/// sandboxes skip spawning `git status` during `ztree list` while ANY tracked edit, deletion,
/// mode change, or new untracked file in any tracked directory immediately invalidates the stamp.
/// Active Git sequencer / merge / autostash / bisect state files inside a worktree's `gitdir`.
pub const ACTIVE_GIT_SEQUENCER_MARKERS: [&str; 8] = [
    "rebase-merge",
    "rebase-apply",
    "MERGE_HEAD",
    "MERGE_AUTOSTASH",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_LOG",
    "sequencer",
];

pub fn find_active_git_sequencer_marker(git_dir: &Path) -> Option<&'static str> {
    ACTIVE_GIT_SEQUENCER_MARKERS.into_iter().find(|m| git_dir.join(m).symlink_metadata().is_ok())
}

pub fn fast_worktree_mtime_stamp(worktree_root: &Path) -> Option<[u8; 32]> {
    let gd = resolve_worktree_gitdir(worktree_root)?;
    if find_active_git_sequencer_marker(&gd).is_some()
        || ["locked", "modules", "refs/worktree"]
            .into_iter()
            .any(|m| gd.join(m).symlink_metadata().is_ok())
    {
        return None;
    }
    let idx_raw = read_dirc_index_bounded(&gd.join("index"), 4096, 4 * 1024 * 1024)?;
    let (tracked_files, parent_dirs) = parse_dirc_tracked_and_parents(&idx_raw, 4096)?;

    let mut acc = Vec::with_capacity(256 + tracked_files.len() * 32);
    acc.extend_from_slice(os_bytes_from_path(worktree_root));
    acc.extend_from_slice(&crate::auth::xxh64(&idx_raw, 0).to_le_bytes());

    let push_stat = |p: &Path, buf: &mut Vec<u8>| {
        if let Ok(m) = fs::symlink_metadata(p) {
            buf.extend_from_slice(&m.len().to_le_bytes());
            #[cfg(unix)]
            {
                buf.extend_from_slice(&(m.mode() as u64).to_le_bytes());
                buf.extend_from_slice(&(m.mtime() as u64).to_le_bytes());
                buf.extend_from_slice(&(m.mtime_nsec() as u64).to_le_bytes());
                buf.extend_from_slice(&m.ino().to_le_bytes());
            }
            #[cfg(not(unix))]
            {
                buf.push(u8::from(m.permissions().readonly()));
                if let Ok(mt) = m.modified()
                    && let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH)
                {
                    buf.extend_from_slice(&(d.as_nanos() as u64).to_le_bytes());
                }
            }
        } else {
            buf.extend_from_slice(&u64::MAX.to_le_bytes());
        }
    };

    let common_git_dir =
        if let Some(p) = crate::sys::read_git_pointer_path(&gd.join("commondir"), None) {
            if p.is_absolute() { p } else { gd.join(p) }
        } else {
            gd.clone()
        };

    for p in [
        worktree_root.to_path_buf(),
        gd.join("HEAD"),
        gd.join("logs/HEAD"),
        common_git_dir.join("packed-refs"),
        common_git_dir.join("reftable/tables.list"),
        gd.join("reftable/tables.list"),
    ] {
        push_stat(&p, &mut acc);
    }
    if let Ok(head_raw) = fs::read_to_string(gd.join("HEAD"))
        && let Some(sym) = head_raw.trim().strip_prefix("ref:")
    {
        let refname = sym.trim();
        push_stat(&common_git_dir.join(refname), &mut acc);
    }

    // Walk every non-heavy subdirectory of `worktree_root` (up to 512 dirs & 4,096 entries;
    // `None` if exceeded -> falls back to `git status`), using `readdir` `d_type` (`0` per-file
    // `lstat` syscalls on Unix!) and mixing an order-independent hash of every entry's name+type
    // so untracked files created within the same 1–4 ms coarse kernel clock tick STILL invalidate
    // `status-clean.bin` immediately!
    let mut visited_dirs: Vec<PathBuf> = Vec::new();
    let mut dir_stack = vec![worktree_root.to_path_buf()];
    let mut total_entries = 0usize;
    let mut entries_digest = 0u64;
    let mut entry_scratch = Vec::with_capacity(128);
    while let Some(d) = dir_stack.pop() {
        let rd = fs::read_dir(&d).ok()?;
        let rel_d = d.strip_prefix(worktree_root).unwrap_or(Path::new(""));
        let rel_d_bytes = os_bytes_from_path(rel_d);
        let mut child_dirs = Vec::new();
        for ent in rd {
            let ent = ent.ok()?;
            total_entries += 1;
            if total_entries > 4096 {
                return None;
            }
            let fname = ent.file_name();
            let ft = ent.file_type().ok()?;
            #[cfg(windows)]
            let is_dir_non_link = ft.is_dir()
                && fs::symlink_metadata(ent.path()).is_ok_and(|m| {
                    m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m)
                });
            #[cfg(not(windows))]
            let is_dir_non_link = ft.is_dir() && !ft.is_symlink();

            let kind_tag: u8 = if is_dir_non_link {
                1
            } else if ft.is_symlink() {
                2
            } else {
                3
            };
            entry_scratch.clear();
            entry_scratch.extend_from_slice(rel_d_bytes);
            entry_scratch.push(b'/');
            entry_scratch.extend_from_slice(fname.as_encoded_bytes());
            entry_scratch.push(0);
            entry_scratch.push(kind_tag);
            entries_digest = entries_digest
                .wrapping_add(crate::auth::xxh64(&entry_scratch, 0x9e37_79b9_7f4a_7c15));

            if is_dir_non_link {
                let s = fname.to_string_lossy();
                if s == ".git" {
                    continue;
                }
                let cp = ent.path();
                if is_verified_heavy_cache_dir(&cp, &s) {
                    push_stat(&cp, &mut acc);
                    continue;
                }
                if cp.join(".git").symlink_metadata().is_ok() {
                    return None; // Nested git dir / populated submodule -> never fast-clean!
                }
                child_dirs.push(cp);
            }
        }
        child_dirs.sort();
        for cd in child_dirs {
            visited_dirs.push(cd.clone());
            if visited_dirs.len() > 512 {
                return None;
            }
            dir_stack.push(cd);
        }
    }
    acc.extend_from_slice(&entries_digest.to_le_bytes());
    acc.extend_from_slice(&(total_entries as u64).to_le_bytes());
    visited_dirs.sort();
    for vd in &visited_dirs {
        push_stat(vd, &mut acc);
    }
    for rel_dir in &parent_dirs {
        push_stat(&worktree_root.join(rel_dir), &mut acc);
    }
    for rel_file in &tracked_files {
        push_stat(&worktree_root.join(rel_file), &mut acc);
    }

    let v1 = state_v1_dir()?;
    let secret = load_or_init_secret(&v1)?;
    let h1 = keyed_fast_hash64(&secret, &acc) | 1;
    acc.push(0xa5);
    let h2 = keyed_fast_hash64(&secret, &acc) | 1;
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&h1.to_le_bytes());
    out[8..16].copy_from_slice(&h2.to_le_bytes());
    Some(out)
}

/// Decodes all tracked entry paths from a SHA-1 `DIRC` v2, v3, or v4 (prefix-compressed)
/// `.git/index` buffer in pure Rust (`< 0.1 ms`), returning `None` on split-index (`link`
/// extension), SHA-256 object format, or malformed data so callers delegate cleanly to `git`.
fn decode_dirc_entry_paths(raw: &[u8], max_entries: usize) -> Option<Vec<Vec<u8>>> {
    if raw.len() < 32 || &raw[0..4] != b"DIRC" {
        return None;
    }
    let ver = be_u32_slice(raw, 4);
    if !matches!(ver, 2..=4) {
        return None;
    }
    let count = be_u32_slice(raw, 8) as usize;
    if count > max_entries {
        return None;
    }
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count.min(4096));
    let mut prev_path: Vec<u8> = Vec::new();
    for _ in 0..count {
        if pos + 62 > raw.len() {
            return None;
        }
        let flags = u16::from_be_bytes([raw[pos + 60], raw[pos + 61]]);
        if (flags & 0x8000) != 0 {
            return None; // `CE_VALID` (`assume-unchanged`) set -> never treat as fast-clean!
        }
        let ext = ver >= 3 && (flags & 0x4000) != 0;
        let hdr_len = if ext { 64 } else { 62 };
        if pos + hdr_len > raw.len() {
            return None;
        }
        if ext {
            let ext_flags = u16::from_be_bytes([raw[pos + 62], raw[pos + 63]]);
            if (ext_flags & 0x4000) != 0 {
                return None; // `CE_SKIP_WORKTREE` (`skip-worktree`) set -> never fast-clean!
            }
        }
        if ver == 4 {
            let mut p = pos + hdr_len;
            let mut b = *raw.get(p)?;
            p += 1;
            let mut strip = (b & 0x7f) as usize;
            while (b & 0x80) != 0 {
                b = *raw.get(p)?;
                p += 1;
                strip = strip.checked_add(1)?.checked_mul(128)?.checked_add((b & 0x7f) as usize)?;
            }
            let nul_rel = raw.get(p..)?.iter().position(|&c| c == 0)?;
            let suffix = &raw[p..p + nul_rel];
            let keep = prev_path.len().checked_sub(strip)?;
            prev_path.truncate(keep);
            prev_path.extend_from_slice(suffix);
            out.push(prev_path.clone());
            pos = p.checked_add(nul_rel + 1)?;
        } else {
            let path_start = pos + hdr_len;
            let nul_rel = raw.get(path_start..)?.iter().position(|&c| c == 0)?;
            let path_bytes = &raw[path_start..path_start + nul_rel];
            out.push(path_bytes.to_vec());
            let entry_len = (hdr_len + nul_rel + 1 + 7) & !7;
            pos = pos.checked_add(entry_len)?;
        }
    }
    // Walk optional index extensions to reject `link` (split-index) and verify 20-byte SHA-1 trailer.
    while pos + 8 <= raw.len().saturating_sub(20) {
        let sig = &raw[pos..pos + 4];
        if sig == b"link" || sig == b"sdir" {
            return None; // Split-index or sparse-dir index -> delegate cleanly to `git`!
        }
        if !sig.iter().all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit()) {
            break;
        }
        let ext_len = be_u32_slice(raw, pos + 4) as usize;
        pos = pos.checked_add(8)?.checked_add(ext_len)?;
    }
    if raw.len().checked_sub(pos) != Some(20) {
        return None;
    }
    Some(out)
}

fn parse_dirc_tracked_and_parents(
    raw: &[u8],
    max_entries: usize,
) -> Option<(Vec<PathBuf>, Vec<PathBuf>)> {
    let raw_paths = decode_dirc_entry_paths(raw, max_entries)?;
    let mut files = Vec::with_capacity(raw_paths.len());
    let mut parents_set = HashSet::new();
    for pb_raw in &raw_paths {
        let rel_p = path_from_os_bytes(pb_raw)?;
        let mut cur = rel_p.parent();
        while let Some(pd) = cur {
            if pd.as_os_str().is_empty() {
                break;
            }
            if !parents_set.insert(pd.to_path_buf()) {
                break;
            }
            cur = pd.parent();
        }
        files.push(rel_p);
    }
    let mut parents: Vec<PathBuf> = parents_set.into_iter().collect();
    parents.sort();
    Some((files, parents))
}

const CLEAN_SETS: u64 = 1024;
const CLEAN_WAYS: usize = 4;
const CLEAN_SET_BYTES: usize = CLEAN_WAYS * 16;
const CLEAN_TABLE_BYTES: u64 = CLEAN_SETS * (CLEAN_SET_BYTES as u64);

static CLEAN_MEMO_CACHE: Mutex<Option<(PathBuf, Vec<u8>)>> = Mutex::new(None);

/// Checks or updates the 4096-slot (1024-set × 4-way, 64 KiB) clean-worktree memo table
/// (`status-clean.bin`, `0600`) for read-only `ztree list` speed across massive swarms.
/// Never consulted by `close`, `compact`, `gc`, or `harvest`.
pub fn check_cached_clean_worktree(worktree_root: &Path) -> bool {
    let Some(stamp) = fast_worktree_mtime_stamp(worktree_root) else { return false };
    let Some(v1) = state_v1_dir() else { return false };
    let table = v1.join("status-clean.bin");
    let set_off = ((u64::from_le_bytes(stamp[0..8].try_into().unwrap()) % CLEAN_SETS) as usize)
        * CLEAN_SET_BYTES;
    if let Ok(mut g) = CLEAN_MEMO_CACHE.lock() {
        let needs_load = match *g {
            Some((ref p, ref bytes)) => p != &table || bytes.len() < CLEAN_TABLE_BYTES as usize,
            None => true,
        };
        if needs_load {
            let Some(mut f) = open_private_ro(&table) else { return false };
            let mut raw = Vec::with_capacity(CLEAN_TABLE_BYTES as usize);
            if f.read_to_end(&mut raw).is_err() || raw.len() < CLEAN_TABLE_BYTES as usize {
                return false;
            }
            *g = Some((table.clone(), raw));
        }
        if let Some((_, ref bytes)) = *g {
            let set_slice = &bytes[set_off..set_off + CLEAN_SET_BYTES];
            return set_slice.as_chunks::<16>().0.iter().any(|way| way == &stamp[0..16]);
        }
    }
    false
}

/// Persists `pre_stamp` into `status-clean.bin` ONLY if `worktree_root`'s metadata stamp after
/// inspection still equals `pre_stamp`, closing any mid-status concurrent-edit window.
pub fn record_cached_clean_worktree_if_unchanged(worktree_root: &Path, pre_stamp: &[u8; 32]) {
    let Some(post_stamp) = fast_worktree_mtime_stamp(worktree_root) else { return };
    if &post_stamp != pre_stamp {
        return;
    }
    let Some(v1) = state_v1_dir() else { return };
    if create_private_dir_all(&v1).is_err() {
        return;
    }
    let table = v1.join("status-clean.bin");
    let Ok(f) = open_private_rw(&table, false) else { return };
    if f.metadata().map_or(0, |m| m.len()) < CLEAN_TABLE_BYTES {
        let _ = f.set_len(CLEAN_TABLE_BYTES);
    }
    let set_idx = u64::from_le_bytes(pre_stamp[0..8].try_into().unwrap()) % CLEAN_SETS;
    let set_off = set_idx * (CLEAN_SET_BYTES as u64);
    let mut set_buf = [0u8; CLEAN_SET_BYTES];
    let _ = read_at_exact(&f, &mut set_buf, set_off);
    if set_buf.as_chunks::<16>().0.iter().any(|way| way == &pre_stamp[0..16]) {
        return;
    }
    set_buf.copy_within(0..(CLEAN_WAYS - 1) * 16, 16);
    set_buf[0..16].copy_from_slice(&pre_stamp[0..16]);
    let _ = write_at_all(&f, &set_buf, set_off);
    if let Ok(mut g) = CLEAN_MEMO_CACHE.lock()
        && let Some((ref p, ref mut bytes)) = *g
        && p == &table
        && bytes.len() >= CLEAN_TABLE_BYTES as usize
    {
        let off = set_off as usize;
        bytes[off..off + CLEAN_SET_BYTES].copy_from_slice(&set_buf);
    }
}

fn read_at_exact(f: &fs::File, buf: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_exact_at(f, buf, off);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let n = f.seek_read(buf, off)?;
        if n == buf.len() { Ok(()) } else { Err(io::Error::from(ErrorKind::UnexpectedEof)) }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (f, buf, off);
        Err(io::Error::from(ErrorKind::Unsupported))
    }
}

fn write_at_all(f: &fs::File, buf: &[u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::write_all_at(f, buf, off);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let _ = f.seek_write(buf, off)?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (f, buf, off);
        Err(io::Error::from(ErrorKind::Unsupported))
    }
}

fn force_legacy_git_fallbacks() -> bool {
    crate::sys::env_flag_enabled("ZTREE_TEST_LEGACY_GIT")
        || crate::sys::env_flag_enabled("ZTREE_TEST_FORCE_LEGACY_GIT")
}

/// Returns `true` ONLY when `dir_path` is a verified build/dependency/venv cache directory, so
/// ordinary unignored directories named `target/`, `vendor/`, `.cache/`, or `venv/` (without
/// `CACHEDIR.TAG` or `pyvenv.cfg`) are NEVER skipped during `status-clean.bin` or empty-dir walks!
fn is_verified_heavy_cache_dir(dir_path: &Path, name: &str) -> bool {
    match name {
        ".git" | ".pnpm-store" | ".pixi" | ".conda" | ".uv-cache" | "__pycache__"
        | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" | ".next" | ".turbo" | "CMakeFiles"
        | ".gradle" => true,
        "node_modules" => has_verified_node_modules_marker(dir_path),
        ".venv" | "venv" => has_verified_venv_marker(dir_path),
        "vendor" => {
            has_valid_cachedir_tag(dir_path)
                || dir_path.join("autoload.php").symlink_metadata().is_ok()
                || dir_path.join("modules.txt").symlink_metadata().is_ok()
        }
        "target" | ".cache" | "dist" | "build" | "out" | "coverage" | ".nyc_output" => {
            has_valid_cachedir_tag(dir_path)
        }
        _ => has_valid_cachedir_tag(dir_path),
    }
}

fn has_valid_cachedir_tag(dir_path: &Path) -> bool {
    const SIG: &[u8; 43] = b"Signature: 8a477f597d28d172789f06886806bc55";
    let tag = dir_path.join("CACHEDIR.TAG");
    let Ok(m) = fs::symlink_metadata(&tag) else { return false };
    if crate::sys::is_symlink_or_reparse(&m) || !m.file_type().is_file() {
        return false;
    }
    let Ok(mut f) = crate::sys::open_nonblocking_ro(&tag) else { return false };
    let mut hdr = [0u8; 43];
    std::io::Read::read_exact(&mut f, &mut hdr).is_ok() && &hdr == SIG
}

fn has_verified_venv_marker(dir_path: &Path) -> bool {
    if dir_path.join("pyvenv.cfg").symlink_metadata().is_ok()
        || dir_path.join("bin").join("activate").symlink_metadata().is_ok()
        || dir_path.join("bin").join("python").symlink_metadata().is_ok()
        || dir_path.join("bin").join("python3").symlink_metadata().is_ok()
        || dir_path.join("Scripts").join("activate").symlink_metadata().is_ok()
        || dir_path.join("Scripts").join("python.exe").symlink_metadata().is_ok()
        || dir_path.join("Lib").join("site-packages").symlink_metadata().is_ok()
    {
        return true;
    }
    if let Ok(rd) = fs::read_dir(dir_path.join("lib")) {
        for ent in rd.take(8).flatten() {
            let name = ent.file_name();
            let low = name.to_string_lossy().to_ascii_lowercase();
            if (low.starts_with("python") || low.starts_with("pypy"))
                && ent.path().join("site-packages").symlink_metadata().is_ok()
            {
                return true;
            }
        }
    }
    false
}

fn has_verified_node_modules_marker(dir_path: &Path) -> bool {
    for marker in [".bin", ".package-lock.json", ".modules.yaml", ".pnpm", ".yarn-integrity"] {
        if dir_path.join(marker).symlink_metadata().is_ok() {
            return true;
        }
    }
    if let Ok(rd) = fs::read_dir(dir_path) {
        for ent in rd.take(32).flatten() {
            let p = ent.path();
            if p.join("package.json").symlink_metadata().is_ok() {
                return true;
            }
            let name = ent.file_name();
            if name.to_string_lossy().starts_with('@')
                && let Ok(sub_rd) = fs::read_dir(&p)
            {
                for sub_ent in sub_rd.take(16).flatten() {
                    if sub_ent.path().join("package.json").symlink_metadata().is_ok() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn has_verified_heavy_cache_ancestor(worktree_root: &Path, rel: &Path) -> bool {
    let mut cur = worktree_root.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(os) = comp {
            cur.push(os);
            let Ok(m) = fs::symlink_metadata(&cur) else { return false };
            if crate::sys::is_symlink_or_reparse(&m) || !m.file_type().is_dir() {
                return false;
            }
            if is_verified_heavy_cache_dir(&cur, &os.to_string_lossy()) {
                return true;
            }
        }
    }
    false
}

/// Complete directory probe inside marker-verified heavy directories (skipping leaf compiler/wheel
/// caches while failing closed on `read_dir` errors or `depth > 128` — NEVER silently truncating!)
/// so nested Git repositories (e.g. `pip install -e git+https://...` in `.venv/src/<pkg>/.git`,
/// `target/ext/.git`, `node_modules/<pkg>/.git`, `vendor/org/pkg/.git`) are ALWAYS discovered and
/// snapshotted to Attic instead of unlinked!
fn collect_nested_git_repos_in_heavy_dir(
    worktree_root: &Path,
    heavy_dir: &Path,
    gitlink_paths: Option<&HashSet<PathBuf>>,
) -> io::Result<Vec<PathBuf>> {
    if heavy_dir.file_name().is_some_and(|n| n == ".git") {
        return Ok(Vec::new());
    }
    let Ok(root_m) = fs::symlink_metadata(heavy_dir) else {
        return Ok(Vec::new());
    };
    if crate::sys::is_symlink_or_reparse(&root_m) || !root_m.file_type().is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    let mut stack = vec![(heavy_dir.to_path_buf(), 0usize)];
    #[cfg(unix)]
    let mut perm_restores: Vec<(PathBuf, u32)> = Vec::new();

    let walk_res = (|| -> io::Result<()> {
        while let Some((dir, depth)) = stack.pop() {
            if depth > 128 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("excessive directory depth inside {}", heavy_dir.display()),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let m = match fs::symlink_metadata(&dir) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if crate::sys::is_symlink_or_reparse(&m) || !m.file_type().is_dir() {
                    continue;
                }
                let orig = m.permissions().mode() & 0o7777;
                // Repair BOTH `+r,-x` (`0400`/`0600`) AND `0000` same-UID directories BEFORE
                // probing `dir/.git` or children so `EACCES` can never hide a nested `.git`!
                if (orig & 0o500) != 0o500 {
                    if m.uid() == crate::sys::euid() {
                        fs::set_permissions(&dir, fs::Permissions::from_mode(orig | 0o500))?;
                        perm_restores.push((dir.clone(), orig));
                    } else {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!("unreadable foreign directory {}", dir.display()),
                        ));
                    }
                }
            }
            match dir.join(".git").symlink_metadata() {
                Ok(_) if dir != worktree_root => {
                    if let Ok(rel) = dir.strip_prefix(worktree_root)
                        && !gitlink_paths.is_some_and(|set| set.contains(rel))
                    {
                        found.push(rel.to_path_buf());
                    }
                    continue;
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for ent in rd {
                let ent = match ent {
                    Ok(ent) => ent,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if ent.file_name() == ".git" {
                    continue;
                }
                // `ent.file_type()` uses `getdents64` `d_type` directly on Unix (`0` `lstat`
                // syscalls on regular files across huge `target/**/deps` or `.venv` trees!).
                let ft = match ent.file_type() {
                    Ok(ft) => ft,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if ft.is_dir() && !ft.is_symlink() {
                    let p = ent.path();
                    #[cfg(windows)]
                    {
                        let cm = match p.symlink_metadata() {
                            Ok(cm) => cm,
                            Err(e) if e.kind() == ErrorKind::NotFound => continue,
                            Err(e) => return Err(e),
                        };
                        if crate::sys::is_symlink_or_reparse(&cm) {
                            continue;
                        }
                    }
                    stack.push((p, depth + 1));
                }
            }
        }
        Ok(())
    })();

    #[cfg(unix)]
    for (p, mode) in perm_restores.into_iter().rev() {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
    }
    walk_res?;
    Ok(found)
}

fn collect_precious_files_under(
    worktree_root: &Path,
    start_dir: &Path,
) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut stack = vec![(start_dir.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 128 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "excessive directory nesting depth (> 128) while scanning ignored directory",
            ));
        }
        // Preserve gitignored nested Git repositories (e.g. `ext/` or `target/ext/` containing
        // its own `.git` history/commits) as a single whole directory entry so local commits are NEVER lost!
        if dir != worktree_root
            && dir.join(".git").symlink_metadata().is_ok()
            && let Ok(rel_dir) = dir.strip_prefix(worktree_root)
        {
            found.push(rel_dir.to_path_buf());
            continue;
        }
        // Propagate `read_dir` errors (`EACCES` on `0000` dirs) so unreadable ignored dirs fail closed!
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            let fname = ent.file_name();
            let s = fname.to_string_lossy();
            let p = ent.path();
            let m = fs::symlink_metadata(&p)?;
            let Ok(rel) = p.strip_prefix(worktree_root) else { continue };
            let is_real_dir = m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m);
            if is_real_dir && is_verified_heavy_cache_dir(&p, &s) {
                found.extend(collect_nested_git_repos_in_heavy_dir(worktree_root, &p, None)?);
                continue;
            }
            if is_precious_ignored_entry(worktree_root, rel, &m, is_real_dir) {
                found.push(rel.to_path_buf());
                continue;
            }
            if is_real_dir {
                stack.push((p, depth + 1));
            }
        }
    }
    Ok(found)
}

/// Identifies precious gitignored user files/secrets/data (`*.env`, `prod.env`, `secrets/`,
/// `*.sqlite`, `*.parquet`, `*.log`, `*.pem`, `local_keep.db`, `./job > out`, `vendor/patch.diff`,
/// etc.) outside marker-verified build/env/cache directories while excluding safe placeholder
/// templates (`.env.example`, `.env.sample`) and regenerable OS/editor/compiler artifacts.
fn is_precious_ignored_entry(
    worktree_root: &Path,
    rel: &Path,
    meta: &fs::Metadata,
    is_real_dir: bool,
) -> bool {
    let dir_scope = if is_real_dir { Some(rel) } else { rel.parent() };
    if dir_scope.is_some_and(|d| has_verified_heavy_cache_ancestor(worktree_root, d)) {
        return false;
    }
    let in_secrets_dir = rel.components().any(|comp| {
        if let std::path::Component::Normal(os) = comp {
            let low = os.to_string_lossy().to_ascii_lowercase();
            low == "secrets" || low == ".secrets"
        } else {
            false
        }
    });
    if is_real_dir {
        return in_secrets_dir;
    }
    if !crate::sys::is_symlink_or_reparse(meta) && !meta.file_type().is_file() {
        return false;
    }
    let Some(fname_os) = rel.file_name() else {
        return false;
    };
    let fname = fname_os.to_string_lossy().to_ascii_lowercase();
    if matches!(
        fname.as_str(),
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | ".ds_store"
            | "thumbs.db"
            | "desktop.ini"
            | "cachedir.tag"
    ) || fname.ends_with('~')
    {
        return false;
    }
    if let Some(ext) = Path::new(&fname).extension().and_then(|e| e.to_str()) {
        if matches!(
            ext,
            "swp"
                | "swo"
                | "swn"
                | "pyc"
                | "pyo"
                | "o"
                | "obj"
                | "lo"
                | "la"
                | "rlib"
                | "rmeta"
                | "d"
                | "pdb"
                | "ilk"
                | "exp"
                | "class"
                | "profraw"
                | "gcda"
                | "gcno"
        ) {
            return false;
        }
        if matches!(ext, "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "tfvars" | "env") {
            return true;
        }
    }
    if in_secrets_dir
        || matches!(
            fname.as_str(),
            ".env"
                | ".envrc"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "credentials.json"
                | "client_secret.json"
                | "service-account.json"
                | "master.key"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
        )
        || fname.starts_with(".env.")
    {
        return true;
    }
    // Rescue ALL remaining non-heavy user data/config/log/db files (`<= 512 MiB` archives to
    // Attic cleanly, while `> 512 MiB` triggers `stream_entry_or_subtree`'s fail-closed refusal
    // so oversized gitignored user datasets are NEVER silently deleted on `close` or `gc`!).
    let _ = meta;
    true
}

/// Performs `lstat` on `worktree_root.join(rel)` ONLY after verifying that every strict parent
/// component is a real directory (not a symlink or NTFS reparse point) and that the leaf itself is
/// an archivable regular file, symlink/reparse, or real directory (rejecting FIFOs/sockets/devices).
pub(crate) fn lstat_without_symlink_ancestors(root: &Path, rel: &Path) -> Option<fs::Metadata> {
    let mut cur = root.to_path_buf();
    let mut it = rel.components().peekable();
    while let Some(comp) = it.next() {
        let std::path::Component::Normal(os) = comp else {
            return None;
        };
        cur.push(os);
        let m = fs::symlink_metadata(&cur).ok()?;
        if it.peek().is_some() {
            if !m.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&m) {
                return None;
            }
        } else {
            return (crate::sys::is_symlink_or_reparse(&m)
                || m.file_type().is_file()
                || m.file_type().is_dir())
            .then_some(m);
        }
    }
    None
}

/// Lists all Git worktrees linked to `repo_dir` via pure-Rust `<common_git_dir>/worktrees` scan
/// (`< 0.05 ms`), falling back to `git worktree list --porcelain -z` (or `--porcelain` on Git
/// `< 2.36`, e.g. Debian 10/11 & Ubuntu 20.04/22.04) for bare or reftable repos.
pub fn list_git_worktrees(git_bin: &Path, repo_dir: &Path) -> io::Result<Vec<GitWorktreeEntry>> {
    if !force_legacy_git_fallbacks()
        && let Some(fast) = try_list_git_worktrees_fast(repo_dir)
    {
        return Ok(fast);
    }
    let z_out = if force_legacy_git_fallbacks() {
        None
    } else {
        Some(run_git_ro(git_bin, Some(repo_dir), ["worktree", "list", "--porcelain", "-z"])?)
    };
    let (raw_bytes, sep) = match z_out {
        Some(o) if o.status.success() => (o.stdout, 0u8),
        Some(o) if o.status.code() != Some(129) => {
            return Err(io::Error::other(format!(
                "git worktree list failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )));
        }
        _ => {
            // Git < 2.36 fallback (`-z` not yet supported on `--porcelain`).
            let nl_out = run_git_ro(git_bin, Some(repo_dir), ["worktree", "list", "--porcelain"])?;
            if !nl_out.status.success() {
                // Git 2.5–2.6 fallback (`git worktree add` existed before `git worktree list`!).
                if let Some(fast) = try_list_git_worktrees_fast(repo_dir) {
                    return Ok(fast);
                }
                return Err(io::Error::other(format!(
                    "git worktree list --porcelain failed: {}",
                    String::from_utf8_lossy(&nl_out.stderr).trim()
                )));
            }
            (nl_out.stdout, b'\n')
        }
    };
    let mut entries = Vec::new();
    let mut cur: Option<GitWorktreeEntry> = None;
    for tok_raw in raw_bytes.split(|&b| b == sep) {
        let tok =
            if sep == b'\n' { tok_raw.strip_suffix(b"\r").unwrap_or(tok_raw) } else { tok_raw };
        if tok.is_empty() {
            if let Some(done) = cur.take() {
                entries.push(done);
            }
            continue;
        }
        if let Some(p_raw) = tok.strip_prefix(b"worktree ") {
            if let Some(done) = cur.take() {
                entries.push(done);
            }
            if let Some(p) = path_from_os_bytes(p_raw) {
                cur = Some(GitWorktreeEntry {
                    path: p,
                    head_oid: String::new(),
                    branch: "<detached>".to_string(),
                    is_bare: false,
                    is_detached: false,
                    locked: false,
                });
            }
        } else if let Some(ref mut e) = cur {
            if let Some(h) = tok.strip_prefix(b"HEAD ") {
                e.head_oid = String::from_utf8_lossy(h).into_owned();
            } else if let Some(br) = tok.strip_prefix(b"branch ") {
                let b_str = String::from_utf8_lossy(br);
                e.branch = b_str.strip_prefix("refs/heads/").unwrap_or(&b_str).to_string();
            } else if tok == b"bare" {
                e.is_bare = true;
            } else if tok == b"detached" {
                e.is_detached = true;
                e.branch = "<detached>".to_string();
            } else if tok == b"locked" || tok.starts_with(b"locked ") {
                e.locked = true;
            }
        }
    }
    if let Some(done) = cur.take() {
        entries.push(done);
    }
    Ok(entries)
}

/// Lists ONLY the paths of all Git worktrees linked to `repo_dir` without reading `HEAD` or
/// `packed-refs` (`< 0.03 ms` even at 500+ sandboxes), falling back to `list_git_worktrees`
/// only for bare repositories.
pub fn list_git_worktree_paths(git_bin: &Path, repo_dir: &Path) -> io::Result<Vec<PathBuf>> {
    if !force_legacy_git_fallbacks()
        && let Some(ctx) = try_resolve_repo_context_fast(repo_dir)
        && ctx.common_git_dir.file_name() == Some(OsStr::new(".git"))
        && let Some(primary_root) = ctx.common_git_dir.parent()
    {
        let mut paths = vec![primary_root.to_path_buf()];
        if let Ok(rd) = fs::read_dir(ctx.common_git_dir.join("worktrees")) {
            for ent in rd.flatten() {
                let gd = ent.path();
                let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None) else {
                    continue;
                };
                let abs_gf = if gp.is_absolute() { gp } else { gd.join(gp) };
                if let Some(wt_root) = abs_gf.parent()
                    && wt_root.exists()
                {
                    paths.push(wt_root.to_path_buf());
                }
            }
        }
        return Ok(paths);
    }
    Ok(list_git_worktrees(git_bin, repo_dir)?.into_iter().map(|e| e.path).collect())
}

fn try_list_git_worktrees_fast(repo_dir: &Path) -> Option<Vec<GitWorktreeEntry>> {
    let ctx = try_resolve_repo_context_fast(repo_dir)?;
    if ctx.common_git_dir.file_name() != Some(OsStr::new(".git")) {
        return None; // Bare repo or custom external gitdir -> delegate to git.
    }
    let primary_root = ctx.common_git_dir.parent()?.to_path_buf();
    let mut packed_cache: Option<HashMap<String, String>> = None;
    let mut parse_wt_head = |gd: &Path| -> Option<(String, String, bool)> {
        let hraw = fs::read_to_string(gd.join("HEAD")).ok()?;
        let ht = hraw.trim();
        if let Some(sym) = ht.strip_prefix("ref:") {
            let refname = sym.trim();
            let loose = ctx.common_git_dir.join(refname);
            let oid = if loose.symlink_metadata().is_ok() {
                let raw = fs::read_to_string(&loose).ok()?;
                let trimmed = raw.trim();
                is_hex_oid(trimmed).then(|| trimmed.to_ascii_lowercase())?
            } else {
                let map =
                    packed_cache.get_or_insert_with(|| parse_packed_refs_map(&ctx.common_git_dir));
                map.get(refname)?.clone()
            };
            let br = refname.strip_prefix("refs/heads/").unwrap_or(refname).to_string();
            Some((oid, br, false))
        } else if is_hex_oid(ht) {
            Some((ht.to_ascii_lowercase(), "<detached>".to_string(), true))
        } else {
            None
        }
    };
    let (p_oid, p_br, p_det) = parse_wt_head(&ctx.common_git_dir)?;
    let mut entries = vec![GitWorktreeEntry {
        path: primary_root,
        head_oid: p_oid,
        branch: p_br,
        is_bare: false,
        is_detached: p_det,
        locked: false,
    }];
    let wts_dir = ctx.common_git_dir.join("worktrees");
    if let Ok(rd) = fs::read_dir(&wts_dir) {
        let mut linked = Vec::new();
        for ent in rd.flatten() {
            let gd = ent.path();
            let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None) else {
                continue;
            };
            let abs_gitfile = if gp.is_absolute() { gp } else { gd.join(gp) };
            let Some(wt_root) = abs_gitfile.parent() else { continue };
            if !wt_root.exists() {
                continue;
            }
            // Fall back to `git worktree list --porcelain -z` if any linked worktree has an
            // unborn/orphan HEAD or non-standard ref format so orphan worktrees are never omitted.
            let (oid, br, det) = parse_wt_head(&gd)?;
            linked.push(GitWorktreeEntry {
                path: wt_root.to_path_buf(),
                head_oid: oid,
                branch: br,
                is_bare: false,
                is_detached: det,
                locked: gd.join("locked").exists(),
            });
        }
        linked.sort_by(|a, b| a.path.cmp(&b.path));
        entries.extend(linked);
    }
    Some(entries)
}

/// Fast in-memory `DIRC` v2/v3 `.git/index` top-level directory extractor (`< 0.2 ms`), falling
/// back to `git ls-files -z` for `DIRC` v4 or split indexes.
pub fn tracked_top_level_dirs(git_bin: &Path, worktree_root: &Path) -> HashSet<String> {
    if let Some(gd) = resolve_worktree_gitdir(worktree_root)
        && let Some(raw) = read_dirc_index_bounded(&gd.join("index"), 262_144, 64 * 1024 * 1024)
        && let Some(set) = parse_dirc_top_dirs(&raw)
    {
        return set;
    }
    let mut out = HashSet::new();
    if let Ok(res) = run_git_ro(git_bin, Some(worktree_root), ["ls-files", "-z"])
        && res.status.success()
    {
        for p in res.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let first = p.split(|&b| b == b'/').next().unwrap_or(p);
            if let Ok(s) = std::str::from_utf8(first) {
                out.insert(s.to_string());
            }
        }
    }
    out
}

/// Checks whether ANY tracked Git file in `worktree_root` starts with `rel_dir` (literal pathspec).
pub fn has_tracked_files_under(git_bin: &Path, worktree_root: &Path, rel_dir: &str) -> bool {
    let Ok(res) = run_git_ro(
        git_bin,
        Some(worktree_root),
        ["--literal-pathspecs", "ls-files", "-z", "--", rel_dir],
    ) else {
        return true; // Fail closed: assume tracked if git query fails!
    };
    !res.status.success() || res.stdout.iter().any(|&b| b != 0)
}

fn parse_dirc_top_dirs(raw: &[u8]) -> Option<HashSet<String>> {
    let raw_paths = decode_dirc_entry_paths(raw, 262_144)?;
    let mut set = HashSet::new();
    for path_bytes in &raw_paths {
        if let Some(first) = path_bytes.split(|&b| b == b'/').next()
            && first.len() < path_bytes.len()
            && let Ok(s) = std::str::from_utf8(first)
        {
            set.insert(s.to_string());
        }
    }
    Some(set)
}

/// Full uncached dirty/untracked/unmerged inspection used before `close`, `gc`, or `harvest`.
pub fn resolve_worktree_gitdir_pub(worktree_root: &Path) -> Option<PathBuf> {
    resolve_worktree_gitdir(worktree_root)
}

pub fn inspect_worktree_dirty_and_unmerged(
    git_bin: &Path,
    worktree_root: &Path,
    expected_common_git_dir: Option<&Path>,
    branch_to_exclude: Option<&str>,
    base_oid: Option<&str>,
) -> io::Result<WorktreeDirtyReport> {
    // Guard against a missing `.git` file inside `--local` `worktrees/<name>` OR a recreated
    // standalone repo (`rm .git && git init`) inside the sandbox!
    if worktree_root.join(".git").symlink_metadata().is_err() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("sandbox {} is missing its .git link", worktree_root.display()),
        ));
    }
    let (reported_top, abs_common, head_oid_now) =
        if let Some(ctx) = try_resolve_repo_context_fast(worktree_root) {
            (ctx.worktree_root, ctx.common_git_dir, ctx.head_oid)
        } else {
            let h_out = run_git_ro(git_bin, Some(worktree_root), ["rev-parse", "HEAD"])?;
            if !h_out.status.success() {
                return Err(io::Error::other("git rev-parse HEAD failed in sandbox"));
            }
            let h_oid = String::from_utf8_lossy(&h_out.stdout).trim().to_string();
            let top = git_rev_parse_single_path(git_bin, worktree_root, "--show-toplevel")?;
            let common = git_rev_parse_single_path(git_bin, worktree_root, "--git-common-dir")?;
            (top, common, h_oid)
        };
    let canon_wt = crate::sys::canonicalize_portable(worktree_root)
        .unwrap_or_else(|_| worktree_root.to_path_buf());
    let canon_top = crate::sys::canonicalize_portable(&reported_top).unwrap_or(reported_top);
    if canon_wt != canon_top {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "sandbox .git resolved to parent repository instead of sandbox root",
        ));
    }
    if let Some(exp_common) = expected_common_git_dir {
        let c_got = crate::sys::canonicalize_portable(&abs_common).unwrap_or(abs_common);
        let c_exp = crate::sys::canonicalize_portable(exp_common)
            .unwrap_or_else(|_| exp_common.to_path_buf());
        if c_got != c_exp {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sandbox .git common directory no longer matches lease repository",
            ));
        }
    }

    // `--ignore-submodules=none` ensures submodules with `ignore = all` never hide dirty work,
    // `--ignored=matching` (with automatic `--ignored` fallback on Git < 2.16 such as Debian 9
    // `git 2.11` & RHEL 7 SCL `rh-git29`, using `--porcelain` supported since Git 1.7.0) surfaces
    // ignored entries in 0 extra subprocesses, and non-empty `stderr` fails closed!
    let st_out = if force_legacy_git_fallbacks() {
        run_git_ro(
            git_bin,
            Some(worktree_root),
            [
                "-c",
                "status.renames=false",
                "status",
                "--porcelain",
                "-z",
                "-uall",
                "--ignored",
                "--ignore-submodules=none",
            ],
        )?
    } else {
        let first = run_git_ro(
            git_bin,
            Some(worktree_root),
            [
                "-c",
                "status.renames=false",
                "status",
                "--porcelain",
                "-z",
                "-uall",
                "--ignored=matching",
                "--ignore-submodules=none",
            ],
        )?;
        if first.status.code() == Some(129) {
            run_git_ro(
                git_bin,
                Some(worktree_root),
                [
                    "-c",
                    "status.renames=false",
                    "status",
                    "--porcelain",
                    "-z",
                    "-uall",
                    "--ignored",
                    "--ignore-submodules=none",
                ],
            )?
        } else {
            first
        }
    };
    if !st_out.status.success() || !st_out.stderr.is_empty() {
        return Err(io::Error::other(format!(
            "git status failed or reported unreadable paths: {}",
            String::from_utf8_lossy(&st_out.stderr).trim()
        )));
    }

    let entries = parse_porcelain_v1_z(&st_out.stdout);
    let mut rep = WorktreeDirtyReport::default();
    let mut seen_save = BTreeSet::new();
    let mut seen_del = BTreeSet::new();

    let route_porcelain_path = |p: PathBuf,
                                was_deleted_or_orig: bool,
                                save: &mut BTreeSet<PathBuf>,
                                del: &mut BTreeSet<PathBuf>| {
        match lstat_without_symlink_ancestors(worktree_root, &p) {
            // Absent from disk, behind a symlinked parent dir (`rm -rf sub && ln -s /ext sub`),
            // or replaced by a special FIFO/socket/device: mark deleted so `restore` unlinks `HEAD`!
            None => {
                del.insert(p);
            }
            // Tracked file/symlink deleted (`D`/`R`) and replaced on disk by a real directory
            // (`rm foo && mkdir foo`): mark `foo` deleted so `restore` unlinks `HEAD`'s `foo`
            // before recreating `foo/`'s unignored/precious contents (without sweeping `foo/target/`)!
            Some(m)
                if was_deleted_or_orig
                    && m.file_type().is_dir()
                    && !crate::sys::is_symlink_or_reparse(&m) =>
            {
                del.insert(p);
            }
            Some(_) => {
                save.insert(p);
            }
        }
    };

    for e in entries {
        if e.x == b'?' && e.y == b'?' {
            let trimmed_bytes = os_bytes_from_path(&e.path)
                .strip_suffix(b"/")
                .unwrap_or_else(|| os_bytes_from_path(&e.path));
            let clean_p = path_from_os_bytes(trimmed_bytes).unwrap_or(e.path);
            if lstat_without_symlink_ancestors(worktree_root, &clean_p).is_some() {
                rep.untracked_count += 1;
                seen_save.insert(clean_p);
            }
            continue;
        }
        if e.x == b'!' && e.y == b'!' {
            let trimmed_bytes = os_bytes_from_path(&e.path)
                .strip_suffix(b"/")
                .unwrap_or_else(|| os_bytes_from_path(&e.path));
            if let Some(clean_rel) = path_from_os_bytes(trimmed_bytes)
                && !clean_rel.as_os_str().is_empty()
                && let Some(m) = lstat_without_symlink_ancestors(worktree_root, &clean_rel)
            {
                let full = worktree_root.join(&clean_rel);
                let is_real_dir = m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m);
                if is_precious_ignored_entry(worktree_root, &clean_rel, &m, is_real_dir) {
                    rep.untracked_count += 1;
                    seen_save.insert(clean_rel);
                } else if is_real_dir
                    && !has_verified_heavy_cache_ancestor(worktree_root, &clean_rel)
                {
                    // Walk non-heavy ignored directories (e.g. `config/prod.pem`, `data/x.parquet`)
                    // without following symlinks so precious files inside pattern-ignored folders
                    // are NEVER silently deleted!
                    for prec_rel in collect_precious_files_under(worktree_root, &full)? {
                        rep.untracked_count += 1;
                        seen_save.insert(prec_rel);
                    }
                } else if is_real_dir {
                    // Even inside marker-verified heavy dirs (`.venv/src/foo/.git`, `target/ext/.git`),
                    // preserve any nested Git repository!
                    for nested_rel in
                        collect_nested_git_repos_in_heavy_dir(worktree_root, &full, None)?
                    {
                        rep.untracked_count += 1;
                        seen_save.insert(nested_rel);
                    }
                }
            }
            continue;
        }
        if e.x != b' ' {
            rep.staged_count += 1;
        }
        if e.y != b' ' {
            rep.unstaged_count += 1;
        }
        let is_del = e.x == b'D' || e.y == b'D';
        route_porcelain_path(e.path, is_del, &mut seen_save, &mut seen_del);
        if (e.x == b'R' || e.y == b'R')
            && let Some(orig) = e.orig_path
        {
            route_porcelain_path(orig, true, &mut seen_save, &mut seen_del);
        }
    }

    // Detect actually-modified or non-sparse-deleted `assume-unchanged` (`CE_VALID`) /
    // `skip-worktree` (`CE_SKIP_WORKTREE`) entries (`0` subprocesses in the common case where
    // `decode_dirc_entry_paths` succeeded!), while leaving clean sparse-checkout exclusions untouched!
    let wt_gitdir = resolve_worktree_gitdir(worktree_root);
    for (hp, is_present) in
        find_dirty_hidden_index_flag_paths(git_bin, worktree_root, wt_gitdir.as_deref())?
    {
        rep.unstaged_count += 1;
        if is_present {
            seen_save.insert(hp);
        } else {
            seen_del.insert(hp);
        }
    }

    // Collect tracked `160000` gitlink (submodule) paths:
    // - ONLY a genuinely empty uninitialized directory (`read_dir` succeeds with 0 entries) is
    //   skipped as clean; any populated submodule (whether containing `.git` OR user files written
    //   inside an uninitialized submodule folder!) triggers Attic quarantine (`dirty.tar.zst` +
    //   `modules.tar.zst`) so zero submodule or user files are ever lost!
    let gitlink_paths = list_tracked_gitlink_paths(git_bin, worktree_root);
    for gl in &gitlink_paths {
        if is_gitlink_dir_dirty_or_populated(worktree_root, gl) {
            seen_save.retain(|q| q == gl || !q.starts_with(gl));
            if seen_save.insert(gl.clone()) {
                rep.untracked_count += 1;
            }
        }
    }

    // Detect non-ignored EMPTY untracked directories AND non-ignored untracked nested Git
    // repositories (`subrepo/.git`, including unborn `HEAD`!) — failing closed on `0000` dirs!
    let (empty_dirs, nested_git_dirs) =
        find_unignored_empty_and_nested_git_dirs(git_bin, worktree_root, &gitlink_paths)?;
    for empty_rel in empty_dirs {
        if seen_save.insert(empty_rel) {
            rep.untracked_count += 1;
        }
    }
    for ng_rel in nested_git_dirs {
        // Remove any individual files inside `ng_rel` so `stream_entry_or_subtree` archives the
        // entire nested repository (including `ng_rel/.git`) once!
        seen_save.retain(|q| q == &ng_rel || !q.starts_with(&ng_rel));
        if seen_save.insert(ng_rel) {
            rep.untracked_count += 1;
        }
    }

    rep.dirty_or_untracked_paths = seen_save.into_iter().collect();
    rep.deleted_tracked_paths = seen_del.into_iter().collect();

    // Check in-progress Git sequencer/merge/bisect/submodule/lock state inside worktree gitdir.
    if let Some(ref gd) = wt_gitdir {
        if gd.join("locked").symlink_metadata().is_ok() {
            rep.is_locked = true;
            rep.has_git_state_or_stash = true;
        }
        if gd.join("modules").symlink_metadata().is_ok() {
            // Ensure `<wt_gitdir>/modules` ALWAYS triggers Attic `modules.tar.zst` archive even if
            // the working-tree gitlink directory was unlinked!
            rep.untracked_count += 1;
        }
        if find_active_git_sequencer_marker(gd).is_some() {
            rep.has_git_state_or_stash = true;
        }
        if !rep.has_git_state_or_stash && has_any_worktree_scoped_ref(git_bin, worktree_root, gd) {
            rep.has_git_state_or_stash = true;
        }
    }

    if let Some(base) = base_oid.filter(|b| !b.is_empty())
        && let Ok(cnt_out) = run_git_ro(
            git_bin,
            Some(worktree_root),
            ["rev-list", "--count", &format!("{base}..HEAD")],
        )
        && cnt_out.status.success()
    {
        rep.commits_ahead_of_base =
            String::from_utf8_lossy(&cnt_out.stdout).trim().parse::<usize>().unwrap_or(0);
    }

    // Exact unmerged commit check across BOTH `HEAD` AND `refs/heads/<lease.branch>` (so detaching
    // or switching branches inside the sandbox never hides commits on `ztree/<name>`!).
    let mut rev_args: Vec<OsString> =
        vec!["rev-list".into(), "-n".into(), "1".into(), "HEAD".into()];
    let mut short_excl_opt: Option<&str> = None;
    if let Some(excl) = branch_to_exclude.filter(|b| !b.is_empty() && *b != "<detached>") {
        let short = excl.strip_prefix("refs/heads/").unwrap_or(excl);
        short_excl_opt = Some(short);
        let full_br = format!("refs/heads/{short}");
        if let Ok(sr) =
            run_git_ro(git_bin, Some(worktree_root), ["rev-parse", "--verify", "-q", &full_br])
            && sr.status.success()
        {
            let boid = String::from_utf8_lossy(&sr.stdout).trim().to_string();
            if !boid.is_empty() {
                rep.branch_tip_oid = Some(boid);
                rev_args.push(full_br.into());
            }
        }
    }
    rev_args.push("--not".into());
    // Exclude ALL ephemeral `ztree/*` peer sandbox branches (not only this sandbox's own branch!)
    // so a commit shared ONLY between two ephemeral sandboxes is never mistaken for merged into
    // trunk if both sandboxes are closed concurrently!
    rev_args.push("--exclude=ztree/*".into());
    if let Some(short) = short_excl_opt {
        rev_args.push(format!("--exclude={short}").into());
    }
    rev_args.extend(["--branches".into(), "--remotes".into(), "--tags".into()]);
    match run_git_ro(git_bin, Some(worktree_root), &rev_args) {
        Ok(ro) if ro.status.success() => {
            let unmerged_by_oid = !ro.stdout.trim_ascii().is_empty();
            rep.has_unmerged_commits = unmerged_by_oid
                && !all_commits_strictly_in_trunk(
                    git_bin,
                    worktree_root,
                    branch_to_exclude,
                    rep.branch_tip_oid.as_deref(),
                );
        }
        _ => {
            rep.has_unmerged_commits = true; // Fail closed!
        }
    }

    rep.state_fingerprint = compute_worktree_state_fingerprint(
        git_bin,
        worktree_root,
        &head_oid_now,
        rep.branch_tip_oid.as_deref(),
        rep.staged_count > 0,
        &rep.dirty_or_untracked_paths,
        &rep.deleted_tracked_paths,
    )?;

    Ok(rep)
}

/// Returns `(rel_path, exists_on_disk)` ONLY for `assume-unchanged` (`CE_VALID`) or
/// `skip-worktree` (`CE_SKIP_WORKTREE`) entries that were genuinely modified on disk or deleted
/// outside sparse-checkout. Fast-exits in pure Rust (`0` subprocesses) whenever `.git/index` is a
/// standard `DIRC` v2/v3/v4 without those flags.
pub(crate) fn find_dirty_hidden_index_flag_paths(
    git_bin: &Path,
    worktree_root: &Path,
    wt_gitdir: Option<&Path>,
) -> io::Result<Vec<(PathBuf, bool)>> {
    if let Some(gd) = wt_gitdir {
        let idx_path = gd.join("index");
        if !idx_path.exists() {
            return Ok(Vec::new());
        }
        if let Some(raw) = read_dirc_index_bounded(&idx_path, 65_536, 16 * 1024 * 1024)
            && decode_dirc_entry_paths(&raw, 65_536).is_some()
        {
            return Ok(Vec::new());
        }
    }
    let out = run_git_ro(git_bin, Some(worktree_root), ["ls-files", "-v", "-z"])?;
    if !out.status.success() {
        return Err(io::Error::other("git ls-files -v failed in sandbox"));
    }
    let mut flagged: Vec<(u8, PathBuf)> = Vec::new();
    for rec in out.stdout.split(|&b| b == 0).filter(|s| s.len() >= 3 && s[1] == b' ') {
        let tag = rec[0];
        if (tag.is_ascii_lowercase() || tag == b'S')
            && let Some(p) = path_from_os_bytes(&rec[2..])
        {
            flagged.push((tag, p));
        }
    }
    if flagged.is_empty() {
        return Ok(Vec::new());
    }

    let sparse_active =
        run_git_ro(git_bin, Some(worktree_root), ["config", "--bool", "core.sparseCheckout"])
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
            });

    let stage_out = run_git_ro(git_bin, Some(worktree_root), ["ls-files", "--stage", "-z"])?;
    if !stage_out.status.success() {
        return Err(io::Error::other("git ls-files --stage failed in sandbox"));
    }
    let mut index_info: HashMap<PathBuf, (String, String)> = HashMap::new();
    for rec in stage_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else { continue };
        let Ok(hdr) = std::str::from_utf8(&rec[..tab]) else { continue };
        let mut parts = hdr.split_ascii_whitespace();
        let (Some(mode), Some(oid), Some(stage)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if stage == "0"
            && let Some(p) = path_from_os_bytes(&rec[tab + 1..])
        {
            index_info.insert(p, (mode.to_string(), oid.to_ascii_lowercase()));
        }
    }

    #[cfg(unix)]
    let file_mode_enabled =
        run_git_ro(git_bin, Some(worktree_root), ["config", "--bool", "core.fileMode"])
            .ok()
            .and_then(|o| {
                o.status
                    .success()
                    .then(|| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("true"))
            })
            .unwrap_or(true);

    let mut dirty = Vec::new();
    let mut to_hash_batch: Vec<PathBuf> = Vec::new();
    for (tag, p) in flagged {
        let full = worktree_root.join(&p);
        match lstat_without_symlink_ancestors(worktree_root, &p) {
            None => {
                match fs::symlink_metadata(&full) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        if tag == b'S' && sparse_active {
                            continue; // Clean sparse-checkout exclusion!
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotADirectory => {}
                    Err(e) => return Err(e), // Fail closed on EACCES / unreadable ancestor!
                    Ok(_) => {}
                }
                dirty.push((p, false));
            }
            Some(m) => {
                let Some((idx_mode, idx_oid)) = index_info.get(&p) else {
                    let save_ok = crate::sys::is_symlink_or_reparse(&m) || m.file_type().is_file();
                    dirty.push((p, save_ok));
                    continue;
                };
                if idx_mode == "160000" {
                    continue;
                }
                let idx_is_link = idx_mode == "120000";
                let type_matches = if idx_is_link {
                    crate::sys::is_symlink_or_reparse(&m)
                } else {
                    m.file_type().is_file()
                };
                if !type_matches {
                    // If replaced by a real directory, mark `is_present = false` so `seen_del`
                    // unlinks `HEAD`'s file while the directory's own files/empty-dir are saved;
                    // if replaced by a symlink/file, mark `is_present = true`!
                    let save_ok = crate::sys::is_symlink_or_reparse(&m) || m.file_type().is_file();
                    dirty.push((p, save_ok));
                    continue;
                }
                #[cfg(unix)]
                if !idx_is_link && file_mode_enabled {
                    use std::os::unix::fs::PermissionsExt;
                    let disk_exec = (m.permissions().mode() & 0o111) != 0;
                    let idx_exec = idx_mode == "100755";
                    if disk_exec != idx_exec {
                        dirty.push((p, true));
                        continue;
                    }
                }
                if idx_is_link {
                    // Hash the `readlink` target bytes directly (`git hash-object -t blob --stdin`),
                    // NEVER calling `git hash-object <path>` which `open()`s symlink targets/FIFOs!
                    let Ok(link_tgt) = fs::read_link(&full) else {
                        dirty.push((p, true));
                        continue;
                    };
                    let mut child = git_cmd_clean(git_bin)
                        .current_dir(worktree_root)
                        .args(["hash-object", "-t", "blob", "--stdin"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()?;
                    if let Some(mut sin) = child.stdin.take() {
                        let _ = sin.write_all(os_bytes_from_path(&link_tgt));
                    }
                    let ho = child.wait_with_output()?;
                    let got = String::from_utf8_lossy(&ho.stdout).trim().to_ascii_lowercase();
                    if !ho.status.success() || got != *idx_oid {
                        dirty.push((p, true));
                    }
                    continue;
                }
                let raw_b = os_bytes_from_path(&p);
                if raw_b.contains(&b'\n') || raw_b.contains(&b'\r') || raw_b.starts_with(b"\"") {
                    let ho = run_git_ro(
                        git_bin,
                        Some(worktree_root),
                        [OsStr::new("hash-object"), OsStr::new("--"), p.as_os_str()],
                    )?;
                    let got = String::from_utf8_lossy(&ho.stdout).trim().to_ascii_lowercase();
                    if !ho.status.success() || got != *idx_oid {
                        dirty.push((p, true));
                    }
                } else {
                    to_hash_batch.push(p);
                }
            }
        }
    }

    if !to_hash_batch.is_empty() {
        let mut child = git_cmd_clean(git_bin)
            .current_dir(worktree_root)
            .args(["hash-object", "--stdin-paths"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child_in = child.stdin.take();
        let out = std::thread::scope(|s| -> io::Result<Output> {
            let batch_ref = &to_hash_batch;
            let writer = s.spawn(move || {
                if let Some(mut sin) = child_in.take() {
                    for p in batch_ref {
                        let _ = sin.write_all(os_bytes_from_path(p));
                        let _ = sin.write_all(b"\n");
                    }
                }
            });
            let res = child.wait_with_output();
            let _ = writer.join();
            res
        })?;
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .collect();
        if !out.status.success() || lines.len() != to_hash_batch.len() {
            for p in to_hash_batch {
                dirty.push((p, true));
            }
        } else {
            for (p, got_oid) in to_hash_batch.into_iter().zip(lines) {
                let want_oid = index_info.get(&p).map(|(_, o)| o.as_str()).unwrap_or("");
                if got_oid != want_oid {
                    dirty.push((p, true));
                }
            }
        }
    }
    Ok(dirty)
}

pub(crate) fn list_tracked_gitlink_paths(git_bin: &Path, worktree_root: &Path) -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    let Ok(out) = run_git_ro(git_bin, Some(worktree_root), ["ls-files", "--stage", "-z"]) else {
        return set;
    };
    if !out.status.success() {
        return set;
    }
    for rec in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if rec.starts_with(b"160000 ")
            && let Some(tab) = rec.iter().position(|&b| b == b'\t')
            && let Some(p) = path_from_os_bytes(&rec[tab + 1..])
        {
            set.insert(p);
        }
    }
    set
}

#[allow(clippy::too_many_arguments)]
fn compute_worktree_state_fingerprint(
    git_bin: &Path,
    worktree_root: &Path,
    head_oid: &str,
    branch_tip_oid: Option<&str>,
    has_staged_changes: bool,
    dirty_paths: &[PathBuf],
    deleted_paths: &[PathBuf],
) -> io::Result<u64> {
    let mut buf = Vec::with_capacity(1024);
    buf.extend_from_slice(head_oid.as_bytes());
    buf.push(0);
    if let Some(bt) = branch_tip_oid {
        buf.extend_from_slice(bt.as_bytes());
    }
    buf.push(0);
    buf.push(u8::from(has_staged_changes));
    if has_staged_changes {
        let stage_out = run_git_ro(git_bin, Some(worktree_root), ["ls-files", "--stage", "-z"])?;
        if !stage_out.status.success() {
            return Err(io::Error::other("git ls-files --stage failed during fingerprint"));
        }
        buf.extend_from_slice(&crate::auth::xxh64(&stage_out.stdout, 0).to_le_bytes());
        buf.extend_from_slice(&(stage_out.stdout.len() as u64).to_le_bytes());
    }
    for del in deleted_paths {
        buf.extend_from_slice(os_bytes_from_path(del));
        buf.push(0xff);
    }
    let _anc_guard =
        crate::sys::TempAncestorSearchGuard::enable_for_paths(worktree_root, dirty_paths);
    for rel in dirty_paths {
        hash_entry_stat_recursive(&worktree_root.join(rel), rel, &mut buf, 0)?;
    }
    Ok(crate::auth::xxh64(&buf, 0x517c_c1b7_2722_0a95))
}

fn hash_entry_stat_recursive(
    full: &Path,
    rel: &Path,
    acc: &mut Vec<u8>,
    depth: usize,
) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory depth (> 128) during state fingerprint",
        ));
    }
    acc.extend_from_slice(os_bytes_from_path(rel));
    acc.push(0);
    let m = match fs::symlink_metadata(full) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            acc.push(0xfe);
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    acc.extend_from_slice(&m.len().to_le_bytes());
    #[cfg(unix)]
    {
        acc.extend_from_slice(&m.mode().to_le_bytes());
        acc.extend_from_slice(&m.ino().to_le_bytes());
        acc.extend_from_slice(&m.mtime().to_le_bytes());
        acc.extend_from_slice(&m.mtime_nsec().to_le_bytes());
        if !m.file_type().is_dir() {
            acc.extend_from_slice(&m.ctime().to_le_bytes());
            acc.extend_from_slice(&m.ctime_nsec().to_le_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        acc.push(u8::from(m.permissions().readonly()));
        if let Ok(mt) = m.modified()
            && let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH)
        {
            acc.extend_from_slice(&(d.as_nanos() as u64).to_le_bytes());
        }
    }
    if crate::sys::is_symlink_or_reparse(&m) {
        let tgt = fs::read_link(full)?;
        acc.extend_from_slice(os_bytes_from_path(&tgt));
    } else if m.file_type().is_dir() {
        #[cfg(unix)]
        let _dir_guard = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let orig = m.permissions().mode() & 0o7777;
            if (orig & 0o500) != 0o500 && m.uid() == crate::sys::euid() {
                fs::set_permissions(full, fs::Permissions::from_mode(orig | 0o500))?;
                Some((full, orig))
            } else {
                None
            }
        };
        let kids_res = (|| -> io::Result<()> {
            let mut kids: Vec<OsString> = Vec::new();
            for ent in fs::read_dir(full)? {
                kids.push(ent?.file_name());
            }
            kids.sort();
            for k in kids {
                hash_entry_stat_recursive(&full.join(&k), &rel.join(&k), acc, depth + 1)?;
            }
            Ok(())
        })();
        #[cfg(unix)]
        if let Some((p, orig)) = _dir_guard {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(orig));
        }
        kids_res?;
    }
    Ok(())
}

fn normalize_git_probe_slashes(raw: &[u8]) -> Vec<u8> {
    #[cfg(windows)]
    {
        raw.iter().map(|&b| if b == b'\\' { b'/' } else { b }).collect()
    }
    #[cfg(not(windows))]
    {
        raw.to_vec()
    }
}

pub(crate) fn find_unignored_empty_and_nested_git_dirs(
    git_bin: &Path,
    worktree_root: &Path,
    gitlink_paths: &HashSet<PathBuf>,
) -> io::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut empty_candidates = Vec::new();
    let mut nested_git_candidates = Vec::new();
    let mut stack = vec![worktree_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        // Propagate `read_dir` errors so an unreadable `0000` directory fails closed instead of
        // appearing empty/clean!
        let rd = fs::read_dir(&dir)?;
        let mut child_count = 0usize;
        for ent in rd {
            let ent = ent?;
            let fname = ent.file_name();
            let s = fname.to_string_lossy();
            let p = ent.path();
            child_count += 1;
            if child_count == 1 {
                // Fail closed with `EACCES` if `dir` is `+r,-x` (`0400`/`0600`) so `git status`
                // cannot silently miss untracked files inside a non-searchable directory!
                let _ = p.symlink_metadata()?;
            }
            if s == ".git" && dir == worktree_root {
                continue;
            }
            if is_verified_heavy_cache_dir(&p, &s) {
                nested_git_candidates.extend(collect_nested_git_repos_in_heavy_dir(
                    worktree_root,
                    &p,
                    Some(gitlink_paths),
                )?);
                continue;
            }
            let ft = ent.file_type()?;
            if ft.is_dir() && !ft.is_symlink() {
                if p.join(".git").symlink_metadata().is_ok() {
                    if let Ok(rel) = p.strip_prefix(worktree_root)
                        && !gitlink_paths.contains(rel)
                    {
                        nested_git_candidates.push(rel.to_path_buf());
                    }
                } else {
                    stack.push(p);
                }
            }
        }
        if child_count == 0
            && dir != worktree_root
            && let Ok(rel) = dir.strip_prefix(worktree_root)
            && !gitlink_paths.contains(rel)
        {
            empty_candidates.push(rel.to_path_buf());
        }
    }
    if empty_candidates.is_empty() && nested_git_candidates.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    // Batch ALL directory ignore probes into ONE single `git check-ignore --no-index -z --stdin`
    // (normalizing Windows `\` separators to `/` so `ignored_set` matches cross-platform)!
    let mut child = git_cmd_clean(git_bin)
        .current_dir(worktree_root)
        .args(["check-ignore", "--no-index", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child_in = child.stdin.take();
    let ci_out = std::thread::scope(|s| -> io::Result<Output> {
        let ec = &empty_candidates;
        let ng = &nested_git_candidates;
        let writer = s.spawn(move || {
            if let Some(mut sin) = child_in.take() {
                for rel in ec.iter().chain(ng.iter()) {
                    let norm = normalize_git_probe_slashes(os_bytes_from_path(rel));
                    let _ = sin.write_all(&norm);
                    let _ = sin.write_all(b"/\0");
                }
            }
        });
        let res = child.wait_with_output();
        let _ = writer.join();
        res
    })?;

    // Exit code 0 = at least one ignored, 1 = none ignored; any other code fails closed!
    if !matches!(ci_out.status.code(), Some(0 | 1)) {
        return Ok((empty_candidates, nested_git_candidates));
    }
    let mut ignored_set: HashSet<Vec<u8>> = HashSet::new();
    for raw in ci_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let norm = normalize_git_probe_slashes(raw);
        let trimmed = norm.strip_suffix(b"/").unwrap_or(&norm);
        ignored_set.insert(trimmed.to_vec());
    }
    let filter_unignored = |cands: Vec<PathBuf>| -> Vec<PathBuf> {
        let mut out = Vec::new();
        for rel in cands {
            let norm = normalize_git_probe_slashes(os_bytes_from_path(&rel));
            let trimmed = norm.strip_suffix(b"/").unwrap_or(&norm);
            if !ignored_set.contains(trimmed) {
                out.push(rel);
            }
        }
        out
    };
    Ok((filter_unignored(empty_candidates), filter_unignored(nested_git_candidates)))
}

/// Strict zero-false-positive proof that cherry-picked commits on `HEAD` are 100% present in trunk:
/// 1. If `refs/heads/<branch>` exists, its tip must equal `HEAD` (no detached divergence).
/// 2. Every commit in `<trunk>..HEAD` must be non-merge AND have a non-empty tree diff (never
///    dropping `--allow-empty` commits!).
/// 3. `git cherry <trunk> HEAD` must mark every commit `- `.
/// 4. `git merge-tree --write-tree <trunk> HEAD` must succeed AND yield the EXACT same tree OID as
///    `<trunk>^{tree}` (proving exact byte/whitespace/mode identity and rejecting reverted commits!).
fn all_commits_strictly_in_trunk(
    git_bin: &Path,
    worktree_root: &Path,
    branch_to_exclude: Option<&str>,
    branch_tip_oid: Option<&str>,
) -> bool {
    let Ok(head_out) = run_git_ro(git_bin, Some(worktree_root), ["rev-parse", "HEAD"]) else {
        return false;
    };
    if !head_out.status.success() {
        return false;
    }
    let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    if let Some(btip) = branch_tip_oid
        && btip != head_oid
    {
        return false;
    }
    let excl_short = branch_to_exclude.map(|b| b.strip_prefix("refs/heads/").unwrap_or(b));
    for cand in ["main", "master", "trunk"] {
        if excl_short == Some(cand) {
            continue;
        }
        let full_ref = format!("refs/heads/{cand}");
        let Ok(commits_out) =
            run_git_ro(git_bin, Some(worktree_root), ["rev-list", &format!("{full_ref}..HEAD")])
        else {
            continue;
        };
        if !commits_out.status.success() {
            continue;
        }
        let commits: Vec<&str> = std::str::from_utf8(&commits_out.stdout)
            .unwrap_or("")
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if commits.is_empty() || commits.len() > 64 {
            continue;
        }
        // Reject merge commits and `--allow-empty` commits:
        let Ok(m_out) = run_git_ro(
            git_bin,
            Some(worktree_root),
            ["rev-list", "-n", "1", "--merges", &format!("{full_ref}..HEAD")],
        ) else {
            continue;
        };
        if !m_out.status.success() || !m_out.stdout.trim_ascii().is_empty() {
            continue;
        }
        let mut any_empty = false;
        for c in &commits {
            let non_empty = run_git_ro(
                git_bin,
                Some(worktree_root),
                ["diff-tree", "--no-commit-id", "--name-only", "-r", c],
            )
            .is_ok_and(|o| o.status.success() && !o.stdout.trim_ascii().is_empty());
            if !non_empty {
                any_empty = true;
                break;
            }
        }
        if any_empty {
            continue;
        }
        let Ok(ch_out) = run_git_ro(git_bin, Some(worktree_root), ["cherry", &full_ref, "HEAD"])
        else {
            continue;
        };
        if !ch_out.status.success() {
            continue;
        }
        let s = String::from_utf8_lossy(&ch_out.stdout);
        let mut saw_any = false;
        let mut all_applied = true;
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            saw_any = true;
            if !line.starts_with("- ") {
                all_applied = false;
                break;
            }
        }
        if !saw_any || !all_applied {
            continue;
        }
        // Exact tree identity proof: merging HEAD into `full_ref` produces `full_ref^{tree}`!
        if merge_produces_identical_trunk_tree(git_bin, worktree_root, &full_ref) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct ClassicMergeStanza {
    header: String,
    path: String,
    base_mode: String,
    our_mode: String,
    their_mode: String,
    base_oid: String,
    our_oid: String,
    their_oid: String,
    has_conflict_markers: bool,
    saw_diff_hunk: bool,
}

impl ClassicMergeStanza {
    fn is_conflict(&self) -> bool {
        if self.has_conflict_markers {
            return true;
        }
        // Any tree (`040000` / `40000`) participating in a file stanza indicates a D/F conflict!
        if [&self.base_mode, &self.our_mode, &self.their_mode]
            .iter()
            .any(|m| m.as_str() == "040000" || m.as_str() == "40000")
        {
            return true;
        }
        match self.header.as_str() {
            "directory/file" | "file/directory" => true,
            // In Git's 3-arg `merge-tree`:
            // - Clean remote `git rm` (`resolve(info, ours, NULL)`) prints `base == our`!
            // - Modify/delete conflict (`unresolved`) has `base != our`!
            "removed in remote" => self.base_oid != self.our_oid || self.base_mode != self.our_mode,
            // - Clean local `git rm` has `base == their`; modify/delete conflict has `base != their`!
            "removed in local" => {
                self.base_oid != self.their_oid || self.base_mode != self.their_mode
            }
            "added in both" => self.our_oid != self.their_oid || self.our_mode != self.their_mode,
            "changed in both" => {
                let mode_conflict = self.our_mode != self.their_mode
                    && self.our_mode != self.base_mode
                    && self.their_mode != self.base_mode;
                let non_blob_conflict = (self.our_mode == "160000"
                    || self.their_mode == "160000"
                    || self.our_mode == "120000"
                    || self.their_mode == "120000")
                    && self.our_oid != self.their_oid;
                // Conflicting binary blobs (`ll_binary_merge`) produce `our_oid != their_oid`
                // with ZERO `@@` text diff hunks!
                let silent_binary_conflict = self.our_oid != self.their_oid
                    && self.our_oid != self.base_oid
                    && self.their_oid != self.base_oid
                    && !self.saw_diff_hunk;
                mode_conflict || non_blob_conflict || silent_binary_conflict
            }
            _ => false,
        }
    }
}

fn parse_classic_merge_tree_3arg(raw: &[u8], stderr: &[u8]) -> Vec<ClassicMergeStanza> {
    let text = String::from_utf8_lossy(raw);
    let err_txt = String::from_utf8_lossy(stderr);
    let mut bin_conflict_paths: HashSet<String> = HashSet::new();
    for eline in err_txt.lines() {
        if let Some(rest) = eline.trim().strip_prefix("warning: Cannot merge binary files: ") {
            let p = rest.rsplit_once(" (").map(|(lhs, _)| lhs).unwrap_or(rest);
            if !p.is_empty() {
                bin_conflict_paths.insert(p.to_string());
            }
        }
    }
    let mut stanzas: Vec<ClassicMergeStanza> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let first = line.as_bytes()[0];
        if !matches!(first, b' ' | b'@' | b'+' | b'-' | b'\\' | b'=') {
            stanzas
                .push(ClassicMergeStanza { header: line.trim().to_string(), ..Default::default() });
            continue;
        }
        let Some(cur) = stanzas.last_mut() else { continue };
        if line.starts_with("@@") {
            cur.saw_diff_hunk = true;
            continue;
        }
        if (cur.header == "changed in both" || cur.header == "added in both")
            && (line.starts_with("+<<<<<<<") || line.contains("Cannot merge binary files"))
        {
            cur.has_conflict_markers = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("  ") {
            let mut parts = rest.split_ascii_whitespace();
            let (Some(stage), Some(mode), Some(oid)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if matches!(stage, "base" | "our" | "their" | "result") && is_hex_oid(oid) {
                let after_oid = rest
                    .find(oid)
                    .and_then(|idx| rest.get(idx + oid.len()..))
                    .map(|s| s.trim_start_matches([' ', '\t']))
                    .unwrap_or("");
                if !after_oid.is_empty() && cur.path.is_empty() {
                    cur.path = after_oid.to_string();
                }
                match stage {
                    "base" => {
                        cur.base_mode = mode.to_string();
                        cur.base_oid = oid.to_string();
                    }
                    "our" => {
                        cur.our_mode = mode.to_string();
                        cur.our_oid = oid.to_string();
                    }
                    "their" => {
                        cur.their_mode = mode.to_string();
                        cur.their_oid = oid.to_string();
                    }
                    _ => {}
                }
            }
        }
    }
    for st in &mut stanzas {
        if bin_conflict_paths.contains(&st.path) {
            st.has_conflict_markers = true;
        }
    }
    stanzas
}

fn run_classic_merge_tree_3arg(
    git_bin: &Path,
    worktree_path: &Path,
    left_ref: &str,
    right_ref: &str,
) -> io::Result<Vec<ClassicMergeStanza>> {
    let mb = match run_git_ro(git_bin, Some(worktree_path), ["merge-base", left_ref, right_ref]) {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => {
            // Unrelated histories: use Git's canonical empty-tree OID (`mktree < /dev/null`).
            let et = run_git_ro(
                git_bin,
                Some(worktree_path),
                ["hash-object", "-t", "tree", "/dev/null"],
            );
            match et {
                Ok(eo) if eo.status.success() => {
                    String::from_utf8_lossy(&eo.stdout).trim().to_string()
                }
                _ => "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_string(),
            }
        }
    };
    let out = run_git_ro(git_bin, Some(worktree_path), ["merge-tree", &mb, left_ref, right_ref])?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "git merge-tree 3-arg failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(parse_classic_merge_tree_3arg(&out.stdout, &out.stderr))
}

fn is_legacy_merge_tree_unsupported(out: &std::process::Output) -> bool {
    let code = out.status.code();
    if code == Some(129) {
        return true;
    }
    if code == Some(128) {
        let err = String::from_utf8_lossy(&out.stderr);
        return err.contains("write-tree") || err.contains("usage:");
    }
    false
}

fn merge_produces_identical_trunk_tree(
    git_bin: &Path,
    worktree_root: &Path,
    full_ref: &str,
) -> bool {
    if !force_legacy_git_fallbacks()
        && let Ok(trunk_tree_out) =
            run_git_ro(git_bin, Some(worktree_root), ["rev-parse", &format!("{full_ref}^{{tree}}")])
        && let Ok(mt_out) = run_git_ro(
            git_bin,
            Some(worktree_root),
            ["merge-tree", "--write-tree", full_ref, "HEAD"],
        )
        && !is_legacy_merge_tree_unsupported(&mt_out)
    {
        if trunk_tree_out.status.success() && mt_out.status.success() {
            let want_tree = String::from_utf8_lossy(&trunk_tree_out.stdout).trim().to_string();
            let got_tree = String::from_utf8_lossy(&mt_out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            return !want_tree.is_empty() && want_tree == got_tree;
        }
        return false;
    }
    // Conservative safety on Git < 2.38 (where `--write-tree` is unavailable): return `false`
    // so `ztree close` archives an Attic bundle (~5 ms) rather than ever risking a false positive!
    false
}

pub(crate) fn dry_run_merge_conflicts(
    git_bin: &Path,
    worktree_path: &Path,
    merge_target: &str,
    final_head: &str,
) -> (bool, Vec<String>) {
    if merge_target == final_head {
        return (true, Vec::new());
    }
    if !force_legacy_git_fallbacks()
        && let Ok(mt_out) = run_git_ro(
            git_bin,
            Some(worktree_path),
            ["merge-tree", "--write-tree", "--name-only", "-z", merge_target, final_head],
        )
    {
        match mt_out.status.code() {
            Some(0) => return (true, Vec::new()),
            Some(1) => {
                let mut files = Vec::new();
                for (idx, raw) in mt_out.stdout.split(|&b| b == 0).enumerate() {
                    if idx == 0 {
                        continue;
                    }
                    if raw.is_empty() {
                        break;
                    }
                    files.push(String::from_utf8_lossy(raw).into_owned());
                }
                return (false, files);
            }
            _ if is_legacy_merge_tree_unsupported(&mt_out) => {}
            _ => return (false, Vec::new()),
        }
    }
    match run_classic_merge_tree_3arg(git_bin, worktree_path, merge_target, final_head) {
        Ok(stanzas) => {
            let mut files: BTreeSet<String> = BTreeSet::new();
            let mut local_paths: Vec<String> = Vec::new();
            let mut remote_paths: Vec<String> = Vec::new();
            for st in stanzas {
                if st.is_conflict() && !st.path.is_empty() {
                    files.insert(st.path.clone());
                }
                if !st.path.is_empty() {
                    match st.header.as_str() {
                        "added in local" => local_paths.push(st.path),
                        "added in remote" => remote_paths.push(st.path),
                        _ => {}
                    }
                }
            }
            // Detect D/F path-prefix collisions (`foo` added as file vs `foo/bar` added under dir)
            // in O((L + R) * depth) with zero inner-loop heap allocations!
            let local_set: HashSet<&str> = local_paths.iter().map(String::as_str).collect();
            let remote_set: HashSet<&str> = remote_paths.iter().map(String::as_str).collect();
            for lp in &local_paths {
                for (idx, _) in lp.match_indices('/') {
                    let anc = &lp[..idx];
                    if remote_set.contains(anc) {
                        files.insert(lp.clone());
                        files.insert(anc.to_string());
                    }
                }
            }
            for rp in &remote_paths {
                for (idx, _) in rp.match_indices('/') {
                    let anc = &rp[..idx];
                    if local_set.contains(anc) {
                        files.insert(rp.clone());
                        files.insert(anc.to_string());
                    }
                }
            }
            (files.is_empty(), files.into_iter().collect())
        }
        Err(_) => (false, Vec::new()),
    }
}

/// Returns `true` when any per-worktree ref (`refs/worktree/*`) exists in `gd` (ignoring empty
/// directories left behind by `git update-ref -d`), or in `reftable` storage.
pub(crate) fn has_any_worktree_scoped_ref(
    git_bin: &Path,
    worktree_or_gitdir: &Path,
    gd: &Path,
) -> bool {
    let wt_refs = gd.join("refs").join("worktree");
    if wt_refs.is_dir() {
        let mut stack = vec![(wt_refs, 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if depth > 16 {
                return true;
            }
            let Ok(rd) = fs::read_dir(&d) else { return true };
            for ent in rd {
                let Ok(ent) = ent else { return true };
                let Ok(ft) = ent.file_type() else { return true };
                if ft.is_dir() && !ft.is_symlink() {
                    stack.push((ent.path(), depth + 1));
                } else {
                    return true;
                }
            }
        }
    }
    if gd.join("reftable").exists()
        || worktree_or_gitdir.join(".git/reftable").exists()
        || worktree_or_gitdir.join("reftable").exists()
    {
        return run_git_ro(
            git_bin,
            None,
            [
                OsStr::new("--git-dir"),
                gd.as_os_str(),
                OsStr::new("for-each-ref"),
                OsStr::new("--count=1"),
                OsStr::new("refs/worktree"),
            ],
        )
        .is_ok_and(|o| o.status.success() && !o.stdout.trim_ascii().is_empty());
    }
    false
}

/// Returns `true` when a tracked `160000` gitlink path on disk is anything other than `NotFound`
/// or a genuinely empty real directory (catching both initialized `.git` submodules AND user files
/// written inside an uninitialized submodule folder, plus failing closed on unreadable `0000` dirs).
pub fn is_gitlink_dir_dirty_or_populated(worktree_root: &Path, gl_rel: &Path) -> bool {
    let abs = worktree_root.join(gl_rel);
    let m = match fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if crate::sys::is_symlink_or_reparse(&m) || !m.file_type().is_dir() {
        return true;
    }
    match fs::read_dir(&abs) {
        Ok(mut rd) => rd.next().is_some(),
        Err(_) => true,
    }
}

/// Enumerates `(rel_path, is_file_or_link)` for entries placed inside an UNINITIALIZED tracked
/// `160000` gitlink directory (`<gl>/.git` absent) so `ztree harvest` includes them in receipts
/// and `--apply` copies them instead of dropping them silently!
pub fn collect_populated_uninit_gitlink_entries(
    worktree_root: &Path,
    gl_rel: &Path,
) -> io::Result<Vec<(PathBuf, bool)>> {
    let abs_root = worktree_root.join(gl_rel);
    if abs_root.join(".git").symlink_metadata().is_ok() {
        return Ok(Vec::new());
    }
    let m = match fs::symlink_metadata(&abs_root) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if crate::sys::is_symlink_or_reparse(&m) || !m.file_type().is_dir() {
        return Ok(vec![(gl_rel.to_path_buf(), true)]);
    }
    let mut out = Vec::new();
    let mut stack = vec![(abs_root, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "excessive depth inside uninitialized submodule directory",
            ));
        }
        let mut count = 0usize;
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            count += 1;
            let p = ent.path();
            let rel = p
                .strip_prefix(worktree_root)
                .map_err(|_| io::Error::other("submodule entry escaped worktree"))?
                .to_path_buf();
            let em = fs::symlink_metadata(&p)?;
            if crate::sys::is_symlink_or_reparse(&em)
                || !em.file_type().is_dir()
                || p.join(".git").symlink_metadata().is_ok()
            {
                out.push((rel, true));
            } else {
                stack.push((p, depth + 1));
            }
        }
        if count == 0 && depth > 0 {
            let rel = dir
                .strip_prefix(worktree_root)
                .map_err(|_| io::Error::other("submodule empty dir escaped worktree"))?
                .to_path_buf();
            out.push((rel, false));
        }
    }
    Ok(out)
}
