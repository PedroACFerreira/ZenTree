//! Sub-50ms Copy-on-Write (`FICLONE` / `clonefileat` / `FSCTL_DUPLICATE_EXTENTS`) dependency
//! tree cloner and kernel `FS_IOC_FIEMAP` shared-vs-exclusive extent inspector.

#[cfg(target_os = "linux")]
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// Top-level dependency directories cloned via zero-copy reflinks when present and untracked.
/// Rust `target/` and regenerable caches (`__pycache__`, `.pytest_cache`, `.next/cache`, `dist`)
/// are intentionally excluded so `kache` + `wild` stay lean without multi-GB `target/` clutter.
pub const CANDIDATE_ENV_DIRS: &[&str] =
    &[".venv", "venv", "node_modules", ".pnpm-store", ".pixi", ".conda", ".uv-cache", "vendor"];

#[derive(Clone, Debug, Default)]
pub struct CowCloneSummary {
    pub strategy: String,
    pub cloned_dirs: Vec<String>,
    pub files_cloned: u64,
    pub symlinks_cloned: u64,
    pub logical_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtentUsage {
    pub file_count: u64,
    pub logical_bytes: u64,
    pub shared_cow_bytes: u64,
    pub exclusive_bytes: u64,
    pub kernel_fiemap_verified: bool,
}

#[cfg(target_os = "linux")]
fn is_skipped_inner_dir(name: &[u8]) -> bool {
    matches!(name, b"__pycache__" | b".pytest_cache" | b".mypy_cache" | b".ruff_cache" | b".cache")
}

/// Clones gitignored dependency trees from `donor_root` into `sandbox_root` using CoW reflinks,
/// falling back cleanly to isolated copies when the filesystem lacks CoW support.
pub fn clone_ignored_environments(
    git_bin: &Path,
    donor_root: &Path,
    sandbox_root: &Path,
    tracked_top_dirs: &HashSet<String>,
) -> io::Result<CowCloneSummary> {
    let mut pre_cands = Vec::new();
    for &cand in CANDIDATE_ENV_DIRS {
        if tracked_top_dirs.contains(cand) {
            continue;
        }
        let src = donor_root.join(cand);
        let dst = sandbox_root.join(cand);
        if dst.symlink_metadata().is_ok() {
            continue;
        }
        if let Ok(m) = src.symlink_metadata()
            && m.file_type().is_dir()
            && !crate::sys::is_symlink_or_reparse(&m)
        {
            pre_cands.push((cand, src, dst));
        }
    }
    if pre_cands.is_empty() {
        return Ok(CowCloneSummary { strategy: "none".to_string(), ..Default::default() });
    }

    // Fast-path unambiguous `.gitignore` rules in pure Rust (`0` subprocesses!) when neither
    // root `.gitignore` nor `<cand>/.gitignore` contains `!` negation patterns, falling back to
    // batched `git check-ignore --no-index -z --stdin` for any non-obvious candidate!
    let root_gi = fs::read_to_string(donor_root.join(".gitignore")).ok();
    let root_has_neg =
        root_gi.as_deref().is_some_and(|s| s.lines().map(str::trim).any(|l| l.starts_with('!')));
    let mut ignored_names = HashSet::new();
    let mut need_git_probe = Vec::new();
    for &(cand, ref src, _) in &pre_cands {
        let self_gi = fs::read_to_string(src.join(".gitignore")).ok();
        let self_has_neg = self_gi
            .as_deref()
            .is_some_and(|s| s.lines().map(str::trim).any(|l| l.starts_with('!')));
        let self_star = !root_has_neg
            && !self_has_neg
            && self_gi.as_deref().is_some_and(|s| {
                s.lines().map(str::trim).any(|l| l == "*" || l == "/*" || l == "**")
            });
        let root_exact = !root_has_neg
            && !self_has_neg
            && root_gi.as_deref().is_some_and(|s| {
                s.lines().map(str::trim).any(|l| {
                    let stripped = l.trim_start_matches('/').trim_end_matches('/');
                    stripped == cand && !l.starts_with('#')
                })
            });
        if self_star || root_exact {
            ignored_names.insert(cand.to_string());
        } else {
            need_git_probe.push(cand);
        }
    }

    const PROBE_LEAF: &str = "/.ztree_ignore_probe";
    if !need_git_probe.is_empty() {
        use std::io::Write as _;
        use std::process::Stdio;
        let spawn_res = crate::git_ops::git_cmd_clean(git_bin)
            .current_dir(donor_root)
            .args(["check-ignore", "--no-index", "-z", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        if let Ok(mut child) = spawn_res {
            if let Some(mut sin) = child.stdin.take() {
                for cand in &need_git_probe {
                    let _ = sin.write_all(cand.as_bytes());
                    let _ = sin.write_all(PROBE_LEAF.as_bytes());
                    let _ = sin.write_all(b"\0");
                }
            }
            if let Ok(out) = child.wait_with_output() {
                for raw in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    if let Ok(s) = std::str::from_utf8(raw) {
                        let norm = s.replace('\\', "/");
                        let top =
                            norm.strip_suffix(PROBE_LEAF).unwrap_or(&norm).trim_end_matches('/');
                        if !top.is_empty() {
                            ignored_names.insert(top.to_string());
                        }
                    }
                }
            }
        }
    }

    let targets: Vec<(String, PathBuf, PathBuf)> = pre_cands
        .into_iter()
        .filter_map(|(cand, src, dst)| {
            ignored_names.contains(cand).then(|| (cand.to_string(), src, dst))
        })
        .collect();
    if targets.is_empty() {
        return Ok(CowCloneSummary { strategy: "none".to_string(), ..Default::default() });
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let force_fallback = crate::sys::env_flag_enabled("ZTREE_TEST_FORCE_FALLBACK");

    #[cfg(target_os = "macos")]
    if !force_fallback
        && let Some(sum) = try_apfs_clonefile_dirs(donor_root, sandbox_root, &targets)
    {
        patch_cloned_venvs(donor_root, sandbox_root, &sum.cloned_dirs);
        return Ok(sum);
    }

    #[cfg(target_os = "linux")]
    {
        let use_ficlone = !force_fallback && probe_ficlone_support(&targets, sandbox_root);
        let sum = clone_linux_dirs_parallel(donor_root, sandbox_root, &targets, use_ficlone)?;
        patch_cloned_venvs(donor_root, sandbox_root, &sum.cloned_dirs);
        Ok(sum)
    }

    // Portable isolated non-CoW fallback (macOS cross-volume / BSD / Windows): materialize real
    // isolated files and directories (never symlinking mutable `site-packages` or `node_modules`
    // back to the donor, and never symlinking `.venv/.gitignore`!).
    #[cfg(not(target_os = "linux"))]
    {
        let sum = copy_isolated_dirs_portable(donor_root, sandbox_root, &targets)?;
        patch_cloned_venvs(donor_root, sandbox_root, &sum.cloned_dirs);
        Ok(sum)
    }
}

#[cfg(not(target_os = "linux"))]
fn copy_isolated_dirs_portable(
    donor_root: &Path,
    sandbox_root: &Path,
    targets: &[(String, PathBuf, PathBuf)],
) -> io::Result<CowCloneSummary> {
    let mut cloned_dirs = Vec::new();
    let mut files_cloned = 0u64;
    let mut symlinks_cloned = 0u64;
    let mut logical_bytes = 0u64;
    for (name, src, dst) in targets {
        let mut deferred_syms: Vec<(PathBuf, PathBuf)> = Vec::new();
        let copy_res = copy_tree_isolated_rec(
            src,
            dst,
            0,
            &mut files_cloned,
            &mut logical_bytes,
            &mut deferred_syms,
        )
        .and_then(|()| {
            // Materialize ALL symlinks/junctions AFTER every directory and regular file in `dst`
            // exists so cross-directory relative links (`node_modules/.pnpm/a -> z`) on
            // unprivileged Windows (`ERROR_PRIVILEGE_NOT_HELD == 1314`) find their targets cleanly!
            for (sp, dp) in deferred_syms {
                let tgt = crate::sys::rebase_intra_tree_link_target(
                    fs::read_link(&sp)?,
                    donor_root,
                    sandbox_root,
                );
                create_any_symlink_target(&sp, &tgt, &dp)?;
                symlinks_cloned += 1;
            }
            Ok(())
        });
        if let Err(e) = copy_res {
            for (_, _, prev_dst) in targets.iter().take(cloned_dirs.len()) {
                let _ = fs::remove_dir_all(prev_dst);
            }
            let _ = fs::remove_dir_all(dst);
            return Err(e);
        }
        cloned_dirs.push(name.clone());
    }
    Ok(CowCloneSummary {
        strategy: if cloned_dirs.is_empty() {
            "none".to_string()
        } else {
            "isolated-copy".to_string()
        },
        cloned_dirs,
        files_cloned,
        symlinks_cloned,
        logical_bytes,
    })
}

#[cfg(not(target_os = "linux"))]
fn copy_tree_isolated_rec(
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    files: &mut u64,
    bytes: &mut u64,
    deferred_syms: &mut Vec<(PathBuf, PathBuf)>,
) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(ErrorKind::InvalidData, "excessive dependency tree depth"));
    }
    let rd = match fs::read_dir(src_dir) {
        Ok(rd) => rd,
        Err(e) if depth > 0 && e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    fs::create_dir_all(dst_dir)?;
    for ent in rd {
        let ent = match ent {
            Ok(ent) => ent,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let sp = ent.path();
        let dp = dst_dir.join(ent.file_name());
        let m = match fs::symlink_metadata(&sp) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if crate::sys::is_symlink_or_reparse(&m) {
            deferred_syms.push((sp, dp));
        } else if m.file_type().is_dir() {
            copy_tree_isolated_rec(&sp, &dp, depth + 1, files, bytes, deferred_syms)?;
        } else if m.file_type().is_file() {
            match fs::copy(&sp, &dp) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
            let _ = fs::set_permissions(&dp, m.permissions());
            *files += 1;
            *bytes = bytes.saturating_add(m.len());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn create_any_symlink_target(orig_link: &Path, target: &Path, dst: &Path) -> io::Result<()> {
    crate::sys::create_symlink_or_fallback(Some(orig_link), target, dst)
}

/// Rewrites `VIRTUAL_ENV=` in `.venv/{bin,Scripts}/activate*`, 1-line & 2-line (`#!/bin/sh\n'''exec' ...`)
/// launcher shebangs, AND editable Python install path files (`*.pth`, `*.egg-link`, `__editable__*.py`)
/// inside `site-packages`. Always writes via temp-file + `rename` so CoW-shared donor inodes are untouched!
fn patch_cloned_venvs(donor_root: &Path, sandbox_root: &Path, cloned_dirs: &[String]) {
    let Some(old_s) = donor_root.to_str() else { return };
    let Some(new_s) = sandbox_root.to_str() else { return };
    if old_s.is_empty() || old_s == new_s {
        return;
    }
    for venv_name in [".venv", "venv"] {
        if !cloned_dirs.iter().any(|d| d == venv_name) {
            continue;
        }
        let venv_dir = sandbox_root.join(venv_name);
        if !is_real_non_symlink_dir(&venv_dir) {
            continue;
        }
        for bin_sub in ["bin", "Scripts"] {
            let bin_dir = venv_dir.join(bin_sub);
            if !is_real_non_symlink_dir(&bin_dir) {
                continue;
            }
            for script in [
                "activate",
                "activate.fish",
                "activate.csh",
                "activate.nu",
                "Activate.ps1",
                "activate.bat",
            ] {
                let sp = bin_dir.join(script);
                rewrite_text_file_cow_safe(&sp, old_s, new_s, 131_072);
            }
            // Rewrite 1-line (`#!<donor>/.venv/bin/python`) AND 2-line (`#!/bin/sh\n'''exec' "<donor>/..."`)
            // console-script launchers while preserving any binary zipapp trailer byte-for-byte!
            let Ok(rd) = fs::read_dir(&bin_dir) else { continue };
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(fn_str) = fname.to_str() else { continue };
                if fn_str.starts_with('.')
                    || matches!(
                        fn_str,
                        "activate"
                            | "activate.fish"
                            | "activate.csh"
                            | "activate.nu"
                            | "Activate.ps1"
                            | "activate.bat"
                    )
                {
                    continue;
                }
                let sp = ent.path();
                let Ok(meta) = fs::symlink_metadata(&sp) else { continue };
                if !meta.file_type().is_file()
                    || meta.file_type().is_symlink()
                    || meta.len() > 2 * 1024 * 1024
                {
                    continue;
                }
                let Ok(raw) = fs::read(&sp) else { continue };
                if !raw.starts_with(b"#!") {
                    continue;
                }
                let scan_cap = raw.len().min(4096);
                let line1_end =
                    raw[..scan_cap].iter().position(|&b| b == b'\n').unwrap_or(scan_cap);
                // Inspect Line 1 FIRST so PEP 441 binary zipapps (`#!<donor>/.venv/bin/python\nPK\x03\x04...`
                // with NUL bytes immediately on Line 2) rewrite their shebang cleanly without
                // ever inspecting or touching the binary ZIP payload!
                let mut rewritten_header: Option<(String, usize)> = None;
                if !raw[..line1_end].contains(&0)
                    && let Ok(line1_str) = std::str::from_utf8(&raw[..line1_end])
                    && let Some(new_l1) = replace_donor_path_bounded(line1_str, old_s, new_s)
                {
                    // Linux < 5.1 (Debian 9/10, RHEL 7/8, Ubuntu 18.04) and OpenBSD cap `#!`
                    // lines at 128 bytes, and Unix `binfmt_script` splits `#!` at spaces/tabs.
                    // When rewriting a pure-text Python/PyPy launcher whose new path exceeds the
                    // kernel `#!` limit OR contains spaces/shell metacharacters, emit pip's
                    // single-quoted POSIX `/bin/sh` polyglot (`'` escaped as `'\''`)!
                    let final_l1 = if cfg!(unix)
                        && !raw.contains(&0)
                        && let Some(orig_interp) = line1_str.strip_prefix("#!").map(str::trim)
                        && is_python_shebang_interp(orig_interp)
                        && let Some(new_interp) = new_l1.strip_prefix("#!").map(str::trim)
                        && !new_interp.contains(['\r', '\n'])
                        && (new_l1.len() > kernel_shebang_limit()
                            || new_interp.contains([' ', '\t', '"', '\'', '$', '`', '\\']))
                    {
                        let sq_escaped = new_interp.replace('\'', "'\\''");
                        format!("#!/bin/sh\n'''exec' '{sq_escaped}' \"$0\" \"$@\"\n' '''")
                    } else {
                        new_l1
                    };
                    rewritten_header = Some((final_l1, line1_end));
                } else if line1_end < scan_cap {
                    // Inspect 2-line POSIX sh trampolines (`#!/bin/sh\n'''exec' "<donor>/.venv/bin/python" ...`).
                    let line2_end = raw[line1_end + 1..scan_cap]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(scan_cap, |p2| line1_end + 1 + p2);
                    let hdr2 = &raw[..line2_end];
                    if !hdr2.contains(&0)
                        && let Ok(hdr2_str) = std::str::from_utf8(hdr2)
                        && let Some(new_h2) = replace_donor_path_bounded(hdr2_str, old_s, new_s)
                    {
                        rewritten_header = Some((new_h2, line2_end));
                    }
                }
                if let Some((new_hdr, hdr_end)) = rewritten_header {
                    let mut updated = Vec::with_capacity(new_hdr.len() + (raw.len() - hdr_end));
                    updated.extend_from_slice(new_hdr.as_bytes());
                    updated.extend_from_slice(&raw[hdr_end..]);
                    write_cow_safe_replacement(&sp, &updated, &meta.permissions());
                }
            }
        }

        // Rewrite editable Python install `.pth` / `.egg-link` / `__editable__*.py` files in `site-packages`
        // so `pytest` / `python -m mypkg` inside the sandbox imports the sandbox's `src/`, NOT the donor's!
        let mut site_dirs = Vec::new();
        for lib_sub in ["lib", "lib64", "Lib"] {
            let lp = venv_dir.join(lib_sub);
            if !is_real_non_symlink_dir(&lp) {
                continue;
            }
            let sp_direct = lp.join("site-packages");
            if is_real_non_symlink_dir(&sp_direct) {
                site_dirs.push(sp_direct);
            }
            if let Ok(rd) = fs::read_dir(&lp) {
                for ent in rd.flatten() {
                    let pydir = ent.path();
                    if is_real_non_symlink_dir(&pydir) {
                        let sp = pydir.join("site-packages");
                        if is_real_non_symlink_dir(&sp) {
                            site_dirs.push(sp);
                        }
                    }
                }
            }
        }
        for sdir in site_dirs {
            let Ok(rd) = fs::read_dir(&sdir) else { continue };
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(fn_str) = fname.to_str() else { continue };
                if fn_str.starts_with('.') {
                    continue;
                }
                let is_editable_meta = fn_str.ends_with(".pth")
                    || fn_str.ends_with(".egg-link")
                    || (fn_str.starts_with("__editable__") && fn_str.ends_with(".py"));
                if is_editable_meta {
                    rewrite_text_file_cow_safe(&ent.path(), old_s, new_s, 262_144);
                }
            }
        }
    }
}

fn is_real_non_symlink_dir(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .is_ok_and(|m| m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m))
}

fn is_python_shebang_interp(interp: &str) -> bool {
    if interp.is_empty() || interp.contains([' ', '\t', '"', '\'', '\r', '\n']) {
        return false;
    }
    let Some(base) = Path::new(interp).file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let low = base.to_ascii_lowercase();
    low.starts_with("python") || low.starts_with("pypy")
}

fn kernel_shebang_limit() -> usize {
    if crate::sys::env_flag_enabled("ZTREE_TEST_LEGACY_KERNEL") {
        return 124;
    }
    #[cfg(target_os = "openbsd")]
    {
        return 124;
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        static LIMIT: OnceLock<usize> = OnceLock::new();
        *LIMIT.get_or_init(|| {
            #[cfg(target_os = "linux")]
            unsafe {
                let mut uts: libc::utsname = std::mem::zeroed();
                if libc::uname(&mut uts) == 0 {
                    let rel_bytes: &[u8] = std::slice::from_raw_parts(
                        uts.release.as_ptr().cast::<u8>(),
                        uts.release.len(),
                    );
                    let nul = rel_bytes.iter().position(|&b| b == 0).unwrap_or(rel_bytes.len());
                    if let Ok(rel) = std::str::from_utf8(&rel_bytes[..nul]) {
                        let mut nums = rel.split(|c: char| !c.is_ascii_digit());
                        if let (Some(maj_s), Some(min_s)) = (nums.next(), nums.next())
                            && let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>())
                            && (maj, min) < (5, 1)
                        {
                            return 124;
                        }
                    }
                }
            }
            250
        })
    }
}

/// Replaces `old_s` with `new_s` ONLY when `old_s` starts AND ends at exact path/token boundaries,
/// so neither sibling prefixes (`/work/app-shared`) nor unrelated parent prefixes (`/opt/work/app`
/// or `/usr/local/app` when `old_s` is `/app`) are ever corrupted.
fn replace_donor_path_bounded(text: &str, old_s: &str, new_s: &str) -> Option<String> {
    let old_trimmed = old_s.trim_end_matches(['/', '\\']);
    if old_trimmed.is_empty() || !text.contains(old_trimmed) {
        return None;
    }
    let new_trimmed = new_s.trim_end_matches(['/', '\\']);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 32);
    let mut cursor = 0usize;
    let mut changed = false;
    while let Some(rel_idx) = text[cursor..].find(old_trimmed) {
        let abs_idx = cursor + rel_idx;
        let after_idx = abs_idx + old_trimmed.len();
        let left_ok = if abs_idx == 0 {
            true
        } else {
            let prev = bytes[abs_idx - 1];
            prev == b'!' && abs_idx >= 2 && bytes[abs_idx - 2] == b'#'
                || matches!(
                    prev,
                    b' ' | b'\t'
                        | b'\r'
                        | b'\n'
                        | b'"'
                        | b'\''
                        | b'='
                        | b':'
                        | b';'
                        | b','
                        | b'('
                        | b'['
                        | b'{'
                )
        };
        let right_ok = match bytes.get(after_idx).copied() {
            None => true,
            Some(b) => matches!(
                b,
                b'/' | b'\\'
                    | b'"'
                    | b'\''
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
                    | b':'
                    | b';'
                    | b','
                    | b')'
                    | b']'
                    | b'}'
            ),
        };
        if left_ok && right_ok {
            out.push_str(&text[cursor..abs_idx]);
            out.push_str(new_trimmed);
            cursor = after_idx;
            changed = true;
        } else {
            out.push_str(&text[cursor..after_idx]);
            cursor = after_idx;
        }
    }
    if !changed {
        return None;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

fn rewrite_text_file_cow_safe(path: &Path, old_s: &str, new_s: &str, max_len: u64) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() || meta.len() > max_len {
        return;
    }
    let Ok(txt) = fs::read_to_string(path) else { return };
    let mut changed = false;
    let mut cur = txt;
    if let Some(u) = replace_donor_path_bounded(&cur, old_s, new_s) {
        cur = u;
        changed = true;
    }
    #[cfg(windows)]
    if old_s.contains('\\') {
        let old_fwd = old_s.replace('\\', "/");
        let new_fwd = new_s.replace('\\', "/");
        if let Some(u2) = replace_donor_path_bounded(&cur, &old_fwd, &new_fwd) {
            cur = u2;
            changed = true;
        }
    }
    if changed {
        write_cow_safe_replacement(path, cur.as_bytes(), &meta.permissions());
    }
}

fn write_cow_safe_replacement(path: &Path, bytes: &[u8], perms: &fs::Permissions) {
    let Some(parent) = path.parent() else { return };
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else { return };
    let tmp = parent.join(format!(".{fname}.ztree.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    if fs::write(&tmp, bytes).is_ok() {
        let _ = fs::set_permissions(&tmp, perms.clone());
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(target_os = "macos")]
fn postprocess_apfs_cloned_tree(
    donor_root: &Path,
    sandbox_root: &Path,
    dir: &Path,
    depth: usize,
) -> (u64, u64, u64) {
    if depth > 128 {
        return (0, 0, 0);
    }
    let mut files = 0u64;
    let mut syms = 0u64;
    let mut bytes = 0u64;
    let Ok(rd) = fs::read_dir(dir) else { return (0, 0, 0) };
    for ent in rd.flatten() {
        let Ok(ft) = ent.file_type() else { continue };
        let p = ent.path();
        if ft.is_symlink() {
            if let Ok(tgt) = fs::read_link(&p) {
                if tgt.is_absolute()
                    && let Ok(rel) = tgt.strip_prefix(donor_root)
                {
                    let new_tgt = sandbox_root.join(rel);
                    let tmp = dir.join(format!(".{}.ztree.sym", ent.file_name().to_string_lossy()));
                    let _ = fs::remove_file(&tmp);
                    if std::os::unix::fs::symlink(&new_tgt, &tmp).is_ok()
                        && fs::rename(&tmp, &p).is_err()
                    {
                        let _ = fs::remove_file(&tmp);
                    }
                }
                syms += 1;
            }
        } else if ft.is_dir() {
            let (cf, cs, cb) =
                postprocess_apfs_cloned_tree(donor_root, sandbox_root, &p, depth + 1);
            files += cf;
            syms += cs;
            bytes += cb;
        } else if ft.is_file() {
            files += 1;
            if let Ok(m) = ent.metadata() {
                bytes += m.len();
            }
        }
    }
    (files, syms, bytes)
}

#[cfg(target_os = "macos")]
fn try_apfs_clonefile_dirs(
    donor_root: &Path,
    sandbox_root: &Path,
    targets: &[(String, PathBuf, PathBuf)],
) -> Option<CowCloneSummary> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let mut cloned_dirs = Vec::new();
    let mut files_cloned = 0u64;
    let mut symlinks_cloned = 0u64;
    let mut logical_bytes = 0u64;
    for (name, src, dst) in targets {
        let cs = CString::new(src.as_os_str().as_bytes()).ok()?;
        let cd = CString::new(dst.as_os_str().as_bytes()).ok()?;
        if crate::sys::macos_clonefile_nofollow(&cs, &cd) != Some(0) {
            // `clonefile(2)` leaves partial directory contents at `dst` if a mid-tree entry (e.g.
            // a Unix socket or FIFO) fails; remove `dst` alongside `prev_dst` so fallback succeeds!
            let _ = fs::remove_dir_all(dst);
            for (_, _, prev_dst) in targets.iter().take(cloned_dirs.len()) {
                let _ = fs::remove_dir_all(prev_dst);
            }
            return None;
        }
        // Single fused `d_type`-accelerated pass: rewrites intra-donor symlinks AND counts bytes!
        let (fc, sc, lb) = postprocess_apfs_cloned_tree(donor_root, sandbox_root, dst, 0);
        files_cloned += fc;
        symlinks_cloned += sc;
        logical_bytes += lb;
        cloned_dirs.push(name.clone());
    }
    Some(CowCloneSummary {
        strategy: "apfs-clonefile".to_string(),
        cloned_dirs,
        files_cloned,
        symlinks_cloned,
        logical_bytes,
    })
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn clone_linux_dirs_parallel(
    donor_root: &Path,
    sandbox_root: &Path,
    targets: &[(String, PathBuf, PathBuf)],
    use_ficlone: bool,
) -> io::Result<CowCloneSummary> {
    use std::{
        ffi::{CStr, CString, OsStr},
        os::unix::{ffi::OsStrExt, io::RawFd},
    };

    const FICLONE_REQ: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;

    struct DirJob {
        src_path: PathBuf,
        dst_path: PathBuf,
    }

    struct WorkState {
        queue: Vec<DirJob>,
        active: usize,
        aborted: bool,
    }
    let files_cloned = AtomicU64::new(0);
    let symlinks_cloned = AtomicU64::new(0);
    let logical_bytes = AtomicU64::new(0);
    let saw_ficlone = AtomicBool::new(false);
    let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
    let state = Mutex::new(WorkState { queue: Vec::new(), active: 0, aborted: false });
    let cv = Condvar::new();

    let rollback_targets = |created: &[PathBuf]| {
        for p in created {
            let _ = fs::remove_dir_all(p);
        }
    };

    let mut cloned_dirs = Vec::with_capacity(targets.len());
    let mut created_dsts = Vec::with_capacity(targets.len());
    for (name, src, dst) in targets {
        let src_meta = fs::symlink_metadata(src)?;
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            (src_meta.permissions().mode() & 0o777) | 0o700
        };
        let c_dst = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL"))?;
        if unsafe { libc::mkdir(c_dst.as_ptr(), mode) } != 0 {
            let e = io::Error::last_os_error();
            rollback_targets(&created_dsts);
            return Err(e);
        }
        created_dsts.push(dst.clone());
        cloned_dirs.push(name.clone());
        state.lock().unwrap().queue.push(DirJob { src_path: src.clone(), dst_path: dst.clone() });
    }

    let worker_count = std::env::var("ZTREE_THREADS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
        .clamp(1, 4);

    let process_one_dir = |job: DirJob| -> io::Result<Vec<DirJob>> {
        let c_src = CString::new(job.src_path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL"))?;
        let c_dst = CString::new(job.dst_path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL"))?;
        let dflags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let sfd = unsafe { libc::open(c_src.as_ptr(), dflags) };
        if sfd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT)
                && !targets.iter().any(|(_, top_src, _)| top_src == &job.src_path)
            {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        struct FdGuard(RawFd);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
        let s_guard = FdGuard(sfd);
        let dfd = unsafe { libc::open(c_dst.as_ptr(), dflags) };
        if dfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let d_guard = FdGuard(dfd);

        let dup_sfd = unsafe { libc::fcntl(s_guard.0, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_sfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dirp = unsafe { libc::fdopendir(dup_sfd) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                let _ = libc::close(dup_sfd);
            }
            return Err(e);
        }
        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::closedir(self.0);
                }
            }
        }
        let _dg = DirGuard(dirp);

        let mut subjobs = Vec::new();
        let (mut loc_files, mut loc_syms, mut loc_bytes) = (0u64, 0u64, 0u64);

        loop {
            unsafe {
                *libc::__errno_location() = 0;
            }
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                let errno = unsafe { *libc::__errno_location() };
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                break;
            }
            let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let nb = cname.to_bytes();
            if nb == b"." || nb == b".." || is_skipped_inner_dir(nb) {
                continue;
            }
            let raw_dtype = unsafe { (*ent).d_type };
            let mut st_opt: Option<libc::stat> = None;
            let ftype: u32 = match raw_dtype {
                libc::DT_REG => libc::S_IFREG as u32,
                libc::DT_LNK => libc::S_IFLNK as u32,
                libc::DT_DIR | libc::DT_UNKNOWN => {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(s_guard.0, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                    } != 0
                    {
                        continue;
                    }
                    let ft = (st.st_mode as u32) & (libc::S_IFMT as u32);
                    st_opt = Some(st);
                    ft
                }
                _ => continue,
            };

            let os_name = OsStr::from_bytes(nb);
            if ftype == (libc::S_IFDIR as u32) {
                let mode = st_opt.map_or(0o755 as libc::mode_t, |s| {
                    (((s.st_mode as u32) & 0o777) | 0o700) as libc::mode_t
                });
                if unsafe { libc::mkdirat(d_guard.0, cname.as_ptr(), mode) } != 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(e);
                    }
                }
                subjobs.push(DirJob {
                    src_path: job.src_path.join(os_name),
                    dst_path: job.dst_path.join(os_name),
                });
            } else if ftype == (libc::S_IFLNK as u32) {
                let mut lbuf = [0u8; 4096];
                let llen = unsafe {
                    libc::readlinkat(
                        s_guard.0,
                        cname.as_ptr(),
                        lbuf.as_mut_ptr().cast(),
                        lbuf.len() - 1,
                    )
                };
                if llen > 0 {
                    let raw_tgt = &lbuf[..llen as usize];
                    let rewritten = rewrite_intra_donor_symlink(raw_tgt, donor_root, sandbox_root);
                    let tgt_bytes = rewritten.as_deref().unwrap_or(raw_tgt);
                    if let Ok(c_tgt) = CString::new(tgt_bytes) {
                        if unsafe { libc::symlinkat(c_tgt.as_ptr(), d_guard.0, cname.as_ptr()) }
                            != 0
                        {
                            let e = io::Error::last_os_error();
                            if e.raw_os_error() != Some(libc::EEXIST) {
                                return Err(e);
                            }
                        }
                        loc_syms += 1;
                    }
                }
            } else if ftype == (libc::S_IFREG as u32) {
                let rflags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let rf = unsafe { libc::openat(s_guard.0, cname.as_ptr(), rflags) };
                if rf < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ENOENT) {
                        continue;
                    }
                    return Err(e);
                }
                let r_guard = FdGuard(rf);
                let st = match st_opt {
                    Some(s) => s,
                    None => {
                        let mut s: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(r_guard.0, &mut s) } != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        s
                    }
                };
                let wmode: libc::c_uint = ((st.st_mode as u32) & 0o777) | 0o600;
                let wflags = libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC;
                let wf = unsafe { libc::openat(d_guard.0, cname.as_ptr(), wflags, wmode) };
                if wf < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::EEXIST) {
                        continue;
                    }
                    return Err(e);
                }
                let w_guard = FdGuard(wf);
                if st.st_size > 0 {
                    if use_ficlone && unsafe { libc::ioctl(w_guard.0, FICLONE_REQ, r_guard.0) } == 0
                    {
                        saw_ficlone.store(true, Ordering::Relaxed);
                    } else if let Err(e) =
                        copy_fd_bytes(r_guard.0, w_guard.0, st.st_size.max(0) as u64)
                    {
                        drop(w_guard);
                        let _ = unsafe { libc::unlinkat(d_guard.0, cname.as_ptr(), 0) };
                        return Err(e);
                    }
                }
                loc_files += 1;
                loc_bytes = loc_bytes.saturating_add(st.st_size as u64);
            }
        }
        files_cloned.fetch_add(loc_files, Ordering::Relaxed);
        symlinks_cloned.fetch_add(loc_syms, Ordering::Relaxed);
        logical_bytes.fetch_add(loc_bytes, Ordering::Relaxed);
        Ok(subjobs)
    };

    if worker_count <= 1 {
        loop {
            let Some(job) = state.lock().unwrap().queue.pop() else { break };
            match process_one_dir(job) {
                Ok(subs) => state.lock().unwrap().queue.extend(subs),
                Err(e) => {
                    *first_err.lock().unwrap() = Some(e);
                    break;
                }
            }
        }
    } else {
        std::thread::scope(|s| {
            for _ in 0..worker_count {
                let st_ref = &state;
                let cv_ref = &cv;
                let err_ref = &first_err;
                let run_one = &process_one_dir;
                s.spawn(move || {
                    let mut local_next: Option<DirJob> = None;
                    loop {
                        let job = match local_next.take() {
                            Some(j) => j,
                            None => {
                                let mut g = st_ref.lock().unwrap();
                                loop {
                                    if g.aborted {
                                        return;
                                    }
                                    if let Some(j) = g.queue.pop() {
                                        g.active += 1;
                                        break j;
                                    }
                                    if g.active == 0 {
                                        cv_ref.notify_all();
                                        return;
                                    }
                                    g = cv_ref.wait(g).unwrap();
                                }
                            }
                        };
                        match run_one(job) {
                            Ok(mut subs) => {
                                // Keep one child directory locally (`0` mutex/futex transitions on
                                // single-child chains like `.venv/lib/python3/site-packages`!)
                                local_next = subs.pop();
                                if !subs.is_empty() {
                                    let wake_many = subs.len() > 1;
                                    let mut g = st_ref.lock().unwrap();
                                    g.queue.extend(subs);
                                    drop(g);
                                    if wake_many {
                                        cv_ref.notify_all();
                                    } else {
                                        cv_ref.notify_one();
                                    }
                                } else if local_next.is_none() {
                                    let mut g = st_ref.lock().unwrap();
                                    g.active -= 1;
                                    if g.queue.is_empty() && g.active == 0 {
                                        cv_ref.notify_all();
                                    }
                                }
                            }
                            Err(e) => {
                                {
                                    let mut eg = err_ref.lock().unwrap();
                                    if eg.is_none() {
                                        *eg = Some(e);
                                    }
                                }
                                let mut g = st_ref.lock().unwrap();
                                g.active -= 1;
                                g.aborted = true;
                                cv_ref.notify_all();
                                return;
                            }
                        }
                    }
                });
            }
        });
    }

    if let Some(e) = first_err.into_inner().unwrap() {
        rollback_targets(&created_dsts);
        return Err(e);
    }
    let strategy = if use_ficlone
        && (saw_ficlone.load(Ordering::Relaxed) || files_cloned.load(Ordering::Relaxed) == 0)
    {
        "ficlone-cow"
    } else {
        "isolated-copy"
    };
    Ok(CowCloneSummary {
        strategy: strategy.to_string(),
        cloned_dirs,
        files_cloned: files_cloned.load(Ordering::Relaxed),
        symlinks_cloned: symlinks_cloned.load(Ordering::Relaxed),
        logical_bytes: logical_bytes.load(Ordering::Relaxed),
    })
}

/// Transfers `expected_len` bytes between open FDs using Linux in-kernel `copy_file_range`
/// (Linux >= 4.5 / Debian 9+, zero userspace page copies) with automatic fallback to 64 KiB
/// `read`/`write` on `EXDEV`/`ENOSYS`/`EINVAL`/`EPERM`, failing closed on short/truncated reads.
#[cfg(target_os = "linux")]
fn copy_fd_bytes(
    src_fd: std::os::unix::io::RawFd,
    dst_fd: std::os::unix::io::RawFd,
    expected_len: u64,
) -> io::Result<()> {
    let mut rem = expected_len;
    while rem > 0 {
        let chunk = rem.min(64 * 1024 * 1024) as usize;
        // Invoke raw `SYS_copy_file_range` directly so static `musl` AND older `glibc < 2.27`
        // (Debian 9 `glibc 2.24`, RHEL 7 `glibc 2.17`) link cleanly and avoid glibc 2.27–2.29's
        // buggy userspace fallback (`ENOSYS` on Linux < 4.5 falls through to `read`+`write` below)!
        let copied = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src_fd,
                std::ptr::null_mut::<i64>(),
                dst_fd,
                std::ptr::null_mut::<i64>(),
                chunk,
                0u32,
            ) as isize
        };
        if copied > 0 {
            rem = rem.saturating_sub(copied as u64);
            continue;
        }
        if copied == 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() == ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            e.raw_os_error(),
            Some(
                libc::EXDEV
                    | libc::ENOSYS
                    | libc::EINVAL
                    | libc::EOPNOTSUPP
                    | libc::EPERM
                    | libc::EBADF
            )
        ) {
            break;
        }
        return Err(e);
    }
    if rem == 0 {
        return Ok(());
    }
    let mut buf = [0u8; 65_536];
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = unsafe { libc::read(src_fd, buf.as_mut_ptr().cast(), want) };
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "donor file truncated concurrently during copy",
            ));
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let mut written = 0usize;
        let total = n as usize;
        while written < total {
            let w = unsafe {
                libc::write(dst_fd, buf[written..total].as_ptr().cast(), total - written)
            };
            if w < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            written += w as usize;
        }
        rem = rem.saturating_sub(total as u64);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rewrite_intra_donor_symlink(
    raw_tgt: &[u8],
    donor_root: &Path,
    sandbox_root: &Path,
) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let donor_b = donor_root.as_os_str().as_bytes();
    if raw_tgt.starts_with(donor_b) && raw_tgt.get(donor_b.len()).copied().is_none_or(|b| b == b'/')
    {
        let sb = sandbox_root.as_os_str().as_bytes();
        let tail = &raw_tgt[donor_b.len()..];
        let mut out = Vec::with_capacity(sb.len() + tail.len());
        out.extend_from_slice(sb);
        out.extend_from_slice(tail);
        return Some(out);
    }
    None
}

/// Probes real donor->sandbox `FICLONE` support using an existing non-empty regular file in
/// `targets` (never writing to `donor_root`, and supporting zero-copy CoW across separate Btrfs
/// subvolumes on the same pool even when their virtual `st_dev` minor numbers differ!).
#[cfg(target_os = "linux")]
fn probe_ficlone_support(targets: &[(String, PathBuf, PathBuf)], sandbox_root: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    const FICLONE_REQ: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;
    fn find_sample_file(dir: &Path, depth: usize) -> Option<PathBuf> {
        if depth > 4 {
            return None;
        }
        let rd = fs::read_dir(dir).ok()?;
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if m.file_type().is_file() && m.len() > 0 {
                return Some(p);
            }
            if m.file_type().is_dir()
                && !m.file_type().is_symlink()
                && let Some(found) = find_sample_file(&p, depth + 1)
            {
                return Some(found);
            }
        }
        None
    }
    let sample = targets.iter().find_map(|(_, src, _)| find_sample_file(src, 0));
    let pid = std::process::id();
    let probe_dst = sandbox_root.join(format!(".ztree_cow_dst_{pid}"));
    if let Some(donor_file) = sample {
        let ok = (|| -> Option<bool> {
            let sf = crate::sys::open_nonblocking_ro(&donor_file).ok()?;
            let df = fs::OpenOptions::new().write(true).create_new(true).open(&probe_dst).ok()?;
            let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE_REQ, sf.as_raw_fd()) };
            Some(rc == 0)
        })()
        .unwrap_or(false);
        let _ = fs::remove_file(&probe_dst);
        return ok;
    }
    // No regular files in donor targets (only dirs/symlinks): probe intra-sandbox FICLONE.
    let probe_src = sandbox_root.join(format!(".ztree_cow_src_{pid}"));
    let ok = (|| -> Option<bool> {
        fs::write(&probe_src, [0x5au8; 4096]).ok()?;
        let sf = fs::File::open(&probe_src).ok()?;
        let df = fs::OpenOptions::new().write(true).create_new(true).open(&probe_dst).ok()?;
        let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE_REQ, sf.as_raw_fd()) };
        Some(rc == 0)
    })()
    .unwrap_or(false);
    let _ = fs::remove_file(&probe_src);
    let _ = fs::remove_file(&probe_dst);
    ok
}

/// Walks `root` (skipping `.git`) and measures exact shared CoW vs. exclusive disk extents using
/// Linux `FS_IOC_FIEMAP` (`FIEMAP_EXTENT_SHARED = 0x2000`) with zero root privileges required.
pub fn inspect_tree_extents(root: &Path) -> ExtentUsage {
    let mut out = ExtentUsage::default();
    let mut stack = vec![root.to_path_buf()];
    #[cfg(target_os = "linux")]
    let mut saw_fiemap = false;
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            if fname == ".git" {
                continue;
            }
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if crate::sys::is_symlink_or_reparse(&m) {
                continue;
            }
            if m.file_type().is_dir() {
                stack.push(p);
                continue;
            }
            if !m.file_type().is_file() {
                continue;
            }
            out.file_count += 1;
            let fsize = m.len();
            out.logical_bytes = out.logical_bytes.saturating_add(fsize);
            visited += 1;
            #[cfg(target_os = "linux")]
            if fsize > 0
                && visited <= 65_536
                && let Some((shared, excl)) = linux_file_shared_exclusive_bytes(&p, fsize)
            {
                saw_fiemap = true;
                out.shared_cow_bytes = out.shared_cow_bytes.saturating_add(shared);
                out.exclusive_bytes = out.exclusive_bytes.saturating_add(excl);
                continue;
            }
            out.exclusive_bytes = out.exclusive_bytes.saturating_add(fsize);
        }
    }
    #[cfg(target_os = "linux")]
    {
        out.kernel_fiemap_verified = saw_fiemap;
    }
    let _ = (OsString::new, visited);
    out
}

#[cfg(target_os = "linux")]
pub fn linux_file_shared_exclusive_bytes(path: &Path, logical_len: u64) -> Option<(u64, u64)> {
    use std::os::unix::io::AsRawFd;
    const FS_IOC_FIEMAP: libc::Ioctl = 0xC020_660Bu32 as libc::Ioctl;
    const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;
    const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
    const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;
    const BATCH: usize = 128;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FiemapExtent {
        fe_logical: u64,
        fe_physical: u64,
        fe_length: u64,
        fe_reserved64: [u64; 2],
        fe_flags: u32,
        fe_reserved: [u32; 3],
    }

    #[repr(C)]
    struct FiemapReq {
        fm_start: u64,
        fm_length: u64,
        fm_flags: u32,
        fm_mapped_extents: u32,
        fm_extent_count: u32,
        fm_reserved: u32,
        fm_extents: [FiemapExtent; BATCH],
    }

    let f = crate::sys::open_nonblocking_ro(path).ok()?;
    let (mut shared, mut excl, mut cur_start) = (0u64, 0u64, 0u64);
    let mut first_batch = true;
    while cur_start < logical_len {
        let page_start = cur_start;
        let mut req = FiemapReq {
            fm_start: page_start,
            fm_length: u64::MAX - page_start,
            fm_flags: if first_batch { FIEMAP_FLAG_SYNC } else { 0 },
            fm_mapped_extents: 0,
            fm_extent_count: BATCH as u32,
            fm_reserved: 0,
            fm_extents: [FiemapExtent::default(); BATCH],
        };
        first_batch = false;
        if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP, &mut req) } != 0 {
            return None;
        }
        let n = (req.fm_mapped_extents as usize).min(BATCH);
        if n == 0 {
            break;
        }
        let mut hit_last = false;
        let mut progressed = false;
        for ext in &req.fm_extents[..n] {
            let ext_end = ext.fe_logical.saturating_add(ext.fe_length);
            let clamped_start = ext.fe_logical.max(cur_start);
            let clamped_end = ext_end.min(logical_len);
            let eff_len = clamped_end.saturating_sub(clamped_start);
            if eff_len > 0 {
                if (ext.fe_flags & FIEMAP_EXTENT_SHARED) != 0 {
                    shared = shared.saturating_add(eff_len);
                } else {
                    excl = excl.saturating_add(eff_len);
                }
            }
            if ext_end > cur_start {
                cur_start = ext_end;
                progressed = true;
            }
            if (ext.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                hit_last = true;
                break;
            }
        }
        if hit_last || !progressed {
            break;
        }
    }
    Some((shared, excl))
}
