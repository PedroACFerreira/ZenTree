//! Companion Zen-suite discovery (`ZenGrep` `zrg`, `ZenFind` `zf`, `ZenGit` `zgit`, `ZenMap` `zmap`),
//! detached sub-millisecond background pre-warming, and multi-agent skill/shim wiring.

use std::{
    env,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use crate::sys::{
    atomic_replace_file, atomic_write_private, contains_subslice, is_privileged,
    is_safe_non_tmp_path, os_bytes_from_path, user_home_dir,
};

pub const EMBEDDED_AGENT_SKILL_MD: &str = r#"---
name: zentree
description: Instant Copy-on-Write parallel Git worktree sandboxes (`ztree` / `zwt`) with zero-disk-cost `.venv`/`node_modules` reflinks, live PID-reuse-safe leases, clean-room diff/harvest receipts, Attic zero-work-loss snapshots, and descriptor-confined `target/` compaction.
---

# ZenTree (`ztree` / `zwt`) — Parallel Agent Sandbox Guide

Prefer `ztree` (`zwt`) over raw `git worktree add` and manual `rm -rf` whenever spinning up isolated feature/worker lanes, running parallel subagents, or reclaiming build intermediates:

1. **Create or run an isolated CoW sandbox (`< 50 ms`, near-zero exclusive disk):**
   ```bash
   ztree new feat-auth                         # Creates branch ztree/feat-auth + CoW reflinks .venv/node_modules
   ztree run --name probe-1 -- pytest -q       # Runs command inside fresh CoW sandbox with live PID lease
   cd "$(ztree path feat-auth)"                # Jump directly to sandbox path
   ```

2. **Inspect fleet liveness, CoW savings, & clean-room diffs (`< 5 ms`):**
   ```bash
   ztree status                                # Active/idle-clean/idle-dirty/orphaned + CoW shared vs exclusive bytes
   ztree diff feat-auth --json                 # Machine-checked receipt + merge-tree conflict dry-run
   ztree diff feat-auth --check-disjoint fix-b # Prove parallel worker lanes touched disjoint files
   ```

3. **Harvest verified worker output & safely close/compact:**
   ```bash
   ztree harvest feat-auth --cherry-pick --close
   ztree compact --all                         # Reclaims dead sandboxes' target/ (CACHEDIR.TAG + 0 /proc refs)
   ztree close feat-auth                       # Auto-snapshots any dirty/unmerged work to Attic before unlink
   ztree restore <attic-id>                    # Byte-for-byte recovery in < 20 ms
   ```
"#;

#[inline]
pub fn companions_disabled() -> bool {
    crate::sys::env_flag_enabled("ZTREE_NO_COMPANIONS")
}

pub fn find_companion_bin(stem: &str) -> Option<PathBuf> {
    if companions_disabled() || is_privileged() {
        return None;
    }
    let bin = format!("{stem}{}", env::consts::EXE_SUFFIX);
    let sib = env::current_exe()
        .ok()
        .and_then(|e| e.parent().filter(|p| p.is_absolute()).map(|p| p.join(&bin)));
    let local = user_home_dir().map(|h| h.join(".local/bin").join(&bin));
    for cand in sib.into_iter().chain(local) {
        if is_exec(&cand) {
            return Some(cand);
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var).filter(|d| d.is_absolute()) {
        let cand = dir.join(&bin);
        if is_exec(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_exec(p: &Path) -> bool {
    let Ok(m) = fs::metadata(p) else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.is_file() && (m.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        m.is_file()
    }
}

/// Spawns a detached helper (`ztree --internal-warm <sandbox>`) so `ztree new` returns immediately
/// while sibling `ZenGrep`, `ZenGit`, and `ZenMap` indexes warm in the background.
pub fn spawn_detached_companion_warm(sandbox_root: &Path) -> bool {
    if companions_disabled() {
        return false;
    }
    let force_warm = crate::sys::env_flag_enabled("ZTREE_FORCE_WARM");
    if !force_warm && contains_subslice(os_bytes_from_path(sandbox_root), b"/.cache/scratch/") {
        return false;
    }
    if find_companion_bin("zrg").is_none()
        && find_companion_bin("zgit").is_none()
        && find_companion_bin("zmap").is_none()
    {
        return false;
    }
    let Ok(self_exe) = env::current_exe() else { return false };
    clear_cancel_companion_warm(sandbox_root);
    let mut cmd = Command::new(self_exe);
    cmd.arg("--internal-warm")
        .arg(sandbox_root)
        .env("ZTREE_NO_STATS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
        crate::sys::spawn_detached_windows(&mut cmd)
    }
    #[cfg(not(windows))]
    cmd.spawn().is_ok()
}

fn warm_cancel_flag_path(sandbox_root: &Path) -> Option<PathBuf> {
    let locks = crate::sys::state_v1_dir()?.join("locks");
    let canon = crate::sys::canonicalize_portable(sandbox_root)
        .unwrap_or_else(|_| sandbox_root.to_path_buf());
    let h = crate::auth::xxh64(os_bytes_from_path(&canon), 0x5741_524d_434e_434c);
    Some(locks.join(format!("warm-cancel-{h:016x}.flag")))
}

/// RAII guard that removes `v1/locks/warm-cancel-<hash>.flag` as soon as `close` or `compact`
/// returns so `v1/locks/` never leaks per-sandbox flag files and reused sandbox names still warm.
pub struct WarmCancelGuard(Option<PathBuf>);

impl Drop for WarmCancelGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Signals any detached `--internal-warm` helper targeting `sandbox_root` to terminate within 10ms
/// before `ztree close` or `ztree compact` inspects open file descriptors. Skips writing on `--dry-run`.
pub fn request_cancel_companion_warm(sandbox_root: &Path, active: bool) -> WarmCancelGuard {
    if !active {
        return WarmCancelGuard(None);
    }
    if let Some(flag) = warm_cancel_flag_path(sandbox_root) {
        if let Some(parent) = flag.parent() {
            let _ = crate::sys::create_private_dir_all(parent);
        }
        if let Ok(mut f) = crate::sys::open_private_rw(&flag, true) {
            use std::io::Write;
            let _ = f.write_all(b"1");
            return WarmCancelGuard(Some(flag));
        }
    }
    WarmCancelGuard(None)
}

fn clear_cancel_companion_warm(sandbox_root: &Path) {
    if let Some(flag) = warm_cancel_flag_path(sandbox_root) {
        let _ = std::fs::remove_file(flag);
    }
}

fn run_bounded_quiet(
    bin: &Path,
    args: &[&OsStr],
    envs: &[(&str, &str)],
    max_dur: Duration,
    sandbox_root: &Path,
    cancel_flag: Option<&Path>,
) -> bool {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let Ok(mut child) = cmd.spawn() else { return false };
    let dl = Instant::now() + max_dur;
    loop {
        let canceled =
            !sandbox_root.is_dir() || cancel_flag.is_some_and(|f| f.symlink_metadata().is_ok());
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if !canceled && Instant::now() < dl => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Internal entrypoint invoked by `spawn_detached_companion_warm`.
/// Bounded by a 4-slot non-blocking warmer semaphore (`v1/locks/warm-{0..3}.lock`) and a per-repo
/// `zgit` dedup lock so 500-sandbox swarm bursts never spawn 1,500 concurrent indexers!
pub fn run_internal_warm(sandbox_root: &Path) -> i32 {
    if !sandbox_root.is_dir() {
        return 0;
    }
    let cancel_flag = warm_cancel_flag_path(sandbox_root);
    if cancel_flag.as_deref().is_some_and(|f| f.symlink_metadata().is_ok()) {
        clear_cancel_companion_warm(sandbox_root);
        return 0;
    }
    let Some(v1) = crate::sys::state_v1_dir() else { return 0 };
    let locks_dir = v1.join("locks");
    if crate::sys::create_private_dir_all(&locks_dir).is_err() {
        return 0;
    }
    let seed = (std::process::id() as usize) & 3;
    let mut slot_guard = None;
    for off in 0..4usize {
        let slot = (seed + off) & 3;
        let lp = locks_dir.join(format!("warm-slot-{slot}.lock"));
        if let Ok(f) = crate::sys::open_private_rw(&lp, false)
            && f.try_lock().is_ok()
        {
            slot_guard = Some(f);
            break;
        }
    }
    let Some(held_slot) = slot_guard else {
        // All 4 global warmer slots are already active; shed excess swarm load cleanly!
        return 0;
    };

    let s = OsStr::new;
    if let Some(zrg) = find_companion_bin("zrg") {
        let _ = run_bounded_quiet(
            &zrg,
            &[s("--no-config"), s("--zrg-warm"), s("--"), sandbox_root.as_os_str()],
            &[("ZRG_WATCH", "0"), ("ZRG_TELEMETRY", "0"), ("ZRG_BUILD_THREADS", "2")],
            Duration::from_secs(6),
            sandbox_root,
            cancel_flag.as_deref(),
        );
    }
    if cancel_flag.as_deref().is_some_and(|f| f.symlink_metadata().is_ok())
        || !sandbox_root.is_dir()
    {
        clear_cancel_companion_warm(sandbox_root);
        let _ = held_slot.unlock();
        return 0;
    }
    if let Some(zgit) = find_companion_bin("zgit") {
        // Deduplicate `zgit --cache --warm` per shared `.git` object store across concurrent swarms!
        let common_key = crate::git_ops::resolve_worktree_gitdir_pub(sandbox_root)
            .and_then(|gd| gd.parent().and_then(|p| p.parent()).map(Path::to_path_buf))
            .unwrap_or_else(|| sandbox_root.to_path_buf());
        let kh = crate::auth::xxh64(os_bytes_from_path(&common_key), 0x5a47_4954_5741_524d);
        let zgit_lp = locks_dir.join(format!("warm-zgit-{kh:016x}.lock"));
        if let Ok(zf) = crate::sys::open_private_rw(&zgit_lp, false)
            && zf.try_lock().is_ok()
        {
            let _ = run_bounded_quiet(
                &zgit,
                &[s("--cache"), s("--warm"), sandbox_root.as_os_str()],
                &[("ZGIT_NO_STATS", "1"), ("ZGIT_NO_COMPANIONS", "1")],
                Duration::from_secs(6),
                sandbox_root,
                cancel_flag.as_deref(),
            );
            let _ = zf.unlock();
        }
    }
    if cancel_flag.as_deref().is_some_and(|f| f.symlink_metadata().is_ok())
        || !sandbox_root.is_dir()
    {
        clear_cancel_companion_warm(sandbox_root);
        let _ = held_slot.unlock();
        return 0;
    }
    if let Some(zmap) = find_companion_bin("zmap") {
        let _ = run_bounded_quiet(
            &zmap,
            &[s("--warm"), sandbox_root.as_os_str()],
            &[("ZMAP_TELEMETRY", "0")],
            Duration::from_secs(6),
            sandbox_root,
            cancel_flag.as_deref(),
        );
    }
    clear_cancel_companion_warm(sandbox_root);
    let _ = held_slot.unlock();
    0
}

pub fn collect_doctor_companion_lines() -> Vec<String> {
    let mut out = Vec::new();
    for (stem, desc) in [
        ("zrg", "ZenGrep trigram search pre-warming"),
        ("zf", "ZenFind instant file & disk X-ray"),
        ("zgit", "ZenGit commit-graph & Bloom history index"),
        ("zmap", "ZenMap symbol & structural map"),
        ("mergiraf", "AST-aware conflict dry-run & resolution"),
    ] {
        if let Some(p) = find_companion_bin(stem) {
            out.push(format!("  companion {stem:<8} : {} ({desc})", p.display()));
        }
    }
    out
}

pub fn create_file_symlink_or_copy(src: &Path, dst: &Path) -> io::Result<&'static str> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)?;
        Ok("symlink")
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(src, dst).is_ok() {
            return Ok("symlink");
        }
        fs::copy(src, dst)?;
        Ok("copy")
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::copy(src, dst)?;
        Ok("copy")
    }
}

pub fn run_audit_agents(fix: bool) -> i32 {
    let Ok(self_exe) = env::current_exe().and_then(fs::canonicalize) else {
        eprintln!("ztree: cannot resolve current executable");
        return 1;
    };

    let custom_install = env::var_os("ZTREE_INSTALL_DIR").filter(|v| !v.is_empty());
    let bin_dir = if let Some(ref c) = custom_install {
        let p = PathBuf::from(c);
        if !is_safe_non_tmp_path(&p) {
            eprintln!("ztree: ZTREE_INSTALL_DIR must be a non-/tmp absolute path");
            return 1;
        }
        p
    } else if let Some(home) = user_home_dir() {
        home.join(".local/bin")
    } else {
        eprintln!("ztree: HOME not set");
        return 1;
    };

    let exe_ext = env::consts::EXE_SUFFIX;
    let ztree_name = format!("ztree{exe_ext}");
    let zwt_name = format!("zwt{exe_ext}");
    let ztree_bin = bin_dir.join(&ztree_name);
    let zwt_bin = bin_dir.join(&zwt_name);

    let mut ztree_ok =
        ztree_bin.is_file() && fs::canonicalize(&ztree_bin).is_ok_and(|c| c == self_exe);
    let mut zwt_ok = zwt_bin.is_file() && fs::canonicalize(&zwt_bin).is_ok_and(|c| c == self_exe);

    if fix {
        if let Err(e) = fs::create_dir_all(&bin_dir) {
            eprintln!("ztree: failed to create {}: {e}", bin_dir.display());
            return 1;
        }
        if !ztree_ok {
            let staged = bin_dir.join(format!(".ztree.stage.{}", std::process::id()));
            let _ = fs::remove_file(&staged);
            if fs::copy(&self_exe, &staged).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
                }
                if atomic_replace_file(&staged, &ztree_bin).is_err() {
                    let _ = fs::remove_file(&staged);
                }
                ztree_ok = ztree_bin.is_file() && fs::canonicalize(&ztree_bin).is_ok();
            } else {
                let _ = fs::remove_file(&staged);
            }
        }
        for alias_name in [&zwt_name, &format!("git-ztree{exe_ext}"), &format!("git-zwt{exe_ext}")]
        {
            let alias_bin = bin_dir.join(alias_name);
            let alias_ok =
                alias_bin.is_file() && fs::canonicalize(&alias_bin).is_ok_and(|c| c == self_exe);
            if !alias_ok {
                let staged = bin_dir.join(format!(".{alias_name}.stage.{}", std::process::id()));
                let _ = fs::remove_file(&staged);
                let link_src = if ztree_bin.is_file() { &ztree_bin } else { &self_exe };
                if create_file_symlink_or_copy(link_src, &staged).is_ok()
                    && atomic_replace_file(&staged, &alias_bin).is_err()
                {
                    let _ = fs::remove_file(&staged);
                }
            }
        }
        zwt_ok = zwt_bin.is_file();
    }

    // Skill directories covering Claude Code, Codex, Cursor, Grok Build, Antigravity, OpenCode, Aider, & Raptor.
    let explicit_skills =
        env::var_os("ZTREE_SKILLS_HOME").filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(ref bad) = explicit_skills
        && !is_safe_non_tmp_path(bad)
    {
        eprintln!("ztree: ZTREE_SKILLS_HOME must be a non-/tmp absolute path");
        return 1;
    }
    let skills_home = explicit_skills.or_else(|| {
        if custom_install.is_some() {
            None // Keep custom prefix installs hermetic unless ZTREE_SKILLS_HOME is set
        } else {
            user_home_dir()
        }
    });

    let agent_targets: &[(&str, &str)] = &[
        ("Claude Code", ".claude/skills/zentree/SKILL.md"),
        ("Codex", ".codex/skills/zentree/SKILL.md"),
        ("Cursor", ".cursor/skills/zentree/SKILL.md"),
        ("Grok Build / CLI", ".grok/skills/zentree/SKILL.md"),
        ("Antigravity / OpenCode / Aider / Raptor", ".agents/skills/zentree/SKILL.md"),
    ];

    let mut skill_lines = Vec::new();
    let mut skills_ok = true;
    if let Some(ref shome) = skills_home
        && is_safe_non_tmp_path(shome)
    {
        for &(label, rel) in agent_targets {
            let sp = shome.join(rel);
            let mut present = sp.is_file();
            if fix && !present {
                if let Some(parent) = sp.parent()
                    && let Err(e) = fs::create_dir_all(parent)
                {
                    eprintln!("ztree: failed to create {}: {e}", parent.display());
                }
                match atomic_write_private(&sp, "skill", EMBEDDED_AGENT_SKILL_MD.as_bytes(), false)
                {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = fs::set_permissions(&sp, fs::Permissions::from_mode(0o644));
                        }
                        present = sp.is_file();
                    }
                    Err(e) => {
                        eprintln!("ztree: failed to write {}: {e}", sp.display());
                    }
                }
            }
            if !present {
                skills_ok = false;
            }
            let st = if present { "ACTIVE" } else { "unwired (run `ztree --audit-agents --fix`)" };
            skill_lines.push(format!("  {label:<40} : {st} ({})", sp.display()));
        }
    }

    let in_path = env::var_os("PATH").is_some_and(|p| {
        let cbin = fs::canonicalize(&bin_dir).unwrap_or_else(|_| bin_dir.clone());
        env::split_paths(&p).any(|d| d == bin_dir || fs::canonicalize(&d).is_ok_and(|c| c == cbin))
    });

    println!("ztree agent & PATH wiring audit:");
    println!("  executable                               : {}", self_exe.display());
    println!(
        "  {}/{:<30} : {}",
        bin_dir.display(),
        ztree_name,
        if ztree_ok { "ACTIVE" } else { "unwired" }
    );
    println!(
        "  {}/{:<30} : {}",
        bin_dir.display(),
        zwt_name,
        if zwt_ok { "ACTIVE (alias -> ztree)" } else { "unwired" }
    );
    println!(
        "  PATH visibility                          : {}",
        if in_path { "ACTIVE" } else { "bin dir not in PATH" }
    );
    for l in skill_lines {
        println!("{l}");
    }
    println!("  bypass escape hatch                      : ZTREE_BYPASS=1");
    if !ztree_ok || !zwt_ok || !skills_ok { 1 } else { 0 }
}
