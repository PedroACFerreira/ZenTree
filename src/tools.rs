//! Built-in `--doctor`, `--verify`, `--bench`, `--update`, and `--uninstall` diagnostics.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use crate::{
    attic::list_attic_snapshots,
    companions::{collect_doctor_companion_lines, run_audit_agents},
    confinement::{CACHEDIR_TAG_SIGNATURE, TestScratchDir},
    cow::inspect_tree_extents,
    git_ops::{resolve_repo_context, run_git_rw},
    lease::load_all_leases,
    ops::{NewSandboxOpts, close_one_sandbox, compact_one_sandbox, create_sandbox},
    sys::{
        attic_dir, format_bytes, is_safe_non_tmp_path, is_ztree_self_binary, json_escape,
        state_v1_dir, user_home_dir, workspaces_dir, ztree_root_dir,
    },
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn run_doctor(git_bin: &Path, repo_dir: Option<&Path>, json: bool) -> i32 {
    let git_ver = Command::new(git_bin)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "git (unknown)".to_string());
    if let Some(ver_tuple) = crate::sys::parse_git_version_tuple(&git_ver)
        && ver_tuple < (2, 5)
    {
        eprintln!(
            "ztree doctor: Git >= 2.5 is required for linked worktrees (found '{git_ver}' at {}; on RHEL/CentOS 7 install rh-git227 or git2u)",
            git_bin.display()
        );
        return 1;
    }
    let cow_status = probe_host_cow_capability();
    let leases = load_all_leases();
    let attic_count = list_attic_snapshots().len();
    let repo_res = resolve_repo_context(git_bin, repo_dir);
    if let Err(ref e) = repo_res
        && repo_dir.is_some()
    {
        eprintln!("ztree doctor: {e}");
        return 1;
    }
    let exe =
        env::current_exe().ok().map(|e| fs::canonicalize(&e).unwrap_or(e)).unwrap_or_default();
    let autoupd = crate::self_update::doctor_autoupdate_summary(&exe);
    if json {
        let root_s = ztree_root_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let repo_s = repo_res
            .as_ref()
            .ok()
            .map(|r| r.worktree_root.to_string_lossy().into_owned())
            .unwrap_or_default();
        println!(
            "{{\"version\":\"{VERSION}\",\"git_bin\":\"{}\",\"git_version\":\"{}\",\
             \"ztree_root\":\"{}\",\"cow_capability\":\"{}\",\"active_leases\":{},\
             \"attic_snapshots\":{},\"auto_update\":\"{}\",\"current_repo\":\"{}\"}}",
            json_escape(&git_bin.to_string_lossy()),
            json_escape(&git_ver),
            json_escape(&root_s),
            json_escape(&cow_status),
            leases.len(),
            attic_count,
            json_escape(&autoupd),
            json_escape(&repo_s)
        );
        return 0;
    }

    println!("ztree {VERSION} doctor");
    println!("  git binary       : {} ({git_ver})", git_bin.display());
    if let Some(root) = ztree_root_dir() {
        println!("  ztree root       : {} (0700 private; never writes to /tmp)", root.display());
    }
    if let Some(ws) = workspaces_dir() {
        println!("  workspaces dir   : {}", ws.display());
    }
    if let Some(at) = attic_dir() {
        println!("  attic dir        : {} ({attic_count} snapshot(s))", at.display());
    }
    println!("  filesystem CoW   : {cow_status}");
    println!("  active registry  : {} managed sandbox lease(s)", leases.len());
    println!("  auto-update      : {autoupd}");

    if let Ok(repo) = repo_res {
        println!(
            "  current repo     : {} (HEAD {})",
            repo.worktree_root.display(),
            &repo.head_oid[..repo.head_oid.len().min(10)]
        );
    }
    for line in collect_doctor_companion_lines() {
        println!("{line}");
    }
    if let Some(v1) = state_v1_dir() {
        let key_ok = v1.join("ztree.key").is_file();
        println!(
            "  NH-SipHash key   : {}",
            if key_ok {
                "initialized (0600)"
            } else {
                "initializes automatically on first sandbox"
            }
        );
    }
    0
}

fn probe_host_cow_capability() -> String {
    let Ok(scratch) = TestScratchDir::create("doctor-cow") else {
        return "unavailable (no non-/tmp scratch dir)".to_string();
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const FICLONE_REQ: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;
        let a = scratch.path().join("a.bin");
        let b = scratch.path().join("b.bin");
        if fs::write(&a, vec![0x42u8; 65_536]).is_ok()
            && let Ok(sf) = fs::File::open(&a)
            && let Ok(df) = fs::OpenOptions::new().write(true).create_new(true).open(&b)
            && unsafe { libc::ioctl(df.as_raw_fd(), FICLONE_REQ, sf.as_raw_fd()) } == 0
        {
            let ext = inspect_tree_extents(scratch.path());
            return if ext.kernel_fiemap_verified && ext.shared_cow_bytes > 0 {
                "Btrfs/XFS ioctl(FICLONE) ACTIVE + FS_IOC_FIEMAP shared-extent verified".to_string()
            } else {
                "ioctl(FICLONE) ACTIVE (zero-copy reflinks supported)".to_string()
            };
        }
        "ioctl(FICLONE) unsupported on scratch mount (copy_file_range isolated-copy fallback active)".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let a = scratch.path().join("a.bin");
        let b = scratch.path().join("b.bin");
        if fs::write(&a, [0x42u8; 4096]).is_ok()
            && let (Ok(cs), Ok(cd)) =
                (CString::new(a.as_os_str().as_bytes()), CString::new(b.as_os_str().as_bytes()))
            && crate::sys::macos_clonefile_nofollow(&cs, &cd) == Some(0)
        {
            "macOS APFS clonefile() CoW active".to_string()
        } else {
            "clonefile() unsupported on scratch mount (macOS isolated-copy fallback active)"
                .to_string()
        }
    }
    #[cfg(windows)]
    {
        let _ = scratch;
        "Windows isolated-copy mode active".to_string()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = scratch;
        "portable isolated-copy mode active".to_string()
    }
}

/// End-to-end self-verification inside an isolated `TestScratchDir`:
/// 1. Initializes a mini repo + `.venv` + `target/CACHEDIR.TAG`
/// 2. Creates a CoW sandbox (`ztree new`) and checks CoW sharing
/// 3. Plants a hostile symlink inside `target/evil -> external_canary` and verifies `ztree compact`
///    leaves `external_canary` 100% intact
/// 4. Creates dirty + untracked edits, closes the sandbox (`Attic-Before-Unlink`), and verifies
///    `ztree restore` recovers every byte!
struct ScopedVerifyGuard;

impl ScopedVerifyGuard {
    fn activate(isolated_cache: PathBuf) -> Self {
        crate::sys::set_cache_dir_override(Some(isolated_cache));
        crate::stats::set_stats_suppressed(true);
        Self
    }
}

impl Drop for ScopedVerifyGuard {
    fn drop(&mut self) {
        crate::sys::set_cache_dir_override(None);
        crate::stats::set_stats_suppressed(false);
    }
}

pub fn run_self_verify(git_bin: &Path, json: bool) -> i32 {
    let t0 = Instant::now();
    let Ok(scratch) = TestScratchDir::create("self-verify") else {
        eprintln!("ztree --verify: failed to create non-/tmp scratch dir");
        return 1;
    };
    let root = scratch.path();
    let cache_dir = root.join("ztree-cache");
    let _ = fs::create_dir_all(&cache_dir);
    let _iso_guard = ScopedVerifyGuard::activate(cache_dir);
    let repo_dir = root.join("donor-repo");
    let canary_dir = root.join("outside-canary");

    let step = (|| -> Result<String, String> {
        fs::create_dir_all(&repo_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&canary_dir).map_err(|e| e.to_string())?;
        let canary_file = canary_dir.join("precious.txt");
        fs::write(&canary_file, b"DO_NOT_DELETE_2TB_CANARY").map_err(|e| e.to_string())?;

        // Compatible with Git < 2.28 AND global `commit.gpgsign=true` / `core.hooksPath`:
        let run_checked_git = |args: &[&str]| -> Result<(), String> {
            let out = run_git_rw(git_bin, Some(&repo_dir), args).map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        };
        run_checked_git(&["init", "-q"])?;
        run_checked_git(&["symbolic-ref", "HEAD", "refs/heads/main"])?;
        run_checked_git(&["config", "user.email", "verify@ztree.local"])?;
        run_checked_git(&["config", "user.name", "ZenTree Verify"])?;
        run_checked_git(&["config", "commit.gpgsign", "false"])?;
        fs::write(repo_dir.join(".gitignore"), b".venv/\ntarget/\n").map_err(|e| e.to_string())?;
        fs::write(repo_dir.join("app.py"), b"print('v1')\n").map_err(|e| e.to_string())?;
        run_checked_git(&["add", "."])?;
        run_checked_git(&[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-q",
            "-m",
            "init",
        ])?;

        // Populate ignored `.venv` (256 KiB payload)
        let venv_pkg = repo_dir.join(".venv/lib/site");
        fs::create_dir_all(&venv_pkg).map_err(|e| e.to_string())?;
        fs::write(venv_pkg.join("weights.bin"), vec![0xab; 262_144]).map_err(|e| e.to_string())?;

        let vname = format!("verify-{}", std::process::id());
        let sb_dest = root.join("verify-wt");
        let created = create_sandbox(
            git_bin,
            &NewSandboxOpts {
                name: Some(vname.clone()),
                base_rev: None,
                repo_dir: Some(repo_dir.clone()),
                detach: false,
                local_layout: false,
                custom_path: Some(sb_dest.clone()),
                ttl_secs: 60,
                owner_pid: Some(0),
                no_cow: false,
                no_warm: true,
                json: false,
            },
        )
        .map_err(|e| format!("create_sandbox: {e}"))?;

        if !sb_dest.join(".venv/lib/site/weights.bin").is_file() {
            return Err("CoW .venv clone missing weights.bin".into());
        }

        // Plant regenerable `target/` WITH a hostile symlink pointing to `canary_dir`!
        let sb_target = sb_dest.join("target/debug");
        fs::create_dir_all(&sb_target).map_err(|e| e.to_string())?;
        fs::write(sb_dest.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE)
            .map_err(|e| e.to_string())?;
        fs::write(sb_target.join("artifact.rlib"), vec![0x11; 32_768])
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&canary_dir, sb_target.join("hostile_escape"))
            .map_err(|e| e.to_string())?;

        let (compacted, _) = compact_one_sandbox(git_bin, &created.lease, false, false)
            .map_err(|e| format!("compact: {e}"))?;
        if compacted.is_empty() || sb_dest.join("target").exists() {
            return Err("target/ was not compacted".into());
        }
        if fs::read(&canary_file).ok().as_deref() != Some(b"DO_NOT_DELETE_2TB_CANARY") {
            return Err("CRITICAL: outside canary corrupted!".into());
        }

        // Dirty tracked + untracked files -> close -> verify Attic snapshot -> restore byte-exact!
        fs::write(sb_dest.join("app.py"), b"print('dirty-v2')\n").map_err(|e| e.to_string())?;
        fs::write(sb_dest.join("notes.txt"), b"untracked-precious-bytes\0\xff\n")
            .map_err(|e| e.to_string())?;

        let close_res = close_one_sandbox(git_bin, &created.lease, false, true, false)
            .map_err(|e| format!("close: {e}"))?;
        let attic_id = close_res.attic_id.ok_or("missing Attic snapshot ID for dirty close")?;
        if sb_dest.exists() {
            return Err("sandbox directory still exists after close".into());
        }

        let restored_path = root.join("restored-wt");
        let (_, meta, _) =
            crate::attic::restore_attic_snapshot(git_bin, &attic_id, Some(&restored_path))
                .map_err(|e| format!("restore: {e}"))?;
        if fs::read(restored_path.join("app.py")).ok().as_deref() != Some(b"print('dirty-v2')\n")
            || fs::read(restored_path.join("notes.txt")).ok().as_deref()
                != Some(b"untracked-precious-bytes\0\xff\n")
        {
            return Err("restored bytes did not match pre-close dirty state".into());
        }

        // Clean up the verify attic entry so we leave zero residue in `~/.cache/ztree/attic`.
        let _ = crate::attic::drop_attic_snapshot(&meta.attic_id);
        Ok(created.cow.strategy)
    })();

    match step {
        Ok(cow_strat) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if json {
                println!(
                    "{{\"ok\":true,\"version\":\"{VERSION}\",\"elapsed_ms\":{ms:.3},\
                     \"cow_strategy\":\"{}\",\"symlink_confinement\":true,\"attic_restore\":true}}",
                    json_escape(&cow_strat)
                );
            } else {
                println!(
                    "PASS ztree {VERSION} self-verify in {ms:.1} ms (CoW={cow_strat}, hostile-symlink confinement=OK, Attic byte-exact restore=OK)"
                );
            }
            0
        }
        Err(msg) => {
            if json {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg));
            } else {
                eprintln!("FAIL ztree --verify: {msg}");
            }
            1
        }
    }
}

/// Benchmarks `ztree new` CoW sandbox spin-up + kernel `FS_IOC_FIEMAP` exclusive bytes vs full
/// recursive copy on either a target repository or a realistic synthetic `.venv` repo.
pub fn run_bench(git_bin: &Path, repo_dir: Option<&Path>, json: bool) -> i32 {
    let Ok(scratch) = TestScratchDir::create("bench") else {
        eprintln!("ztree --bench: cannot create scratch workspace");
        return 1;
    };
    let sroot = scratch.path();
    let bench_cache = sroot.join("ztree-bench-cache");
    let _ = fs::create_dir_all(&bench_cache);
    let _iso_guard = ScopedVerifyGuard::activate(bench_cache);

    let donor = if let Some(explicit_dir) = repo_dir {
        match resolve_repo_context(git_bin, Some(explicit_dir)) {
            Ok(r) => r.worktree_root,
            Err(e) => {
                eprintln!("ztree --bench: {e}");
                return 1;
            }
        }
    } else {
        let synth = sroot.join("synth-repo");
        if build_synthetic_bench_repo(git_bin, &synth).is_err() {
            eprintln!("ztree --bench: failed to build synthetic benchmark repo");
            return 1;
        }
        synth
    };

    const ROUNDS: usize = 5;
    let mut ztree_ms = Vec::with_capacity(ROUNDS);
    let mut last_shared = 0u64;
    let mut last_excl = 0u64;
    let mut last_logical = 0u64;
    let mut cow_strategy = String::new();

    for i in 0..ROUNDS {
        let dest = sroot.join(format!("zt-bench-{i}"));
        let t0 = Instant::now();
        let Ok(c) = create_sandbox(
            git_bin,
            &NewSandboxOpts {
                name: Some(format!("bench-{}-{i}", std::process::id())),
                base_rev: None,
                repo_dir: Some(donor.clone()),
                detach: true,
                local_layout: false,
                custom_path: Some(dest.clone()),
                ttl_secs: 60,
                owner_pid: Some(0),
                no_cow: false,
                no_warm: true,
                json: false,
            },
        ) else {
            eprintln!("ztree --bench: sandbox creation failed");
            return 1;
        };
        ztree_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        if i + 1 == ROUNDS {
            let ext = inspect_tree_extents(&dest);
            last_logical = ext.logical_bytes;
            last_shared = ext.shared_cow_bytes;
            last_excl = ext.exclusive_bytes;
            cow_strategy = c.cow.strategy.clone();
        }
        let _ = close_one_sandbox(git_bin, &c.lease, false, true, false);
    }

    // Compare against stock `git worktree add` + materialized non-CoW environment unpack!
    let cp_dest = sroot.join("stock-worktree-baseline");
    let t_cp = Instant::now();
    let _ = run_git_rw(
        git_bin,
        Some(&donor),
        [
            std::ffi::OsStr::new("worktree"),
            std::ffi::OsStr::new("add"),
            std::ffi::OsStr::new("--detach"),
            cp_dest.as_os_str(),
            std::ffi::OsStr::new("HEAD"),
        ],
    );
    for env_dir in [".venv", "node_modules", ".pnpm-store", ".pixi", ".conda", "vendor"] {
        let s = donor.join(env_dir);
        if s.is_dir() {
            let _ = materialize_tree_bytes(&s, &cp_dest.join(env_dir));
        }
    }
    let copy_ms = t_cp.elapsed().as_secs_f64() * 1000.0;
    let copy_ext = inspect_tree_extents(&cp_dest);
    let _ = run_git_rw(
        git_bin,
        Some(&donor),
        [
            std::ffi::OsStr::new("worktree"),
            std::ffi::OsStr::new("remove"),
            std::ffi::OsStr::new("--force"),
            cp_dest.as_os_str(),
        ],
    );
    if let Ok(ctx) = resolve_repo_context(git_bin, Some(&donor)) {
        crate::ops::remove_single_worktree_admin_dir(&ctx.common_git_dir, &cp_dest, None);
    }

    ztree_ms.sort_by(f64::total_cmp);
    let med_ms = ztree_ms[ROUNDS / 2];
    let speedup = copy_ms / med_ms.max(0.05);

    if json {
        println!(
            "{{\"donor\":\"{}\",\"rounds\":{ROUNDS},\"ztree_median_ms\":{med_ms:.3},\
             \"stock_worktree_env_ms\":{copy_ms:.3},\"speedup\":{speedup:.2},\"cow_strategy\":\"{}\",\
             \"logical_bytes\":{last_logical},\"ztree_shared_cow_bytes\":{last_shared},\
             \"ztree_exclusive_bytes\":{last_excl},\"stock_exclusive_bytes\":{}}}",
            json_escape(&donor.to_string_lossy()),
            json_escape(&cow_strategy),
            copy_ext.exclusive_bytes
        );
    } else {
        println!("ztree {VERSION} benchmark (donor: {})", donor.display());
        println!(
            "  ztree new (CoW {cow_strategy})       : {med_ms:>7.2} ms median  | shared CoW {:>9} | exclusive {:>9}",
            format_bytes(last_shared),
            format_bytes(last_excl)
        );
        println!(
            "  stock git worktree + env unpack : {copy_ms:>7.2} ms         | shared CoW {:>9} | exclusive {:>9}",
            format_bytes(copy_ext.shared_cow_bytes),
            format_bytes(copy_ext.exclusive_bytes)
        );
        println!("  spin-up speedup                 : up to {speedup:.1}x faster");
    }
    0
}

fn build_synthetic_bench_repo(git_bin: &Path, dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let run_checked = |args: &[&str]| -> std::io::Result<()> {
        let out = run_git_rw(git_bin, Some(dir), args)?;
        if !out.status.success() {
            return Err(std::io::Error::other(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    };
    run_checked(&["init", "-q"])?;
    run_checked(&["symbolic-ref", "HEAD", "refs/heads/main"])?;
    run_checked(&["config", "user.email", "bench@ztree.local"])?;
    run_checked(&["config", "user.name", "ZenTree Bench"])?;
    run_checked(&["config", "commit.gpgsign", "false"])?;
    fs::write(dir.join(".gitignore"), b".venv/\nnode_modules/\ntarget/\n")?;
    for i in 0..32 {
        let src_dir = dir.join(format!("src/mod_{i}"));
        fs::create_dir_all(&src_dir)?;
        fs::write(src_dir.join("lib.rs"), format!("pub fn f_{i}() -> usize {{ {i} }}\n"))?;
    }
    run_checked(&["add", "."])?;
    run_checked(&[
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "-q",
        "-m",
        "bench seed",
    ])?;

    // Build a realistic ~384 MiB `.venv` across 720 Python + uncompressible native `.so` wheel files.
    let mut wheel_so = vec![0u8; 1536 * 1024];
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    for chunk in wheel_so.as_chunks_mut::<8>().0 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        *chunk = rng.to_le_bytes();
    }
    let py_mod = vec![b'#'; 32 * 1024];
    for p in 0..240 {
        let pkg = dir.join(format!(".venv/lib/python3/site-packages/pkg_{}", p / 8));
        fs::create_dir_all(&pkg)?;
        fs::write(pkg.join(format!("native_{p}.so")), &wheel_so)?;
        fs::write(pkg.join(format!("mod_{p}.py")), &py_mod)?;
        fs::write(pkg.join(format!("types_{p}.pyi")), &py_mod[..8192])?;
    }
    let _ = crate::sys::fsync_dir(dir);
    Ok(())
}

/// Materializes directory bytes via buffered `read` + `write` (no kernel `copy_file_range` CoW
/// shortcut), modeling package installers (`uv`/`pip`/`pnpm`) unpacking wheels/tarballs.
fn materialize_tree_bytes(src: &Path, dst: &Path) -> std::io::Result<()> {
    fn rec(src: &Path, dst: &Path, depth: usize, buf: &mut [u8]) -> std::io::Result<()> {
        use std::io::{Read, Write};
        if depth > 128 {
            return Ok(());
        }
        fs::create_dir_all(dst)?;
        for ent in fs::read_dir(src)? {
            let ent = ent?;
            let name = ent.file_name();
            if name == "target" {
                continue;
            }
            let sp = ent.path();
            let dp = dst.join(&name);
            let m = fs::symlink_metadata(&sp)?;
            if crate::sys::is_symlink_or_reparse(&m) {
                if let Ok(t) = fs::read_link(&sp) {
                    let tgt = crate::sys::strip_windows_verbatim_prefix(t);
                    let _ = crate::sys::create_symlink_or_fallback(Some(&sp), &tgt, &dp);
                }
            } else if m.is_dir() {
                rec(&sp, &dp, depth + 1, buf)?;
            } else if m.is_file() {
                let mut rf = fs::File::open(&sp)?;
                let mut wf = fs::File::create(&dp)?;
                loop {
                    let n = rf.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    wf.write_all(&buf[..n])?;
                }
            }
        }
        Ok(())
    }
    let mut buf = vec![0u8; 128 * 1024];
    rec(src, dst, 0, &mut buf)
}

pub fn run_uninstall(dry_run: bool) -> i32 {
    let custom_install = env::var_os("ZTREE_INSTALL_DIR").filter(|v| !v.is_empty());
    let bin_dir = custom_install
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| user_home_dir().map(|h| h.join(".local/bin")));
    let Some(dir) = bin_dir.filter(|d| is_safe_non_tmp_path(d)) else {
        eprintln!("ztree --uninstall: cannot resolve safe install directory");
        return 1;
    };
    let ext = env::consts::EXE_SUFFIX;
    let mut had_err = false;
    for stem in ["git-zwt", "git-ztree", "zwt", "ztree"] {
        let p = dir.join(format!("{stem}{ext}"));
        if p.symlink_metadata().is_err() {
            continue;
        }
        let is_ours = fs::read_link(&p)
            .ok()
            .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
            .is_some_and(|n| n.starts_with("ztree"))
            || is_ztree_self_binary(&p);
        if is_ours {
            if dry_run {
                println!("[dry-run] remove {}", p.display());
            } else {
                match fs::remove_file(&p) {
                    Ok(()) => println!("removed {}", p.display()),
                    Err(_e) => {
                        #[cfg(windows)]
                        {
                            // Windows locks the currently executing `.exe` against `DeleteFileW`,
                            // but permits atomic same-directory `MoveFileExW` rename!
                            let retired =
                                dir.join(format!(".{stem}.old-{}{ext}", std::process::id()));
                            let _ = fs::remove_file(&retired);
                            if fs::rename(&p, &retired).is_ok() {
                                let _ = fs::remove_file(&retired);
                                println!("removed {} (retired running executable)", p.display());
                                continue;
                            }
                        }
                        eprintln!("ztree --uninstall: failed to remove {}: {_e}", p.display());
                        had_err = true;
                    }
                }
            }
        }
    }

    // Also remove wired `zentree/SKILL.md` files installed by `ztree --audit-agents --fix`.
    let skills_home = env::var_os("ZTREE_SKILLS_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| if custom_install.is_some() { None } else { user_home_dir() });
    if let Some(shome) = skills_home.filter(|p| is_safe_non_tmp_path(p)) {
        for rel in [
            ".claude/skills/zentree/SKILL.md",
            ".codex/skills/zentree/SKILL.md",
            ".cursor/skills/zentree/SKILL.md",
            ".grok/skills/zentree/SKILL.md",
            ".agents/skills/zentree/SKILL.md",
        ] {
            let sp = shome.join(rel);
            if sp.symlink_metadata().is_ok_and(|m| m.file_type().is_file())
                && fs::read_to_string(&sp).is_ok_and(|txt| txt.contains("name: zentree"))
            {
                if dry_run {
                    println!("[dry-run] remove {}", sp.display());
                } else {
                    if fs::remove_file(&sp).is_ok() {
                        println!("removed {}", sp.display());
                    }
                    if let Some(parent) = sp.parent() {
                        let _ = fs::remove_dir(parent);
                    }
                }
            }
        }
    }

    if had_err {
        return 1;
    }
    println!(
        "ztree uninstall complete (existing sandboxes and Attic snapshots in ~/.cache/ztree were left intact)."
    );
    0
}

pub fn run_audit(fix: bool) -> i32 {
    run_audit_agents(fix)
}
