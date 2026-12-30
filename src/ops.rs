//! High-level `ZenTree` operations: `new`, `run`, `list`, `status`, `path`, `diff`, `harvest`,
//! `compact`, `close`, `gc`, `attic`, and `restore`.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use crate::{
    attic::{SnapshotInput, create_verified_attic_snapshot},
    companions::spawn_detached_companion_warm,
    confinement::{ConfinedSandbox, ReclaimStats},
    cow::{CowCloneSummary, ExtentUsage, clone_ignored_environments, inspect_tree_extents},
    git_ops::{
        HarvestStrategy, check_cached_clean_worktree, compute_diff_receipt,
        inspect_worktree_dirty_and_unmerged, list_git_worktrees,
        record_cached_clean_worktree_if_unchanged, resolve_repo_context, run_git_rw,
        tracked_top_level_dirs,
    },
    lease::{
        LeaseRecord, ProcRefSnapshot, compute_repo_id, default_owner_pid, detect_agent_session_id,
        find_lease_for_path, is_lease_owner_alive, load_all_leases, make_workspace_id,
        query_process_identity, remove_lease, save_lease,
    },
    state::{CloseStage1Plan, SandboxFacts, authorize_sandbox_unlink, plan_close_or_gc},
    stats::{
        CNT_ATTIC_SNAPSHOTS, CNT_BYTES_RECLAIMED, CNT_CLOSES, CNT_COW_BYTES_SAVED, CNT_COW_FILES,
        CNT_HARVESTS, CNT_SANDBOX_NEW, CNT_SANDBOX_RUN, add_metric,
    },
    sys::{
        canonicalize_deepest_existing, create_private_dir_all, format_bytes, is_protected_path,
        is_safe_non_tmp_path, json_escape, now_epoch_secs, path_dev_ino, validate_workspace_name,
        workspaces_dir,
    },
};

pub struct NewSandboxOpts {
    pub name: Option<String>,
    pub base_rev: Option<String>,
    pub repo_dir: Option<PathBuf>,
    pub detach: bool,
    pub local_layout: bool,
    pub custom_path: Option<PathBuf>,
    pub ttl_secs: u64,
    pub owner_pid: Option<u32>,
    pub no_cow: bool,
    pub no_warm: bool,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct CreatedSandbox {
    pub lease: LeaseRecord,
    pub cow: CowCloneSummary,
    pub elapsed_ms: f64,
}

fn generate_auto_name() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let ts = now_epoch_secs() % 1_000_000;
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let sub = (crate::sys::now_epoch_nanos() & 0xffff) as u16;
    format!("lane-{ts}-{pid}-{seq}-{sub:04x}")
}

pub fn create_sandbox(git_bin: &Path, opts: &NewSandboxOpts) -> io::Result<CreatedSandbox> {
    let t0 = Instant::now();
    let repo = resolve_repo_context(git_bin, opts.repo_dir.as_deref())?;
    let name = opts.name.clone().unwrap_or_else(generate_auto_name);
    validate_workspace_name(&name).map_err(|msg| io::Error::new(ErrorKind::InvalidInput, msg))?;

    let repo_id = compute_repo_id(&repo.common_git_dir);
    let workspace_id = make_workspace_id(&repo_id, &name);

    let local_env = env::var_os("ZTREE_LAYOUT").is_some_and(|v| v == "local");
    let is_default_registry_slot = opts.custom_path.is_none() && !(opts.local_layout || local_env);
    let wt_path = if let Some(ref cp) = opts.custom_path {
        if cp.is_relative() { env::current_dir()?.join(cp) } else { cp.clone() }
    } else if opts.local_layout || local_env {
        repo.worktree_root.join("worktrees").join(&name)
    } else {
        let ws_root = workspaces_dir().ok_or_else(|| {
            io::Error::new(ErrorKind::NotFound, "cannot resolve ~/.cache/ztree/workspaces")
        })?;
        create_private_dir_all(&ws_root)?;
        ws_root.join(&repo_id).join(&name)
    };

    if !is_safe_non_tmp_path(&wt_path) || is_protected_path(&wt_path) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing unsafe, protected, or /tmp sandbox path {}", wt_path.display()),
        ));
    }
    if !is_default_registry_slot && let Some(zroot) = crate::sys::ztree_root_dir() {
        let cz = canonicalize_deepest_existing(&zroot);
        let cw = canonicalize_deepest_existing(&wt_path);
        if cw == cz || cw.starts_with(&cz) || cz.starts_with(&cw) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing custom sandbox path {} overlapping internal ztree state directory {}",
                    wt_path.display(),
                    zroot.display()
                ),
            ));
        }
    }

    let base_oid = match opts.base_rev.as_deref() {
        None | Some("HEAD") => repo.head_oid.clone(),
        Some(base) => {
            let base_resolved = crate::git_ops::run_git_ro(
                git_bin,
                Some(&repo.worktree_root),
                ["rev-parse", "--verify", &format!("{base}^{{commit}}")],
            )?;
            if !base_resolved.status.success() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid base revision '{base}'"),
                ));
            }
            String::from_utf8_lossy(&base_resolved.stdout).trim().to_string()
        }
    };

    let owner_pid = opts.owner_pid.unwrap_or_else(default_owner_pid);
    let (boot_id_hash, proc_start_ticks) = if owner_pid != 0 {
        query_process_identity(owner_pid).unwrap_or((crate::lease::current_boot_id_hash(), 0))
    } else {
        (crate::lease::current_boot_id_hash(), 0)
    };

    crate::git_ops::with_workspace_mutation_lock(&workspace_id, || {
        // Safe rollback ONLY when `wt/.git` is verified owned by `repo.common_git_dir/worktrees`
        // (and after `worktree add` succeeds, `path_dev_ino(wt)` matches `(s_dev, s_ino)`),
        // without pre-creating an empty `wt_path` (which broke Git 2.5–2.16 / Debian 9 `2.11`)!
        let rollback_created_by_us =
            |wt: &Path,
             claimed_pair: Option<(u64, u64)>,
             created_br: Option<&str>,
             remove_reserved_lease: bool| {
                let _ = crate::git_ops::with_repo_git_mutation_lock(&repo.common_git_dir, || {
                    let ours = match claimed_pair {
                        Some(exp_pair) => {
                            path_dev_ino(wt).ok() == Some(exp_pair)
                                && is_worktree_owned_by_common_dir(wt, &repo.common_git_dir)
                        }
                        None => is_worktree_owned_by_common_dir(wt, &repo.common_git_dir),
                    };
                    if ours {
                        let _ = fs::remove_dir_all(wt);
                        remove_single_worktree_admin_dir(&repo.common_git_dir, wt, None);
                    }
                    if let Some(br) = created_br {
                        let full_ref = format!("refs/heads/{br}");
                        let _ = run_git_rw(
                            git_bin,
                            None,
                            [
                                OsString::from("--git-dir"),
                                repo.common_git_dir.as_os_str().to_os_string(),
                                OsString::from("update-ref"),
                                OsString::from("-d"),
                                OsString::from(&full_ref),
                                OsString::from(&base_oid),
                            ],
                        );
                    }
                    Ok(())
                });
                if remove_reserved_lease {
                    remove_lease(&workspace_id);
                }
            };

        let is_flat_sibling_layout = opts.custom_path.is_none();
        let preloaded_ext_leases =
            if is_default_registry_slot { Vec::new() } else { load_all_leases() };

        let (canon_wt, sandbox_dev, sandbox_ino, branch_label, created_branch, used_no_checkout) =
            crate::git_ops::with_repo_git_mutation_lock(&repo.common_git_dir, || {
                if wt_path.symlink_metadata().is_ok() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!("sandbox path already exists: {}", wt_path.display()),
                    ));
                }
                if let Some(existing) = crate::lease::load_lease(&workspace_id) {
                    if existing.worktree_path.symlink_metadata().is_ok() {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!(
                                "sandbox '{}' already exists in this repository at {}",
                                name,
                                existing.worktree_path.display()
                            ),
                        ));
                    }
                    verify_missing_sandbox_safe_to_reap(git_bin, &existing, false).map_err(
                        |e| {
                            io::Error::new(
                                ErrorKind::AlreadyExists,
                                format!(
                                    "sandbox '{}' has an unclosed missing lease at {} ({e})",
                                    name,
                                    existing.worktree_path.display()
                                ),
                            )
                        },
                    )?;
                    remove_single_worktree_admin_dir(
                        &repo.common_git_dir,
                        &existing.worktree_path,
                        None,
                    );
                    remove_lease(&workspace_id);
                }

                // External leases were pre-loaded OUTSIDE `with_repo_git_mutation_lock` (and
                // skipped completely for default `<workspaces>/<repo_id>/<name>` slots), so
                // 500-lane swarm creation holds `repo_lock` in strictly O(1) lease I/O!
                let cand_canon = canonicalize_deepest_existing(&wt_path);
                if !is_default_registry_slot {
                    for other in &preloaded_ext_leases {
                        if other.worktree_path.symlink_metadata().is_err() {
                            continue;
                        }
                        let oc = canonicalize_deepest_existing(&other.worktree_path);
                        if cand_canon != oc
                            && (cand_canon.starts_with(&oc) || oc.starts_with(&cand_canon))
                        {
                            return Err(io::Error::new(
                                ErrorKind::PermissionDenied,
                                format!(
                                    "refusing to nest sandbox {} inside/around active sandbox {}",
                                    wt_path.display(),
                                    other.worktree_path.display()
                                ),
                            ));
                        }
                    }
                }
                let wt_parent = wt_path.parent();
                // Inspect registered `.git/worktrees/*` entries, skipping `realpath` syscalls on
                // distinct flat siblings under the same `<workspaces>/<repo_id>` or `<repo>/worktrees`!
                if let Ok(rd) = fs::read_dir(repo.common_git_dir.join("worktrees")) {
                    for ent in rd.flatten() {
                        let gd = ent.path();
                        let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None)
                        else {
                            continue;
                        };
                        let abs_gf = if gp.is_absolute() { gp } else { gd.join(gp) };
                        let Some(reg_wt) = abs_gf.parent() else { continue };
                        if is_flat_sibling_layout
                            && reg_wt != wt_path
                            && reg_wt.parent() == wt_parent
                            && reg_wt
                                .symlink_metadata()
                                .is_ok_and(|m| !crate::sys::is_symlink_or_reparse(&m))
                        {
                            continue;
                        }
                        let rc = canonicalize_deepest_existing(reg_wt);
                        if rc == cand_canon {
                            return Err(io::Error::new(
                                ErrorKind::AlreadyExists,
                                format!(
                                    "path {} is already registered as a Git worktree",
                                    wt_path.display()
                                ),
                            ));
                        }
                        if cand_canon.starts_with(&rc) || rc.starts_with(&cand_canon) {
                            return Err(io::Error::new(
                                ErrorKind::PermissionDenied,
                                format!(
                                    "refusing to nest sandbox {} inside/around Git worktree {}",
                                    wt_path.display(),
                                    reg_wt.display()
                                ),
                            ));
                        }
                    }
                }
                let primary_canon = canonicalize_deepest_existing(&repo.worktree_root);
                if cand_canon == primary_canon || primary_canon.starts_with(&cand_canon) {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing sandbox path {} overlapping repository root {}",
                            wt_path.display(),
                            repo.worktree_root.display()
                        ),
                    ));
                }

                if let Some(parent) = wt_path.parent() {
                    if is_default_registry_slot {
                        create_private_dir_all(parent)?;
                    } else {
                        fs::create_dir_all(parent)?;
                    }
                }

                // When no `post-checkout` hook is configured, register the worktree with
                // `--no-checkout` under `repo_lock` (~1 ms!) and materialize tracked files
                // OUTSIDE `repo_lock` via `git checkout -f -q HEAD` so 500 concurrent `ztree new`
                // workers check out files in parallel. When a `post-checkout` hook exists (repo,
                // global, XDG, system, or `[include]` `core.hooksPath`), run full `git worktree add`
                // so `$1 = 0000...` and `$3 = 1` match native Git!
                let has_post_checkout_hook = may_have_post_checkout_hook(git_bin, &repo);
                let mut base_wt_args: Vec<OsString> = Vec::new();
                let mut created_br: Option<String> = None;
                let label = if opts.detach {
                    base_wt_args.push("--detach".into());
                    base_wt_args.push(wt_path.as_os_str().to_os_string());
                    base_wt_args.push(base_oid.clone().into());
                    "<detached>".to_string()
                } else {
                    let br = format!("ztree/{name}");
                    let br_exists =
                        crate::git_ops::try_branch_exists_fast(&repo.common_git_dir, &br)
                            .unwrap_or_else(|| {
                                crate::git_ops::run_git_ro(
                                    git_bin,
                                    Some(&repo.worktree_root),
                                    [
                                        "show-ref",
                                        "--verify",
                                        "--quiet",
                                        &format!("refs/heads/{br}"),
                                    ],
                                )
                                .is_ok_and(|o| o.status.success())
                            });
                    if br_exists {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!(
                                "branch '{br}' already exists; choose a different sandbox name, pass --detach, or delete '{br}' first"
                            ),
                        ));
                    }
                    base_wt_args.push("-b".into());
                    base_wt_args.push(br.clone().into());
                    base_wt_args.push(wt_path.as_os_str().to_os_string());
                    base_wt_args.push(base_oid.clone().into());
                    created_br = Some(br.clone());
                    br
                };

                let (add_out, no_checkout_ok) = if has_post_checkout_hook {
                    let mut fb_args: Vec<OsString> = vec!["worktree".into(), "add".into()];
                    fb_args.extend(base_wt_args);
                    match run_git_rw(git_bin, Some(&repo.worktree_root), &fb_args) {
                        Ok(o) => (o, false),
                        Err(e) => {
                            rollback_created_by_us(&wt_path, None, created_br.as_deref(), false);
                            return Err(e);
                        }
                    }
                } else {
                    let mut fast_wt_args: Vec<OsString> =
                        vec!["worktree".into(), "add".into(), "--no-checkout".into()];
                    fast_wt_args.extend(base_wt_args.iter().cloned());
                    match run_git_rw(git_bin, Some(&repo.worktree_root), &fast_wt_args) {
                        Ok(o) if o.status.success() => (o, true),
                        _ if wt_path.symlink_metadata().is_err() => {
                            let mut fb_args: Vec<OsString> = vec!["worktree".into(), "add".into()];
                            fb_args.extend(base_wt_args);
                            match run_git_rw(git_bin, Some(&repo.worktree_root), &fb_args) {
                                Ok(o) => (o, false),
                                Err(e) => {
                                    rollback_created_by_us(
                                        &wt_path,
                                        None,
                                        created_br.as_deref(),
                                        false,
                                    );
                                    return Err(e);
                                }
                            }
                        }
                        Ok(o) => (o, false),
                        Err(e) => {
                            rollback_created_by_us(&wt_path, None, created_br.as_deref(), false);
                            return Err(e);
                        }
                    }
                };
                if !add_out.status.success() {
                    rollback_created_by_us(&wt_path, None, created_br.as_deref(), false);
                    return Err(io::Error::other(format!(
                        "git worktree add failed: {}",
                        String::from_utf8_lossy(&add_out.stderr).trim()
                    )));
                }

                let canon_wt =
                    crate::sys::canonicalize_portable(&wt_path).unwrap_or_else(|_| wt_path.clone());
                let (s_dev, s_ino) = match path_dev_ino(&canon_wt) {
                    Ok(pair) => pair,
                    Err(e) => {
                        rollback_created_by_us(&canon_wt, None, created_br.as_deref(), false);
                        return Err(e);
                    }
                };

                // Reserve the signed lease INSIDE `with_repo_git_mutation_lock` immediately!
                let provisional = LeaseRecord {
                    workspace_id: workspace_id.clone(),
                    repo_id: repo_id.clone(),
                    name: name.clone(),
                    worktree_path: canon_wt.clone(),
                    repo_common_dir: repo.common_git_dir.clone(),
                    donor_worktree: repo.worktree_root.clone(),
                    branch: label.clone(),
                    base_oid: base_oid.clone(),
                    sandbox_dev: s_dev,
                    sandbox_ino: s_ino,
                    owner_pid,
                    boot_id_hash,
                    proc_start_ticks,
                    agent_session_id: detect_agent_session_id(),
                    created_at: now_epoch_secs(),
                    ttl_secs: opts.ttl_secs,
                    cow_strategy: "provisioning".to_string(),
                    cow_files: 0,
                    cow_logical_bytes: 0,
                };
                if let Err(e) = crate::lease::save_lease_provisional(&provisional) {
                    rollback_created_by_us(
                        &canon_wt,
                        Some((s_dev, s_ino)),
                        created_br.as_deref(),
                        false,
                    );
                    return Err(e);
                }
                Ok((canon_wt, s_dev, s_ino, label, created_br, no_checkout_ok))
            })?;

        if used_no_checkout {
            let co_out = match run_git_rw(
                git_bin,
                Some(&canon_wt),
                ["-c", "submodule.recurse=false", "checkout", "-f", "-q", "HEAD"],
            ) {
                Ok(o) => o,
                Err(e) => {
                    rollback_created_by_us(
                        &canon_wt,
                        Some((sandbox_dev, sandbox_ino)),
                        created_branch.as_deref(),
                        true,
                    );
                    return Err(e);
                }
            };
            if !co_out.status.success() {
                rollback_created_by_us(
                    &canon_wt,
                    Some((sandbox_dev, sandbox_ino)),
                    created_branch.as_deref(),
                    true,
                );
                return Err(io::Error::other(format!(
                    "git checkout failed in new sandbox: {}",
                    String::from_utf8_lossy(&co_out.stderr).trim()
                )));
            }
        }

        let cow = if opts.no_cow {
            CowCloneSummary { strategy: "disabled".to_string(), ..Default::default() }
        } else {
            let tracked_top = tracked_top_level_dirs(git_bin, &repo.worktree_root);
            match clone_ignored_environments(git_bin, &repo.worktree_root, &canon_wt, &tracked_top)
            {
                Ok(c) => c,
                Err(e) => {
                    rollback_created_by_us(
                        &canon_wt,
                        Some((sandbox_dev, sandbox_ino)),
                        created_branch.as_deref(),
                        true,
                    );
                    return Err(e);
                }
            }
        };

        let lease = LeaseRecord {
            workspace_id: workspace_id.clone(),
            repo_id,
            name: name.clone(),
            worktree_path: canon_wt.clone(),
            repo_common_dir: repo.common_git_dir.clone(),
            donor_worktree: repo.worktree_root.clone(),
            branch: branch_label,
            base_oid: base_oid.clone(),
            sandbox_dev,
            sandbox_ino,
            owner_pid,
            boot_id_hash,
            proc_start_ticks,
            agent_session_id: detect_agent_session_id(),
            created_at: now_epoch_secs(),
            ttl_secs: opts.ttl_secs,
            cow_strategy: cow.strategy.clone(),
            cow_files: cow.files_cloned,
            cow_logical_bytes: cow.logical_bytes,
        };
        if let Err(e) = save_lease(&lease) {
            rollback_created_by_us(
                &canon_wt,
                Some((sandbox_dev, sandbox_ino)),
                created_branch.as_deref(),
                true,
            );
            return Err(e);
        }

        if !opts.no_warm {
            let _ = spawn_detached_companion_warm(&canon_wt);
        }

        let is_zero_copy = matches!(
            cow.strategy.as_str(),
            "ficlone-cow" | "apfs-clonefile" | "ntfs-hardlink" | "refs-block-clone"
        );
        if is_zero_copy {
            add_metric(CNT_COW_FILES, cow.files_cloned);
            add_metric(CNT_COW_BYTES_SAVED, cow.logical_bytes);
        }

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(CreatedSandbox { lease, cow, elapsed_ms })
    })
}

pub fn cmd_new(git_bin: &Path, opts: NewSandboxOpts) -> i32 {
    match create_sandbox(git_bin, &opts) {
        Ok(created) => {
            add_metric(CNT_SANDBOX_NEW, 1);
            if opts.json {
                let dirs_j: Vec<String> = created
                    .cow
                    .cloned_dirs
                    .iter()
                    .map(|d| format!("\"{}\"", json_escape(d)))
                    .collect();
                println!(
                    "{{\"name\":\"{}\",\"workspace_id\":\"{}\",\"path\":\"{}\",\"branch\":\"{}\",\
                     \"base_oid\":\"{}\",\"owner_pid\":{},\"cow_strategy\":\"{}\",\
                     \"cow_dirs\":[{}],\"cow_files\":{},\"cow_logical_bytes\":{},\
                     \"elapsed_ms\":{:.2}}}",
                    json_escape(&created.lease.name),
                    json_escape(&created.lease.workspace_id),
                    json_escape(&created.lease.worktree_path.to_string_lossy()),
                    json_escape(&created.lease.branch),
                    json_escape(&created.lease.base_oid),
                    created.lease.owner_pid,
                    json_escape(&created.cow.strategy),
                    dirs_j.join(","),
                    created.cow.files_cloned,
                    created.cow.logical_bytes,
                    created.elapsed_ms
                );
            } else {
                let cow_note = if created.cow.cloned_dirs.is_empty() {
                    "clean git checkout".to_string()
                } else if matches!(
                    created.cow.strategy.as_str(),
                    "ficlone-cow" | "apfs-clonefile" | "ntfs-hardlink" | "refs-block-clone"
                ) {
                    format!(
                        "CoW {} [{}]: {} files, {} logical (~0 B exclusive)",
                        created.cow.strategy,
                        created.cow.cloned_dirs.join(", "),
                        created.cow.files_cloned,
                        format_bytes(created.cow.logical_bytes)
                    )
                } else {
                    format!(
                        "env {} [{}]: {} files, {} copied",
                        created.cow.strategy,
                        created.cow.cloned_dirs.join(", "),
                        created.cow.files_cloned,
                        format_bytes(created.cow.logical_bytes)
                    )
                };
                eprintln!(
                    "ztree ready in {:.1} ms -> {} (branch {}, base {}, {})",
                    created.elapsed_ms,
                    created.lease.worktree_path.display(),
                    created.lease.branch,
                    &created.lease.base_oid[..created.lease.base_oid.len().min(10)],
                    cow_note
                );
                write_raw_path_line(&created.lease.worktree_path);
            }
            0
        }
        Err(e) => {
            eprintln!("ztree new: {e}");
            1
        }
    }
}

pub struct RunSandboxOpts {
    pub new_opts: NewSandboxOpts,
    pub remove_after: bool,
    pub command: Vec<OsString>,
}

pub fn cmd_run(git_bin: &Path, mut opts: RunSandboxOpts) -> i32 {
    if opts.command.is_empty() {
        eprintln!("ztree run: missing command after `--` (usage: `ztree run [opts] -- <cmd...>`)");
        return 2;
    }
    // Own the lease under `ztree run`'s own supervisor PID while child executes!
    // When `--rm` is active, disable background companion warming (`zrg`/`zgit`/`zmap`) so
    // detached background indexers never hold open FDs inside the ephemeral sandbox at teardown.
    if opts.remove_after {
        opts.new_opts.no_warm = true;
    }
    opts.new_opts.owner_pid = Some(std::process::id());
    let created = match create_sandbox(git_bin, &opts.new_opts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ztree run: failed to provision sandbox: {e}");
            return 1;
        }
    };
    add_metric(CNT_SANDBOX_RUN, 1);

    let wt = &created.lease.worktree_path;
    let mut cmd = Command::new(&opts.command[0]);
    cmd.args(&opts.command[1..])
        .current_dir(wt)
        .env("ZTREE_SANDBOX", "1")
        .env("ZTREE_WORKSPACE", &created.lease.name)
        .env("ZTREE_ROOT", wt);
    // Scrub ambient parent Git hook/repo variables so child `git` invocations inside the sandbox
    // NEVER operate on the caller's outer `.git` directory!
    for gvar in crate::git_ops::SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(gvar);
    }

    // Prepend cloned `.venv/{bin,Scripts}`, `venv/{bin,Scripts}`, and `node_modules/.bin` to PATH!
    let mut extra_bins = Vec::new();
    'venv_probe: for vdir in [".venv", "venv"] {
        for bsub in ["bin", "Scripts"] {
            let cand = wt.join(vdir).join(bsub);
            if cand.is_dir() {
                cmd.env("VIRTUAL_ENV", wt.join(vdir));
                extra_bins.push(cand);
                break 'venv_probe;
            }
        }
    }
    let nm_bin = wt.join("node_modules/.bin");
    if nm_bin.is_dir() {
        extra_bins.push(nm_bin);
    }
    if !extra_bins.is_empty() {
        if let Some(old_path) = env::var_os("PATH") {
            extra_bins.extend(env::split_paths(&old_path));
        }
        if let Ok(joined) = env::join_paths(extra_bins) {
            cmd.env("PATH", joined);
        }
    }

    if opts.new_opts.json {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let status_code = |st: std::process::ExitStatus| -> i32 {
        if let Some(c) = st.code() {
            return c;
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(sig) = st.signal() {
                return 128 + sig;
            }
        }
        1
    };

    let run_res = if opts.new_opts.json {
        // Bound captured stdout/stderr at 16 MiB per stream while draining excess to `io::sink()`
        // so runaway child output neither OOMs `ztree` nor triggers `SIGPIPE` in the child!
        const STREAM_CAP: u64 = 16 * 1024 * 1024;
        cmd.spawn().and_then(|mut child| {
            let mut out_pipe = child.stdout.take();
            let mut err_pipe = child.stderr.take();
            std::thread::scope(|s| {
                let out_h = s.spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(mut r) = out_pipe.take() {
                        use std::io::Read;
                        let _ = (&mut r).take(STREAM_CAP).read_to_end(&mut buf);
                        let _ = io::copy(&mut r, &mut io::sink());
                    }
                    buf
                });
                let err_h = s.spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(mut r) = err_pipe.take() {
                        use std::io::Read;
                        let _ = (&mut r).take(STREAM_CAP).read_to_end(&mut buf);
                        let _ = io::copy(&mut r, &mut io::sink());
                    }
                    buf
                });
                let st = child.wait()?;
                let ob = out_h.join().unwrap_or_default();
                let eb = err_h.join().unwrap_or_default();
                Ok((status_code(st), ob, eb))
            })
        })
    } else {
        cmd.status().map(|s| (status_code(s), Vec::new(), Vec::new()))
    };

    // Mark lease owner exited (0) now that the supervised child has finished so `--rm` or subsequent
    // `ztree close` / `ztree compact` sees it as quiescent immediately.
    let mut finished_lease = created.lease.clone();
    finished_lease.owner_pid = 0;
    finished_lease.proc_start_ticks = 0;
    let _ = crate::git_ops::with_workspace_mutation_lock(&finished_lease.workspace_id, || {
        save_lease(&finished_lease)
    });

    let (exit_code, out_b, err_b) = match run_res {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ztree run: failed to execute {:?}: {e}", opts.command[0]);
            (127, Vec::new(), Vec::new())
        }
    };

    let mut attic_id_opt = None;
    let mut removed_ok = false;
    if opts.remove_after {
        match close_one_sandbox(git_bin, &finished_lease, false, true, false) {
            Ok(res) => {
                removed_ok = true;
                attic_id_opt = res.attic_id;
            }
            Err(e) => {
                eprintln!(
                    "ztree run: keeping sandbox '{}' intact because close refused: {e}",
                    finished_lease.name
                );
            }
        }
    }

    if opts.new_opts.json {
        let attic_j = attic_id_opt
            .as_deref()
            .map_or_else(|| "null".to_string(), |id| format!("\"{}\"", json_escape(id)));
        println!(
            "{{\"name\":\"{}\",\"path\":\"{}\",\"exit_code\":{},\"removed\":{},\"attic_id\":{},\
             \"provision_ms\":{:.2},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
            json_escape(&finished_lease.name),
            json_escape(&finished_lease.worktree_path.to_string_lossy()),
            exit_code,
            removed_ok,
            attic_j,
            created.elapsed_ms,
            json_escape(&String::from_utf8_lossy(&out_b)),
            json_escape(&String::from_utf8_lossy(&err_b)),
        );
    }
    exit_code
}

#[derive(Clone, Debug)]
pub struct FleetRow {
    pub name: String,
    pub path: PathBuf,
    pub branch: String,
    pub state: &'static str,
    pub managed: bool,
    pub owner_pid: u32,
    pub open_refs: u32,
    pub dirty_count: usize,
    pub ahead_count: usize,
    pub extents: ExtentUsage,
}

pub fn cmd_list_or_status(
    git_bin: &Path,
    filter_name: Option<&str>,
    repo_dir: Option<&Path>,
    all_repos: bool,
    with_extents: bool,
    json: bool,
) -> i32 {
    let all_leases = load_all_leases();
    let repo_ctx_opt = if all_repos && repo_dir.is_none() {
        None
    } else {
        match resolve_repo_context(git_bin, repo_dir) {
            Ok(r) => Some(r),
            Err(_) => {
                if let Some(explicit) = repo_dir {
                    eprintln!("ztree: '{}' is not a valid Git repository", explicit.display());
                    return 1;
                }
                None
            }
        }
    };
    let cached_wts = repo_ctx_opt
        .as_ref()
        .and_then(|r| list_git_worktrees(git_bin, &r.worktree_root).ok())
        .unwrap_or_default();

    let mut proc_roots: Vec<PathBuf> = all_leases
        .iter()
        .filter(|l| filter_name.is_none_or(|want| l.name == want))
        .map(|l| l.worktree_path.clone())
        .collect();
    if with_extents {
        for wt in &cached_wts {
            if !wt.is_bare
                && filter_name.is_none_or(|want| {
                    wt.path.file_name().is_some_and(|n| n.to_string_lossy() == want)
                })
            {
                proc_roots.push(wt.path.clone());
            }
        }
    }
    let proc_refs = if proc_roots.is_empty() {
        ProcRefSnapshot::empty()
    } else {
        ProcRefSnapshot::capture_for_roots(&proc_roots)
    };
    let mut rows = Vec::new();

    if repo_ctx_opt.is_none() {
        for lease in &all_leases {
            if let Some(want) = filter_name
                && lease.name != want
            {
                continue;
            }
            rows.push(build_row_from_lease(git_bin, lease, &proc_refs, with_extents));
        }
        if let Some(want) = filter_name
            && rows.is_empty()
            && !all_repos
        {
            eprintln!("ztree status: unknown sandbox '{want}'");
            return 1;
        }
        if all_repos && repo_dir.is_none() {
            // Fall through to common `filter_name` / `render_fleet_rows` footer below.
        } else {
            return render_fleet_rows(&rows, with_extents, json);
        }
    } else if let Some(repo) = repo_ctx_opt {
        let repo_id_here = compute_repo_id(&repo.common_git_dir);
        let mut seen_lease_ids = std::collections::HashSet::new();
        // Pre-index leases by path in O(N) (`0` quadratic `realpath` syscalls across 500+ lanes!).
        let mut lease_by_path: std::collections::HashMap<PathBuf, &LeaseRecord> =
            std::collections::HashMap::with_capacity(all_leases.len() * 2);
        let mut canon_leases_indexed = false;
        for l in &all_leases {
            lease_by_path.entry(l.worktree_path.clone()).or_insert(l);
        }
        for wt in cached_wts {
            if wt.is_bare {
                continue;
            }
            let mut lease_opt = lease_by_path.get(&wt.path).copied();
            let mut lazy_canon: Option<PathBuf> = None;
            if lease_opt.is_none() {
                let cp =
                    crate::sys::canonicalize_portable(&wt.path).unwrap_or_else(|_| wt.path.clone());
                lease_opt = lease_by_path.get(&cp).copied();
                if lease_opt.is_none() && !canon_leases_indexed {
                    canon_leases_indexed = true;
                    for l in &all_leases {
                        if let Ok(cl) = crate::sys::canonicalize_portable(&l.worktree_path) {
                            lease_by_path.entry(cl).or_insert(l);
                        }
                    }
                    lease_opt = lease_by_path.get(&cp).copied();
                }
                lazy_canon = Some(cp);
            }
            let name = lease_opt.map(|l| l.name.clone()).unwrap_or_else(|| {
                wt.path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "main".to_string())
            });
            if let Some(want) = filter_name
                && name != want
            {
                continue;
            }
            if let Some(lease) = lease_opt {
                seen_lease_ids.insert(lease.workspace_id.clone());
                rows.push(build_row_from_lease(git_bin, lease, &proc_refs, with_extents));
            } else {
                let canon_p = lazy_canon.unwrap_or_else(|| {
                    crate::sys::canonicalize_portable(&wt.path).unwrap_or_else(|_| wt.path.clone())
                });
                let open_refs = proc_refs.count_refs_under(&canon_p);
                let (dirty_count, st_lbl) = if check_cached_clean_worktree(&canon_p) {
                    (0, "external-clean")
                } else {
                    let pre_stamp = crate::git_ops::fast_worktree_mtime_stamp(&canon_p);
                    if let Ok(rep) =
                        inspect_worktree_dirty_and_unmerged(git_bin, &canon_p, None, None, None)
                    {
                        let dc = rep.staged_count + rep.unstaged_count + rep.untracked_count;
                        if dc == 0 {
                            if !rep.has_git_state_or_stash
                                && let Some(ref st) = pre_stamp
                            {
                                record_cached_clean_worktree_if_unchanged(&canon_p, st);
                            }
                            (0, "external-clean")
                        } else {
                            (dc, "external-dirty")
                        }
                    } else {
                        (0, "external")
                    }
                };
                let extents = if with_extents {
                    inspect_tree_extents(&canon_p)
                } else {
                    ExtentUsage::default()
                };
                rows.push(FleetRow {
                    name,
                    path: canon_p,
                    branch: wt.branch,
                    state: st_lbl,
                    managed: false,
                    owner_pid: 0,
                    open_refs,
                    dirty_count,
                    ahead_count: 0,
                    extents,
                });
            }
        }
        // Also surface any managed leases for this repository whose directory was externally deleted ("orphaned").
        for lease in &all_leases {
            if lease.repo_id != repo_id_here || seen_lease_ids.contains(&lease.workspace_id) {
                continue;
            }
            if let Some(want) = filter_name
                && lease.name != want
            {
                continue;
            }
            if !lease.worktree_path.exists() {
                rows.push(build_row_from_lease(git_bin, lease, &proc_refs, with_extents));
            }
        }
    }

    if let Some(want) = filter_name
        && rows.is_empty()
    {
        eprintln!("ztree status: unknown sandbox '{want}'");
        return 1;
    }

    render_fleet_rows(&rows, with_extents, json)
}

fn build_row_from_lease(
    git_bin: &Path,
    lease: &LeaseRecord,
    proc_refs: &ProcRefSnapshot,
    with_extents: bool,
) -> FleetRow {
    if !lease.worktree_path.exists() {
        return FleetRow {
            name: lease.name.clone(),
            path: lease.worktree_path.clone(),
            branch: lease.branch.clone(),
            state: "orphaned",
            managed: true,
            owner_pid: lease.owner_pid,
            open_refs: 0,
            dirty_count: 0,
            ahead_count: 0,
            extents: ExtentUsage::default(),
        };
    }
    let owner_alive = is_lease_owner_alive(lease);
    let open_refs = proc_refs.count_refs_under(&lease.worktree_path);
    let (dirty_count, ahead_count, inspect_failed) =
        if check_cached_clean_worktree(&lease.worktree_path) {
            (0, 0, false)
        } else {
            let pre_stamp = crate::git_ops::fast_worktree_mtime_stamp(&lease.worktree_path);
            if let Ok(rep) = inspect_worktree_dirty_and_unmerged(
                git_bin,
                &lease.worktree_path,
                Some(&lease.repo_common_dir),
                Some(&lease.branch),
                Some(&lease.base_oid),
            ) {
                let dc = rep.staged_count + rep.unstaged_count + rep.untracked_count;
                if dc == 0
                    && rep.commits_ahead_of_base == 0
                    && !rep.has_git_state_or_stash
                    && let Some(ref st) = pre_stamp
                {
                    crate::git_ops::record_cached_clean_worktree_if_unchanged(
                        &lease.worktree_path,
                        st,
                    );
                }
                (dc, rep.commits_ahead_of_base, false)
            } else {
                (0, 0, true)
            }
        };

    let expired = lease.is_ttl_expired(now_epoch_secs());
    let state = if owner_alive {
        "active"
    } else if open_refs > 0 {
        "busy"
    } else if inspect_failed {
        "error"
    } else if expired {
        "orphaned"
    } else if dirty_count > 0 {
        "idle-dirty"
    } else {
        "idle-clean"
    };

    let extents = if with_extents {
        inspect_tree_extents(&lease.worktree_path)
    } else {
        let is_zero_copy = matches!(
            lease.cow_strategy.as_str(),
            "ficlone-cow" | "apfs-clonefile" | "ntfs-hardlink" | "refs-block-clone"
        );
        ExtentUsage {
            file_count: lease.cow_files,
            logical_bytes: lease.cow_logical_bytes,
            shared_cow_bytes: if is_zero_copy { lease.cow_logical_bytes } else { 0 },
            exclusive_bytes: if is_zero_copy { 0 } else { lease.cow_logical_bytes },
            kernel_fiemap_verified: false,
        }
    };

    FleetRow {
        name: lease.name.clone(),
        path: lease.worktree_path.clone(),
        branch: lease.branch.clone(),
        state,
        managed: true,
        owner_pid: lease.owner_pid,
        open_refs,
        dirty_count,
        ahead_count,
        extents,
    }
}

fn render_fleet_rows(rows: &[FleetRow], with_extents: bool, json: bool) -> i32 {
    if json {
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            let excl_j = if with_extents {
                r.extents.exclusive_bytes.to_string()
            } else {
                "null".to_string()
            };
            items.push(format!(
                "{{\"name\":\"{}\",\"path\":\"{}\",\"branch\":\"{}\",\"state\":\"{}\",\
                 \"managed\":{},\"owner_pid\":{},\"open_refs\":{},\"dirty_files\":{},\
                 \"commits_ahead\":{},\"logical_bytes\":{},\"shared_cow_bytes\":{},\
                 \"exclusive_bytes\":{excl_j},\"fiemap_verified\":{}}}",
                json_escape(&r.name),
                json_escape(&r.path.to_string_lossy()),
                json_escape(&r.branch),
                r.state,
                r.managed,
                r.owner_pid,
                r.open_refs,
                r.dirty_count,
                r.ahead_count,
                r.extents.logical_bytes,
                r.extents.shared_cow_bytes,
                r.extents.kernel_fiemap_verified
            ));
        }
        println!("{{\"count\":{},\"worktrees\":[{}]}}", rows.len(), items.join(","));
        return 0;
    }

    if rows.is_empty() {
        println!("ztree: no sandboxes registered");
        return 0;
    }
    println!(
        "{:<18} {:<14} {:<20} {:>6} {:>6} {:>12} {:>12}  Path",
        "Name", "State", "Branch", "Dirty", "Ahead", "CoW Shared", "Exclusive"
    );
    println!("{}", "-".repeat(108));
    for r in rows {
        let sh_col = if with_extents || r.managed {
            format_bytes(r.extents.shared_cow_bytes)
        } else {
            "-".to_string()
        };
        let ex_col =
            if with_extents { format_bytes(r.extents.exclusive_bytes) } else { "-".to_string() };
        println!(
            "{:<18} {:<14} {:<20} {:>6} {:>6} {:>12} {:>12}  {}",
            r.name,
            r.state,
            r.branch,
            r.dirty_count,
            r.ahead_count,
            sh_col,
            ex_col,
            r.path.display()
        );
    }
    0
}

pub fn resolve_named_lease(
    git_bin: &Path,
    name: &str,
    repo_dir: Option<&Path>,
) -> io::Result<LeaseRecord> {
    if let Some(explicit_repo) = repo_dir {
        let repo = resolve_repo_context(git_bin, Some(explicit_repo))?;
        let repo_id = compute_repo_id(&repo.common_git_dir);
        let ws_id = make_workspace_id(&repo_id, name);
        if let Some(fast) = crate::lease::load_lease(&ws_id)
            && fast.repo_id == repo_id
            && fast.name == name
        {
            return Ok(fast);
        }
        return load_all_leases()
            .into_iter()
            .find(|l| l.repo_id == repo_id && l.name == name)
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "no ztree-managed sandbox named '{name}' in repository {}",
                        repo.worktree_root.display()
                    ),
                )
            });
    }
    if let Ok(repo) = resolve_repo_context(git_bin, None) {
        let repo_id = compute_repo_id(&repo.common_git_dir);
        let ws_id = make_workspace_id(&repo_id, name);
        if let Some(fast) = crate::lease::load_lease(&ws_id)
            && fast.repo_id == repo_id
            && fast.name == name
        {
            return Ok(fast);
        }
        return load_all_leases()
            .into_iter()
            .find(|l| l.repo_id == repo_id && l.name == name)
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "no ztree-managed sandbox named '{name}' in current repository {}",
                        repo.worktree_root.display()
                    ),
                )
            });
    }
    let matches: Vec<LeaseRecord> =
        load_all_leases().into_iter().filter(|l| l.name == name).collect();
    match matches.len() {
        1 => Ok(matches.into_iter().next().unwrap()),
        0 => Err(io::Error::new(
            ErrorKind::NotFound,
            format!("no ztree-managed sandbox named '{name}'"),
        )),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("multiple sandboxes named '{name}' across repos; pass `--in <repo>`"),
        )),
    }
}

pub fn cmd_path(git_bin: &Path, name: &str, repo_dir: Option<&Path>) -> i32 {
    match resolve_named_lease(git_bin, name, repo_dir) {
        Ok(lease) => {
            write_raw_path_line(&lease.worktree_path);
            0
        }
        Err(e) => {
            eprintln!("ztree path: {e}");
            1
        }
    }
}

pub fn cmd_diff(
    git_bin: &Path,
    name: &str,
    repo_dir: Option<&Path>,
    check_disjoint_flag: bool,
    peer_names: &[String],
    json: bool,
) -> i32 {
    if check_disjoint_flag && peer_names.is_empty() {
        eprintln!("ztree diff: --check-disjoint requires at least one peer sandbox name");
        return 2;
    }
    let lease = match resolve_named_lease(git_bin, name, repo_dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ztree diff: {e}");
            return 1;
        }
    };
    let donor_head =
        crate::git_ops::run_git_ro(git_bin, Some(&lease.donor_worktree), ["rev-parse", "HEAD"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

    let mut receipt = match compute_diff_receipt(
        git_bin,
        &lease.name,
        &lease.worktree_path,
        &lease.branch,
        &lease.base_oid,
        donor_head.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ztree diff: {e}");
            return 1;
        }
    };

    for peer in peer_names {
        let pl = match resolve_peer_lease_for_repo(git_bin, &lease, peer, repo_dir) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("ztree diff: peer '{peer}': {e}");
                return 1;
            }
        };
        if pl.repo_id != lease.repo_id {
            eprintln!(
                "ztree diff: peer '{peer}' belongs to a different repository ({})",
                pl.donor_worktree.display()
            );
            return 1;
        }
        if pl.workspace_id == lease.workspace_id {
            continue;
        }
        let pr = match compute_diff_receipt(
            git_bin,
            &pl.name,
            &pl.worktree_path,
            &pl.branch,
            &pl.base_oid,
            None,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ztree diff: peer '{peer}': {e}");
                return 1;
            }
        };
        let overlap: Vec<String> =
            receipt.touched_union.intersection(&pr.touched_union).cloned().collect();
        if !overlap.is_empty() {
            receipt.disjoint_ok = false;
            receipt.overlapping_peers.push((peer.clone(), overlap));
        }
    }

    if json {
        println!("{}", receipt.to_json());
    } else {
        println!(
            "ztree diff receipt for '{}'\n  worktree       : {}\n  branch         : {} ({} commit(s) ahead of {})\n  tracked edits  : {} file(s)\n  untracked new  : {} file(s)\n  merge dry-run  : {}\n  disjoint scope : {}",
            receipt.workspace,
            receipt.worktree_path.display(),
            receipt.branch,
            receipt.commits_ahead,
            &receipt.base_head[..receipt.base_head.len().min(10)],
            receipt.modified_tracked.len(),
            receipt.untracked_source_files.len(),
            if receipt.conflict_free_with_target {
                "CLEAN (0 conflicts)"
            } else {
                "CONFLICT DETECTED"
            },
            if receipt.disjoint_ok { "DISJOINT OK" } else { "OVERLAP DETECTED" }
        );
        for f in &receipt.modified_tracked {
            println!("    M {f}");
        }
        for u in &receipt.untracked_source_files {
            println!("    ? {u}");
        }
    }
    if receipt.disjoint_ok { 0 } else { 1 }
}

pub struct HarvestOpts {
    pub name: String,
    pub repo_dir: Option<PathBuf>,
    pub into_target: Option<PathBuf>,
    pub strategy: HarvestStrategy,
    pub bundle_out: Option<PathBuf>,
    pub check_disjoint_flag: bool,
    pub peer_names: Vec<String>,
    pub close_after: bool,
    pub json: bool,
}

fn resolve_peer_lease_for_repo(
    git_bin: &Path,
    primary: &LeaseRecord,
    peer_name: &str,
    explicit_repo: Option<&Path>,
) -> io::Result<LeaseRecord> {
    if let Some(exp) = explicit_repo {
        return resolve_named_lease(git_bin, peer_name, Some(exp));
    }
    let direct_id = make_workspace_id(&primary.repo_id, peer_name);
    if let Some(l) = crate::lease::load_lease(&direct_id) {
        return Ok(l);
    }
    if let Some(l) =
        load_all_leases().into_iter().find(|l| l.repo_id == primary.repo_id && l.name == peer_name)
    {
        return Ok(l);
    }
    Err(io::Error::new(
        ErrorKind::NotFound,
        format!("no managed sandbox named '{peer_name}' in this repository"),
    ))
}

pub fn cmd_harvest(git_bin: &Path, opts: HarvestOpts) -> i32 {
    if opts.check_disjoint_flag && opts.peer_names.is_empty() {
        eprintln!("ztree harvest: --check-disjoint requires at least one peer sandbox name");
        return 2;
    }
    let initial_lease = match resolve_named_lease(git_bin, &opts.name, opts.repo_dir.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ztree harvest: {e}");
            return 1;
        }
    };

    let pre_raw_target =
        opts.into_target.clone().unwrap_or_else(|| initial_lease.donor_worktree.clone());
    let pre_target_wt = if pre_raw_target.is_relative() {
        match env::current_dir() {
            Ok(cwd) => cwd.join(pre_raw_target),
            Err(e) => {
                eprintln!("ztree harvest: {e}");
                return 1;
            }
        }
    } else {
        pre_raw_target
    };
    // Normalize `--into <managed_sb>/subdir` up to its enclosing worktree root BEFORE checking
    // `target_is_primary_repo` or `find_lease_for_path` so subdirectory targets ALWAYS acquire
    // the target sandbox's `ws_lock`!
    let pre_target_root = resolve_repo_context(git_bin, Some(&pre_target_wt))
        .map(|ctx| ctx.worktree_root)
        .unwrap_or_else(|_| pre_target_wt.clone());
    let target_is_primary_repo = pre_target_root
        .join(".git")
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m));
    let target_managed_ws_id: Option<String> = if target_is_primary_repo {
        None
    } else {
        crate::lease::find_lease_for_path(&pre_target_root).map(|tl| tl.workspace_id)
    };

    // Hold ordered workspace lock(s) across BOTH source sandbox AND target sandbox (when the
    // target is itself a managed sandbox!) so neither sandbox can be closed/reaped mid-harvest,
    // with strict ascending shard ordering guaranteeing 0 deadlocks across concurrent swarms!
    let outcome = crate::git_ops::with_ordered_workspace_locks(
        &initial_lease.workspace_id,
        target_managed_ws_id.as_deref(),
        || {
            if let Some(ref tws) = target_managed_ws_id
                && crate::lease::load_lease(tws).is_none()
            {
                return Err(io::Error::new(
                    ErrorKind::NotFound,
                    format!("target sandbox {} was closed concurrently", pre_target_wt.display()),
                ));
            }
            let lease = match crate::lease::load_lease(&initial_lease.workspace_id) {
                Some(cur)
                    if cur.created_at == initial_lease.created_at
                        && cur.sandbox_ino == initial_lease.sandbox_ino
                        && cur.worktree_path == initial_lease.worktree_path =>
                {
                    cur
                }
                Some(_) => {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "sandbox '{}' lease was replaced concurrently; refusing stale harvest",
                            initial_lease.name
                        ),
                    ));
                }
                None => {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        format!("sandbox '{}' was closed concurrently", initial_lease.name),
                    ));
                }
            };
            if !lease.worktree_path.exists() {
                return Err(io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "sandbox '{}' path {} no longer exists",
                        lease.name,
                        lease.worktree_path.display()
                    ),
                ));
            }

            let raw_target =
                opts.into_target.clone().unwrap_or_else(|| lease.donor_worktree.clone());
            let target_wt = if raw_target.is_relative() {
                env::current_dir()?.join(raw_target)
            } else {
                raw_target
            };
            let target_ctx = resolve_repo_context(git_bin, Some(&target_wt))?;
            let target_wt = target_ctx.worktree_root;
            let target_head_str = target_ctx.head_oid;
            let canon_src = crate::sys::canonicalize_portable(&lease.worktree_path)
                .unwrap_or_else(|_| lease.worktree_path.clone());
            let canon_dst =
                crate::sys::canonicalize_portable(&target_wt).unwrap_or_else(|_| target_wt.clone());
            if canon_src == canon_dst
                || (path_dev_ino(&canon_src).ok().filter(|&(d, i)| d != 0 || i != 0).is_some()
                    && path_dev_ino(&canon_src).ok() == path_dev_ino(&canon_dst).ok())
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to harvest sandbox '{}' into itself ({})",
                        lease.name,
                        target_wt.display()
                    ),
                ));
            }

            let mut receipt = compute_diff_receipt(
                git_bin,
                &lease.name,
                &lease.worktree_path,
                &lease.branch,
                &lease.base_oid,
                Some(&target_head_str),
            )?;

            for peer in &opts.peer_names {
                let pl =
                    resolve_peer_lease_for_repo(git_bin, &lease, peer, opts.repo_dir.as_deref())
                        .map_err(|e| io::Error::new(e.kind(), format!("peer '{peer}': {e}")))?;
                if pl.repo_id != lease.repo_id {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "peer '{peer}' belongs to a different repository ({})",
                            pl.donor_worktree.display()
                        ),
                    ));
                }
                if pl.workspace_id == lease.workspace_id {
                    continue;
                }
                let pr = compute_diff_receipt(
                    git_bin,
                    &pl.name,
                    &pl.worktree_path,
                    &pl.branch,
                    &pl.base_oid,
                    None,
                )
                .map_err(|e| io::Error::new(e.kind(), format!("peer '{peer}': {e}")))?;
                let overlap: Vec<String> =
                    receipt.touched_union.intersection(&pr.touched_union).cloned().collect();
                if !overlap.is_empty() {
                    receipt.disjoint_ok = false;
                    receipt.overlapping_peers.push((peer.clone(), overlap));
                }
            }
            if !receipt.disjoint_ok {
                return Err(io::Error::other(format!(
                    "refusing harvest due to file-scope overlap: {:?}",
                    receipt.overlapping_peers
                )));
            }

            let new_target_head = crate::git_ops::harvest_into_worktree(
                git_bin,
                &receipt,
                &target_wt,
                opts.strategy,
                opts.bundle_out.as_deref(),
            )?;
            add_metric(CNT_HARVESTS, 1);

            let mut closed = false;
            let mut close_failed = false;
            if opts.close_after {
                match close_one_sandbox(git_bin, &lease, false, true, false) {
                    Ok(_) => closed = true,
                    Err(e) => {
                        eprintln!(
                            "ztree harvest: changes integrated into {}, but --close refused: {e}",
                            target_wt.display()
                        );
                        close_failed = true;
                    }
                }
            }
            Ok((lease, target_wt, new_target_head, receipt, closed, close_failed))
        },
    );

    let (lease, target_wt, new_target_head, receipt, closed, close_failed) = match outcome {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ztree harvest: {e}");
            return 1;
        }
    };

    if opts.json {
        println!(
            "{{\"harvested\":true,\"workspace\":\"{}\",\"into\":\"{}\",\"target_head\":\"{}\",\
             \"closed\":{},\"receipt\":{}}}",
            json_escape(&lease.name),
            json_escape(&target_wt.to_string_lossy()),
            json_escape(&new_target_head),
            closed,
            receipt.to_json()
        );
    } else {
        println!(
            "ztree harvested '{}' -> {} (HEAD now {})",
            lease.name,
            target_wt.display(),
            &new_target_head[..new_target_head.len().min(10)]
        );
    }
    if close_failed { 1 } else { 0 }
}

pub struct CloseResult {
    pub attic_id: Option<String>,
    pub would_snapshot_attic: bool,
    pub stats: ReclaimStats,
}

pub(crate) fn is_inside_workspaces_registry(p: &Path) -> bool {
    let Some(ws_root) = workspaces_dir() else { return false };
    let canon_ws = canonicalize_deepest_existing(&ws_root);
    let canon_p = canonicalize_deepest_existing(p);
    canon_p.starts_with(&canon_ws) && canon_p != canon_ws
}

/// Removes ONLY the specific `<repo_common_dir>/worktrees/<entry>` admin directory belonging to
/// `worktree_path` AFTER verifying its `gitdir` pointer matches `worktree_path/.git` and neither
/// `locked` nor `modules` exists inside it.
pub(crate) fn remove_single_worktree_admin_dir(
    repo_common_dir: &Path,
    worktree_path: &Path,
    captured_gitdir: Option<&Path>,
) {
    remove_single_worktree_admin_dir_opts(repo_common_dir, worktree_path, captured_gitdir, false);
}

pub(crate) fn remove_single_worktree_admin_dir_opts(
    repo_common_dir: &Path,
    worktree_path: &Path,
    captured_gitdir: Option<&Path>,
    allow_remove_modules: bool,
) {
    let wts_root = repo_common_dir.join("worktrees");
    let canon_wts = canonicalize_deepest_existing(&wts_root);
    let want_gitfile = canonicalize_deepest_existing(&worktree_path.join(".git"));

    let try_remove = |cand: &Path| {
        let cc = canonicalize_deepest_existing(cand);
        if cc.parent() != Some(canon_wts.as_path()) || !cc.is_dir() {
            return;
        }
        if cc.join("locked").symlink_metadata().is_ok()
            || (!allow_remove_modules && cc.join("modules").symlink_metadata().is_ok())
        {
            return;
        }
        let Some(gp) = crate::sys::read_git_pointer_path(&cc.join("gitdir"), None) else { return };
        let abs = if gp.is_absolute() { gp } else { cc.join(gp) };
        if canonicalize_deepest_existing(&abs) == want_gitfile {
            clear_readonly_recursive_best_effort(&cc, 0);
            let _ = fs::remove_dir_all(&cc);
        }
    };

    if let Some(gd) = captured_gitdir {
        try_remove(gd);
        return;
    }
    if let Ok(rd) = fs::read_dir(&wts_root) {
        for ent in rd.flatten() {
            let gd = ent.path();
            let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None) else {
                continue;
            };
            let abs = if gp.is_absolute() { gp } else { gd.join(gp) };
            if canonicalize_deepest_existing(&abs) == want_gitfile {
                try_remove(&gd);
                break;
            }
        }
    }
}

fn clear_readonly_recursive_best_effort(dir: &Path, depth: usize) {
    if depth > 64 {
        return;
    }
    #[cfg(unix)]
    if let Ok(m) = fs::symlink_metadata(dir)
        && m.file_type().is_dir()
    {
        use std::os::unix::fs::PermissionsExt;
        let cur = m.permissions().mode();
        if (cur & 0o700) != 0o700 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(cur | 0o700));
        }
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if crate::sys::is_symlink_or_reparse(&m) {
            continue;
        }
        if m.file_type().is_dir() {
            clear_readonly_recursive_best_effort(&p, depth + 1);
        } else {
            #[cfg(not(unix))]
            if m.permissions().readonly() {
                let mut perms = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&p, perms);
            }
        }
    }
}

fn is_depth2_registry_slot(p: &Path) -> bool {
    let Some(ws_root) = workspaces_dir() else { return false };
    let Ok(rel) = p.strip_prefix(&ws_root) else { return false };
    rel.components().count() == 2
        && p.symlink_metadata().is_ok_and(|m| !crate::sys::is_symlink_or_reparse(&m))
}

fn ensure_no_nested_worktrees(
    git_bin: &Path,
    lease: &LeaseRecord,
    preloaded_leases: Option<&[LeaseRecord]>,
) -> io::Result<()> {
    let self_c = canonicalize_deepest_existing(&lease.worktree_path);
    let self_parent = lease.worktree_path.parent();
    // Standard `<workspaces>/<repo_id>/<name>` slots structurally forbid custom `--path` or
    // `restore --into` overlap, so single-sandbox `close` needs zero `load_all_leases()` I/O!
    if !is_depth2_registry_slot(&lease.worktree_path) {
        let owned_leases;
        let peers: &[LeaseRecord] = match preloaded_leases {
            Some(slice) => slice,
            None => {
                owned_leases = load_all_leases();
                &owned_leases
            }
        };
        for other in peers {
            if other.workspace_id == lease.workspace_id
                || other.worktree_path.symlink_metadata().is_err()
            {
                continue;
            }
            if other.worktree_path != lease.worktree_path
                && other.worktree_path.parent() == self_parent
                && lease
                    .worktree_path
                    .symlink_metadata()
                    .is_ok_and(|m| !crate::sys::is_symlink_or_reparse(&m))
            {
                continue;
            }
            let oc = canonicalize_deepest_existing(&other.worktree_path);
            if oc != self_c && oc.starts_with(&self_c) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "sandbox '{}' contains nested sandbox '{}' ({}); close inner sandbox first",
                        lease.name,
                        other.name,
                        other.worktree_path.display()
                    ),
                ));
            }
        }
    }
    let wt_probe =
        if lease.worktree_path.exists() { &lease.worktree_path } else { &lease.donor_worktree };
    if let Ok(wt_paths) = crate::git_ops::list_git_worktree_paths(git_bin, wt_probe) {
        for wp in wt_paths {
            if wp != lease.worktree_path
                && wp.parent() == self_parent
                && wp.symlink_metadata().is_ok_and(|m| !crate::sys::is_symlink_or_reparse(&m))
            {
                continue;
            }
            let wc = canonicalize_deepest_existing(&wp);
            if wc != self_c && wc.starts_with(&self_c) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "sandbox '{}' contains nested Git worktree {}; remove inner worktree first",
                        lease.name,
                        wp.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Checks whether a sandbox whose path no longer exists on disk can be safely deregistered without
/// losing work on an unmounted external drive, locked worktree, or detached unmerged HEAD.
pub(crate) fn verify_missing_sandbox_safe_to_reap(
    git_bin: &Path,
    lease: &LeaseRecord,
    is_auto_gc: bool,
) -> io::Result<()> {
    if is_auto_gc {
        if !is_inside_workspaces_registry(&lease.worktree_path) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "missing sandbox lies outside ~/.cache/ztree/workspaces",
            ));
        }
        if !lease.is_ttl_expired(now_epoch_secs()) || is_lease_owner_alive(lease) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "missing sandbox lease has not expired or owner is still alive",
            ));
        }
    }
    // Require parent directory to exist so an unmounted external volume is never treated as deleted!
    if !lease.worktree_path.parent().is_some_and(|p| p.is_dir()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "parent directory of {} is missing (possible unmounted drive); keeping lease intact",
                lease.worktree_path.display()
            ),
        ));
    }
    // Check if the admin dir in `<repo_common_dir>/worktrees/*` is locked, has submodules, or has
    // an unmerged commit on HEAD that would become unreachable!
    let wts_root = lease.repo_common_dir.join("worktrees");
    let want_gitfile = canonicalize_deepest_existing(&lease.worktree_path.join(".git"));
    match fs::read_dir(&wts_root) {
        Ok(rd) => {
            for ent_res in rd {
                let ent = ent_res?;
                let gd = ent.path();
                let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None) else {
                    continue;
                };
                let abs = if gp.is_absolute() { gp } else { gd.join(gp) };
                if canonicalize_deepest_existing(&abs) != want_gitfile {
                    continue;
                }
                if let Some(marker) =
                    crate::git_ops::find_active_git_sequencer_marker(&gd).or_else(|| {
                        ["locked", "modules"]
                            .into_iter()
                            .find(|m| gd.join(m).symlink_metadata().is_ok())
                    })
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "worktree admin entry has active '{marker}' state or submodules; refusing reap"
                        ),
                    ));
                }
                if crate::git_ops::has_any_worktree_scoped_ref(git_bin, &lease.repo_common_dir, &gd)
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "worktree admin entry holds per-worktree refs (refs/worktree/*); refusing reap",
                    ));
                }

                // Resolve `HEAD` uniformly through `git --git-dir=<gd> rev-parse --verify -q HEAD`
                // so `reftable`, standard `files`, packed-refs, AND non-UTF8 branch names all work,
                // and fail closed whenever `HEAD` cannot be verified (except genuine unborn 0-commit repos).
                let head_ro = crate::git_ops::run_git_ro(
                    git_bin,
                    None,
                    [
                        OsString::from("--git-dir"),
                        gd.as_os_str().to_os_string(),
                        OsString::from("rev-parse"),
                        OsString::from("--verify"),
                        OsString::from("-q"),
                        OsString::from("HEAD"),
                    ],
                )
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty());

                let oid_opt = match head_ro {
                    Some(oid) => Some(oid),
                    None => {
                        let head_bytes_ok =
                            fs::read(gd.join("HEAD")).is_ok_and(|b| b.starts_with(b"ref:"));
                        let repo_unborn = head_bytes_ok
                            && crate::git_ops::run_git_ro(
                                git_bin,
                                None,
                                [
                                    OsString::from("--git-dir"),
                                    lease.repo_common_dir.as_os_str().to_os_string(),
                                    OsString::from("for-each-ref"),
                                    OsString::from("--count=1"),
                                    OsString::from("refs/heads/"),
                                ],
                            )
                            .is_ok_and(|o| o.status.success() && o.stdout.trim_ascii().is_empty());
                        if !repo_unborn {
                            return Err(io::Error::new(
                                ErrorKind::PermissionDenied,
                                format!(
                                    "missing sandbox '{}' HEAD could not be verified; keeping admin dir intact",
                                    lease.name
                                ),
                            ));
                        }
                        None
                    }
                };

                // Preserve `<gd>/index` if staged (`git add`) or unmerged (`UU`) entries exist that
                // have not been committed to `HEAD` yet!
                let idx_path = gd.join("index");
                match idx_path.symlink_metadata() {
                    Ok(_) => {
                        let index_dirty = if let Some(ref oid) = oid_opt {
                            crate::git_ops::run_git_ro(
                                git_bin,
                                None,
                                [
                                    OsString::from("--git-dir"),
                                    gd.as_os_str().to_os_string(),
                                    OsString::from("diff-index"),
                                    OsString::from("--quiet"),
                                    OsString::from("--cached"),
                                    OsString::from(oid),
                                ],
                            )
                            .map(|o| !o.status.success())
                            .unwrap_or(true)
                        } else {
                            crate::git_ops::run_git_ro(
                                git_bin,
                                None,
                                [
                                    OsString::from("--git-dir"),
                                    gd.as_os_str().to_os_string(),
                                    OsString::from("ls-files"),
                                    OsString::from("--stage"),
                                ],
                            )
                            .map(|o| !o.status.success() || !o.stdout.trim_ascii().is_empty())
                            .unwrap_or(true)
                        };
                        if index_dirty {
                            return Err(io::Error::new(
                                ErrorKind::PermissionDenied,
                                format!(
                                    "missing sandbox '{}' still has staged or unmerged index entries in {}; refusing reap",
                                    lease.name,
                                    idx_path.display()
                                ),
                            ));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }

                if let Some(oid) = oid_opt {
                    if !crate::git_ops::is_hex_oid(&oid) {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!(
                                "missing sandbox '{}' has malformed HEAD entry; keeping admin dir intact",
                                lease.name
                            ),
                        ));
                    }
                    let mut args = vec![
                        OsString::from("--git-dir"),
                        lease.repo_common_dir.as_os_str().to_os_string(),
                        OsString::from("rev-list"),
                        OsString::from("-n"),
                        OsString::from("1"),
                        OsString::from(&oid),
                        OsString::from("--not"),
                    ];
                    args.push("--exclude=ztree/*".into());
                    if lease.branch != "<detached>" && !lease.branch.is_empty() {
                        args.push(format!("--exclude={}", lease.branch).into());
                    }
                    args.extend([
                        OsString::from("--branches"),
                        OsString::from("--remotes"),
                        OsString::from("--tags"),
                    ]);
                    let unmerged = crate::git_ops::run_git_ro(git_bin, None, args)
                        .map(|o| !o.status.success() || !o.stdout.trim_ascii().is_empty())
                        .unwrap_or(true);
                    if unmerged {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!(
                                "missing sandbox '{}' still references unmerged commit {}; keeping admin dir & branch intact",
                                lease.name,
                                &oid[..oid.len().min(10)]
                            ),
                        ));
                    }
                }
                break;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

pub(crate) fn is_worktree_owned_by_common_dir(wt: &Path, common_git_dir: &Path) -> bool {
    let dot_git = wt.join(".git");
    let Ok(m) = fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if !m.file_type().is_file() || m.file_type().is_symlink() {
        return false;
    }
    let Some(p) = crate::sys::read_git_pointer_path(&dot_git, Some(b"gitdir:")) else {
        return false;
    };
    let abs_gd = if p.is_absolute() { p } else { wt.join(p) };
    let canon_gd = canonicalize_deepest_existing(&abs_gd);
    let canon_wts = canonicalize_deepest_existing(&common_git_dir.join("worktrees"));
    canon_gd != canon_wts && canon_gd.starts_with(&canon_wts)
}

fn has_verified_git_backlink(lease: &LeaseRecord) -> bool {
    let Some(gd) = crate::git_ops::resolve_worktree_gitdir_pub(&lease.worktree_path) else {
        return false;
    };
    let canon_common = crate::sys::canonicalize_portable(&lease.repo_common_dir)
        .unwrap_or_else(|_| lease.repo_common_dir.clone());
    let canon_gd = crate::sys::canonicalize_portable(&gd).unwrap_or(gd.clone());
    if !canon_gd.starts_with(&canon_common) {
        return false;
    }
    let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None) else {
        return false;
    };
    let abs_git = if gp.is_absolute() { gp } else { gd.join(gp) };
    let Some(parent) = abs_git.parent() else { return false };
    let canon_wt = crate::sys::canonicalize_portable(&lease.worktree_path)
        .unwrap_or_else(|_| lease.worktree_path.clone());
    crate::sys::canonicalize_portable(parent).map_or(parent == canon_wt, |cp| cp == canon_wt)
}

pub(crate) fn gather_sandbox_facts(
    git_bin: &Path,
    lease: &LeaseRecord,
    proc_refs: &ProcRefSnapshot,
    allow_heal: bool,
) -> io::Result<(SandboxFacts, crate::git_ops::WorktreeDirtyReport, Option<ConfinedSandbox>)> {
    let path_unprotected =
        is_safe_non_tmp_path(&lease.worktree_path) && !is_protected_path(&lease.worktree_path);
    let inside_reg = is_inside_workspaces_registry(&lease.worktree_path);
    let owner_alive = is_lease_owner_alive(lease);
    let open_refs = proc_refs.count_refs_under(&lease.worktree_path);
    let ttl_expired = lease.is_ttl_expired(now_epoch_secs());

    let cur_boot = crate::lease::current_boot_id_hash();
    let rebooted_with_backlink = lease.boot_id_hash != 0
        && cur_boot != 0
        && lease.boot_id_hash != cur_boot
        && has_verified_git_backlink(lease);

    let sb_opt = ConfinedSandbox::open_verified_for_lease(
        &lease.worktree_path,
        Some((lease.sandbox_dev, lease.sandbox_ino)),
        rebooted_with_backlink,
        allow_heal,
    )
    .ok();
    let root_matches = sb_opt.is_some();

    let dirty = if root_matches {
        inspect_worktree_dirty_and_unmerged(
            git_bin,
            &lease.worktree_path,
            Some(&lease.repo_common_dir),
            Some(&lease.branch),
            Some(&lease.base_oid),
        )?
    } else {
        crate::git_ops::WorktreeDirtyReport::default()
    };

    let facts = SandboxFacts {
        managed: true,
        inside_registry_root: inside_reg,
        root_identity_matches_lease: root_matches,
        path_unprotected,
        owner_alive,
        open_proc_refs: open_refs,
        has_dirty_tracked: dirty.unstaged_count > 0,
        has_staged: dirty.staged_count > 0,
        has_untracked: dirty.untracked_count > 0,
        has_unmerged_commits: dirty.has_unmerged_commits,
        has_git_state_or_stash: dirty.has_git_state_or_stash,
        ttl_expired,
    };
    Ok((facts, dirty, sb_opt))
}

pub(crate) fn is_ref_checked_out_in_any_worktree(
    git_bin: &Path,
    repo_common_dir: &Path,
    full_ref: &str,
) -> bool {
    if repo_common_dir.join("reftable").exists() {
        // In Git 2.45+ `reftable` repositories, `HEAD` files contain `ref: refs/heads/.invalid`
        // while `git --git-dir <common> worktree list --porcelain` emits `branch <full_ref>`.
        // Fail closed (`true`) if `worktree list` errors so we NEVER delete a live checked-out ref!
        let Ok(out) = crate::git_ops::run_git_ro(
            git_bin,
            None,
            [
                OsString::from("--git-dir"),
                repo_common_dir.as_os_str().to_os_string(),
                OsString::from("worktree"),
                OsString::from("list"),
                OsString::from("--porcelain"),
            ],
        ) else {
            return true;
        };
        if !out.status.success() {
            return true;
        }
        let want_line = format!("branch {full_ref}");
        return String::from_utf8_lossy(&out.stdout).lines().any(|l| l.trim() == want_line);
    }
    let matches_head = |head_file: &Path| -> bool {
        fs::read_to_string(head_file)
            .is_ok_and(|raw| raw.trim().strip_prefix("ref:").is_some_and(|r| r.trim() == full_ref))
    };
    if matches_head(&repo_common_dir.join("HEAD")) {
        return true;
    }
    if let Ok(rd) = fs::read_dir(repo_common_dir.join("worktrees")) {
        for ent in rd.flatten() {
            if matches_head(&ent.path().join("HEAD")) {
                return true;
            }
        }
    }
    false
}

pub fn close_one_sandbox(
    git_bin: &Path,
    lease_in: &LeaseRecord,
    is_auto_gc: bool,
    delete_branch: bool,
    dry_run: bool,
) -> io::Result<CloseResult> {
    close_one_sandbox_with_peers(git_bin, lease_in, is_auto_gc, delete_branch, dry_run, None)
}

pub(crate) fn close_one_sandbox_with_peers(
    git_bin: &Path,
    lease_in: &LeaseRecord,
    is_auto_gc: bool,
    delete_branch: bool,
    dry_run: bool,
    preloaded_peers: Option<&[LeaseRecord]>,
) -> io::Result<CloseResult> {
    crate::git_ops::with_workspace_mutation_lock(&lease_in.workspace_id, || {
        // Re-verify live lease identity INSIDE the per-workspace lock so concurrent `close` / `gc`
        // calls never race, double-snapshot Attic, or reap a freshly recreated sandbox!
        let live_lease;
        let lease: &LeaseRecord = match crate::lease::load_lease(&lease_in.workspace_id) {
            Some(cur) => {
                if cur.created_at != lease_in.created_at
                    || cur.sandbox_ino != lease_in.sandbox_ino
                    || cur.worktree_path != lease_in.worktree_path
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("sandbox '{}' lease was replaced concurrently", lease_in.name),
                    ));
                }
                live_lease = cur;
                &live_lease
            }
            None => {
                if lease_in.worktree_path.symlink_metadata().is_err() {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        format!("sandbox '{}' was already closed", lease_in.name),
                    ));
                }
                lease_in
            }
        };

        match lease.worktree_path.symlink_metadata() {
            Ok(_) => {
                // O(1) fast-exit for `ztree gc`: if the sandbox is outside the managed workspaces
                // registry, its TTL has not expired, or its owner PID is still alive, exit BEFORE
                // scanning `/proc` or spawning any `git` subprocesses!
                if is_auto_gc
                    && (!is_inside_workspaces_registry(&lease.worktree_path)
                        || !lease.is_ttl_expired(now_epoch_secs())
                        || is_lease_owner_alive(lease))
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "sandbox is still active or TTL has not expired",
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                verify_missing_sandbox_safe_to_reap(git_bin, lease, is_auto_gc)?;
                if !dry_run {
                    let _ =
                        crate::git_ops::with_repo_git_mutation_lock(&lease.repo_common_dir, || {
                            remove_single_worktree_admin_dir(
                                &lease.repo_common_dir,
                                &lease.worktree_path,
                                None,
                            );
                            Ok(())
                        });
                    remove_lease(&lease.workspace_id);
                }
                return Ok(CloseResult {
                    attic_id: None,
                    would_snapshot_attic: false,
                    stats: ReclaimStats::default(),
                });
            }
            Err(e) => return Err(e),
        }

        ensure_no_nested_worktrees(git_bin, lease, preloaded_peers)?;

        let _warm_cancel =
            crate::companions::request_cancel_companion_warm(&lease.worktree_path, !dry_run);
        let capture_settled_refs = |wt: &PathBuf| -> ProcRefSnapshot {
            crate::ops_maint::capture_settled_open_refs(wt, is_auto_gc)
        };

        let proc_refs = capture_settled_refs(&lease.worktree_path);
        let (facts, dirty, sb_probe) = gather_sandbox_facts(git_bin, lease, &proc_refs, !dry_run)?;
        if dirty.is_locked {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "sandbox '{}' is locked via 'git worktree lock'; unlock before closing",
                    lease.name
                ),
            ));
        }
        let stage1 = plan_close_or_gc(&facts, is_auto_gc)
            .map_err(|r| io::Error::new(ErrorKind::PermissionDenied, r.as_str()))?;
        if let Some(ref sb_check) = sb_probe {
            sb_check.preflight_deletable(false)?;
        }

        if dry_run {
            return Ok(CloseResult {
                attic_id: None,
                would_snapshot_attic: stage1 == CloseStage1Plan::RequiresAtticSnapshotFirst,
                stats: ReclaimStats::default(),
            });
        }

        let captured_gitdir = crate::git_ops::resolve_worktree_gitdir_pub(&lease.worktree_path);
        let head_out =
            crate::git_ops::run_git_ro(git_bin, Some(&lease.worktree_path), ["rev-parse", "HEAD"])?;
        if !head_out.status.success() {
            return Err(io::Error::other("git rev-parse HEAD failed in sandbox"));
        }
        let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_string();

        struct AtticAbortRollback {
            attic_id: Option<String>,
        }
        impl Drop for AtticAbortRollback {
            fn drop(&mut self) {
                if let Some(ref id) = self.attic_id {
                    let _ = crate::attic::drop_attic_snapshot(id);
                }
            }
        }

        let (attic_id, attic_verify) = match stage1 {
            CloseStage1Plan::ReadyToUnlinkClean => (None, None),
            CloseStage1Plan::RequiresAtticSnapshotFirst => {
                let branch_ahead =
                    dirty.branch_tip_oid.as_deref().is_some_and(|b| b != lease.base_oid);
                let snap_in = SnapshotInput {
                    git_bin,
                    workspace_name: &lease.name,
                    repo_id: &lease.repo_id,
                    worktree_path: &lease.worktree_path,
                    donor_worktree: &lease.donor_worktree,
                    repo_common_dir: &lease.repo_common_dir,
                    branch: &lease.branch,
                    base_oid: &lease.base_oid,
                    head_oid: &head_oid,
                    need_bundle: facts.has_unmerged_commits
                        || facts.has_git_state_or_stash
                        || head_oid != lease.base_oid
                        || branch_ahead,
                    has_staged: facts.has_staged,
                    dirty_or_untracked_rel_paths: &dirty.dirty_or_untracked_paths,
                    deleted_tracked_rel_paths: &dirty.deleted_tracked_paths,
                };
                let (id, _, ver) = create_verified_attic_snapshot(&snap_in)?;
                (Some(id), Some(ver))
            }
        };
        let mut attic_abort_guard = AtticAbortRollback { attic_id: attic_id.clone() };

        // Final pre-unlink TOCTOU re-verification: confirm no process entered the sandbox AND the
        // full stat/index/commit `state_fingerprint` matches what we inspected / archived!
        let proc_refs_final = capture_settled_refs(&lease.worktree_path);
        let (final_facts, final_dirty, final_sb_opt) =
            gather_sandbox_facts(git_bin, lease, &proc_refs_final, true)?;
        let head_final_out =
            crate::git_ops::run_git_ro(git_bin, Some(&lease.worktree_path), ["rev-parse", "HEAD"])?;
        let head_final = String::from_utf8_lossy(&head_final_out.stdout).trim().to_string();
        if head_final != head_oid
            || final_dirty.state_fingerprint != dirty.state_fingerprint
            || final_dirty.branch_tip_oid != dirty.branch_tip_oid
            || final_dirty.dirty_or_untracked_paths != dirty.dirty_or_untracked_paths
            || final_dirty.deleted_tracked_paths != dirty.deleted_tracked_paths
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sandbox changed concurrently during close; aborting unlink cleanly to prevent data loss",
            ));
        }

        let permit = authorize_sandbox_unlink(&final_facts, is_auto_gc, attic_verify.as_ref())
            .map_err(|r| io::Error::new(ErrorKind::PermissionDenied, r.as_str()))?;
        let sb = final_sb_opt
            .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "missing confined fd"))?;
        // Complete the full `allow_heal = true` preflight BEFORE disarming `attic_abort_guard`
        // (zero files unlinked if preflight rejects!). Then disarm `attic_abort_guard` IMMEDIATELY
        // BEFORE `destroy_sandbox` begins unlinking so a mid-drain I/O error NEVER drops the Attic copy!
        sb.preflight_deletable(true)?;
        attic_abort_guard.attic_id = None;
        if attic_id.is_some() {
            add_metric(CNT_ATTIC_SNAPSHOTS, 1);
        }
        let stats = match sb.destroy_sandbox(permit) {
            Ok(s) => s,
            Err(e) => {
                if let Some(ref id) = attic_id {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{e} (Attic recovery snapshot '{id}' retained intact)"),
                    ));
                }
                return Err(e);
            }
        };

        let _ = crate::git_ops::with_repo_git_mutation_lock(&lease.repo_common_dir, || {
            remove_single_worktree_admin_dir_opts(
                &lease.repo_common_dir,
                &lease.worktree_path,
                captured_gitdir.as_deref(),
                attic_id.is_some(),
            );

            if delete_branch
                && (!final_facts.has_unmerged_commits || attic_id.is_some())
                && lease.branch != "<detached>"
                && let Some(ref expected_tip) = final_dirty.branch_tip_oid
            {
                let full_ref = format!("refs/heads/{}", lease.branch);
                // Never delete `full_ref` if another remaining worktree or primary checkout has it
                // checked out (`HEAD == ref: <full_ref>`)!
                if !is_ref_checked_out_in_any_worktree(git_bin, &lease.repo_common_dir, &full_ref) {
                    let _ = run_git_rw(
                        git_bin,
                        None,
                        [
                            OsString::from("--git-dir"),
                            lease.repo_common_dir.as_os_str().to_os_string(),
                            OsString::from("update-ref"),
                            OsString::from("-d"),
                            OsString::from(&full_ref),
                            OsString::from(expected_tip),
                        ],
                    );
                }
            }
            Ok(())
        });

        remove_lease(&lease.workspace_id);
        add_metric(CNT_CLOSES, 1);
        add_metric(CNT_BYTES_RECLAIMED, stats.logical_bytes_reclaimed);
        Ok(CloseResult { would_snapshot_attic: attic_id.is_some(), attic_id, stats })
    })
}

pub fn cmd_close(
    git_bin: &Path,
    name: &str,
    repo_dir: Option<&Path>,
    delete_branch: bool,
    dry_run: bool,
    json: bool,
) -> i32 {
    // Explicitly check unmanaged external worktrees so the refusal reason is crystal clear.
    let lease = match resolve_named_lease(git_bin, name, repo_dir) {
        Ok(l) => l,
        Err(e) => {
            if let Ok(repo) = resolve_repo_context(git_bin, repo_dir)
                && let Ok(wts) = list_git_worktrees(git_bin, &repo.worktree_root)
                && wts.iter().any(|w| w.path.file_name().is_some_and(|n| n == name))
            {
                eprintln!(
                    "ztree close: refusing to delete '{name}' because it was not created by ztree"
                );
                return 1;
            }
            eprintln!("ztree close: {e}");
            return 1;
        }
    };

    match close_one_sandbox(git_bin, &lease, false, delete_branch, dry_run) {
        Ok(res) => {
            if json {
                let aid = res
                    .attic_id
                    .as_deref()
                    .map_or_else(|| "null".to_string(), |s| format!("\"{}\"", json_escape(s)));
                println!(
                    "{{\"closed\":{},\"would_close\":true,\"dry_run\":{dry_run},\"name\":\"{}\",\
                     \"would_snapshot_attic\":{},\"attic_id\":{aid},\
                     \"files_removed\":{},\"bytes_reclaimed\":{}}}",
                    !dry_run,
                    json_escape(&lease.name),
                    res.would_snapshot_attic,
                    res.stats.files_removed,
                    res.stats.logical_bytes_reclaimed
                );
            } else if dry_run {
                println!(
                    "[dry-run] would close '{}' (attic_snapshot_needed={})",
                    lease.name, res.would_snapshot_attic
                );
            } else if let Some(aid) = res.attic_id {
                println!(
                    "ztree closed '{}' (dirty/unmerged work preserved in Attic: `{aid}`; restore anytime via `ztree restore {aid}`)",
                    lease.name
                );
            } else {
                println!(
                    "ztree closed clean sandbox '{}' ({} removed)",
                    lease.name,
                    format_bytes(res.stats.logical_bytes_reclaimed)
                );
            }
            0
        }
        Err(e) => {
            eprintln!("ztree close: {e}");
            1
        }
    }
}

pub use crate::ops_maint::{cmd_attic, cmd_compact, cmd_gc, cmd_restore, compact_one_sandbox};

pub fn lookup_lease_by_any(git_bin: &Path, path_or_name: &str) -> Option<LeaseRecord> {
    let p = Path::new(path_or_name);
    if p.is_absolute()
        && let Some(l) = find_lease_for_path(p)
    {
        return Some(l);
    }
    resolve_named_lease(git_bin, path_or_name, None).ok()
}

fn write_raw_path_line(p: &Path) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::ffi::OsStrExt;
        let mut out = io::stdout().lock();
        let _ = out.write_all(p.as_os_str().as_bytes());
        let _ = out.write_all(b"\n");
    }
    #[cfg(not(unix))]
    {
        println!("{}", p.display());
    }
}

fn may_have_post_checkout_hook(git_bin: &Path, repo: &crate::git_ops::RepoContext) -> bool {
    if repo.common_git_dir.join("hooks").join("post-checkout").symlink_metadata().is_ok() {
        return true;
    }
    let mentions_hooks_or_include = |p: &Path| -> bool {
        fs::read(p).is_ok_and(|b| {
            b.windows(9).any(|w| w.eq_ignore_ascii_case(b"hookspath"))
                || b.windows(5).any(|w| w.eq_ignore_ascii_case(b"[hook"))
                || b.windows(5).any(|w| w.eq_ignore_ascii_case(b"hook."))
                || b.windows(8).any(|w| w.eq_ignore_ascii_case(b"[include"))
        })
    };
    let mut check_git_cfg = mentions_hooks_or_include(&repo.common_git_dir.join("config"))
        || mentions_hooks_or_include(&repo.common_git_dir.join("config.worktree"))
        || mentions_hooks_or_include(&repo.git_dir.join("config.worktree"))
        || env::var_os("GIT_CONFIG_COUNT").is_some()
        || env::var_os("GIT_CONFIG_PARAMETERS").is_some()
        || env::var_os("GIT_CONFIG_GLOBAL").is_some()
        || env::var_os("GIT_CONFIG_SYSTEM").is_some();
    if !check_git_cfg {
        if let Some(home) = crate::sys::user_home_dir() {
            check_git_cfg |= mentions_hooks_or_include(&home.join(".gitconfig"))
                || mentions_hooks_or_include(&home.join(".config").join("git").join("config"));
        }
        if let Some(xdg) =
            env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()).map(PathBuf::from)
        {
            check_git_cfg |= mentions_hooks_or_include(&xdg.join("git").join("config"));
        }
        #[cfg(unix)]
        for sys_cfg in [
            "/etc/gitconfig",
            "/usr/local/etc/gitconfig",
            "/opt/homebrew/etc/gitconfig",
            "/usr/pkg/etc/gitconfig",
        ] {
            check_git_cfg |= mentions_hooks_or_include(Path::new(sys_cfg));
        }
        #[cfg(windows)]
        {
            if let Some(pd) = env::var_os("PROGRAMDATA").map(PathBuf::from) {
                check_git_cfg |= mentions_hooks_or_include(&pd.join("Git").join("config"));
            }
            // Git for Windows ships its own `mingw64/etc/gitconfig` relative to `git.exe`.
            if let Some(git_dir_bin) = git_bin.parent().and_then(Path::parent) {
                check_git_cfg |=
                    mentions_hooks_or_include(&git_dir_bin.join("etc").join("gitconfig"))
                        || mentions_hooks_or_include(
                            &git_dir_bin.join("mingw64").join("etc").join("gitconfig"),
                        );
            }
        }
        // Also inspect `<git_prefix>/etc/gitconfig` when `git` is installed under a custom prefix
        // (e.g. Nix, Linuxbrew, Conda, or `/opt/git/bin/git`).
        #[cfg(unix)]
        if !check_git_cfg
            && let Some(prefix) = git_bin.parent().and_then(Path::parent)
            && prefix != Path::new("/usr")
            && prefix != Path::new("/")
        {
            check_git_cfg |= mentions_hooks_or_include(&prefix.join("etc").join("gitconfig"));
        }
    }
    if !check_git_cfg {
        return false;
    }
    // Note: `git config --get-regexp` lowercases section and key names (`core.hookspath`), so
    // the regex MUST use lowercase `hookspath` and `--null` (`-z`) preserves non-UTF8/newline paths!
    crate::git_ops::run_git_ro(
        git_bin,
        Some(&repo.worktree_root),
        ["config", "--null", "--get-regexp", r"^(core\.hookspath|hook\..*\.event)$"],
    )
    .ok()
    .filter(|o| o.status.success())
    .is_some_and(|o| {
        for rec in o.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let Some(nl) = rec.iter().position(|&b| b == b'\n') else { continue };
            let key_lc = String::from_utf8_lossy(&rec[..nl]).trim().to_ascii_lowercase();
            let val_bytes = &rec[nl + 1..];
            if key_lc.starts_with("hook.") && key_lc.ends_with(".event") {
                let val = String::from_utf8_lossy(val_bytes).trim().to_string();
                if val.eq_ignore_ascii_case("post-checkout") || val == "*" {
                    return true;
                }
                continue;
            }
            if key_lc == "core.hookspath" && !val_bytes.is_empty() {
                if let Some(rest) = val_bytes.strip_prefix(b"~/")
                    && let Some(home) = crate::sys::user_home_dir()
                    && let Some(rp) = crate::sys::path_from_os_bytes(rest)
                {
                    if home.join(rp).join("post-checkout").symlink_metadata().is_ok() {
                        return true;
                    }
                } else if let Some(p) = crate::sys::path_from_os_bytes(val_bytes) {
                    if p.is_absolute() {
                        if p.join("post-checkout").symlink_metadata().is_ok() {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            }
        }
        false
    })
}
