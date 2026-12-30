//! Lifecycle maintenance & Attic recovery commands (`compact`, `gc`, `restore`, `attic`).

use std::{
    env, fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    attic::{
        list_attic_snapshots, load_attic_meta, remove_dir_healing_permissions,
        restore_attic_snapshot,
    },
    companions::request_cancel_companion_warm,
    confinement::ReclaimStats,
    git_ops::{has_tracked_files_under, resolve_repo_context},
    lease::{
        DEFAULT_TTL_SECS, LeaseRecord, ProcRefSnapshot, compute_repo_id, default_owner_pid,
        detect_agent_session_id, is_lease_owner_alive, load_all_leases, make_workspace_id,
        query_process_identity, remove_lease, save_lease,
    },
    ops::{
        close_one_sandbox_with_peers, gather_sandbox_facts, is_inside_workspaces_registry,
        is_worktree_owned_by_common_dir, remove_single_worktree_admin_dir, resolve_named_lease,
        verify_missing_sandbox_safe_to_reap,
    },
    state::{CandidateCacheDirFacts, authorize_build_compaction},
    stats::{CNT_ATTIC_RESTORES, CNT_BYTES_RECLAIMED, CNT_COMPACTIONS, add_metric},
    sys::{
        attic_dir, canonicalize_deepest_existing, format_bytes, is_protected_path,
        is_safe_non_tmp_path, json_escape, now_epoch_secs, path_dev_ino, validate_workspace_name,
    },
};

pub(crate) fn capture_settled_open_refs(wt: &PathBuf, is_auto_sweep: bool) -> ProcRefSnapshot {
    let mut snap = ProcRefSnapshot::capture_for_roots(std::slice::from_ref(wt));
    if !is_auto_sweep && snap.count_refs_under(wt) > 0 {
        for _ in 0..6 {
            std::thread::sleep(std::time::Duration::from_millis(25));
            snap = ProcRefSnapshot::capture_for_roots(std::slice::from_ref(wt));
            if snap.count_refs_under(wt) == 0 {
                break;
            }
        }
    }
    snap
}

pub fn compact_one_sandbox(
    git_bin: &Path,
    lease_in: &LeaseRecord,
    only_registry_root: bool,
    dry_run: bool,
) -> io::Result<(Vec<String>, ReclaimStats)> {
    crate::git_ops::with_workspace_mutation_lock(&lease_in.workspace_id, || {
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
            None => return Ok((Vec::new(), ReclaimStats::default())),
        };
        if !lease.worktree_path.exists() {
            return Ok((Vec::new(), ReclaimStats::default()));
        }
        if (only_registry_root && !is_inside_workspaces_registry(&lease.worktree_path))
            || is_lease_owner_alive(lease)
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sandbox has an active owner process or is outside registry root",
            ));
        }
        let _warm_cancel = request_cancel_companion_warm(&lease.worktree_path, !dry_run);
        let proc_refs = capture_settled_open_refs(&lease.worktree_path, only_registry_root);
        let (facts, _, sb_opt) = gather_sandbox_facts(git_bin, lease, &proc_refs, !dry_run)?;
        let probe_gate = CandidateCacheDirFacts {
            verified_regenerable_marker: true,
            same_dev_and_owner: true,
            zero_tracked_git_files: true,
        };
        if let Err(r) = authorize_build_compaction(&facts, only_registry_root, &probe_gate) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, r.as_str()));
        }
        let Some(sb) = sb_opt else {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sandbox root identity mismatch or unreadable",
            ));
        };

        let mut candidates: Vec<Vec<String>> = vec![
            vec!["target".into()],
            vec![".pytest_cache".into()],
            vec![".ruff_cache".into()],
            vec![".mypy_cache".into()],
            vec![".next".into(), "cache".into()],
            vec![".turbo".into(), "cache".into()],
        ];
        let gitlink_paths =
            crate::git_ops::list_tracked_gitlink_paths(git_bin, &lease.worktree_path);
        let gitlink_tops: std::collections::HashSet<std::ffi::OsString> = gitlink_paths
            .iter()
            .filter_map(|p| p.components().next().map(|c| c.as_os_str().to_os_string()))
            .collect();
        if let Ok(rd) = fs::read_dir(&lease.worktree_path) {
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else { continue };
                if !ft.is_dir() || ft.is_symlink() {
                    continue;
                }
                let fname = ent.file_name();
                if gitlink_tops.contains(&fname)
                    || ent.path().join(".git").symlink_metadata().is_ok()
                {
                    // NEVER compact tracked `160000` submodules or nested Git repositories!
                    continue;
                }
                let Some(sub) = fname.to_str().map(str::to_string) else { continue };
                if matches!(
                    sub.as_str(),
                    ".git"
                        | ".venv"
                        | "venv"
                        | "node_modules"
                        | ".pnpm-store"
                        | ".pixi"
                        | ".conda"
                        | ".uv-cache"
                        | "vendor"
                ) {
                    continue;
                }
                if ent.path().join("CACHEDIR.TAG").is_file() {
                    let single = vec![sub.clone()];
                    if !candidates.contains(&single) {
                        candidates.push(single);
                    }
                }
                if !sub.starts_with('.') && sub != "target" {
                    for leaf in ["target", ".pytest_cache"] {
                        if ent.path().join(leaf).exists() {
                            candidates.push(vec![sub.clone(), leaf.to_string()]);
                        }
                    }
                }
            }
        }

        let mut compacted = Vec::new();
        let mut total_stats = ReclaimStats::default();

        for seg_vec in candidates {
            let seg_refs: Vec<&str> = seg_vec.iter().map(String::as_str).collect();
            let mut probe_p = lease.worktree_path.clone();
            for s in &seg_refs {
                probe_p.push(s);
            }
            if probe_p.symlink_metadata().is_err() {
                continue;
            }
            let rel_joined = seg_refs.join("/");
            if contains_nested_git_or_gitlink(&probe_p, &lease.worktree_path, &gitlink_paths) {
                continue;
            }
            let (same_dev_and_owner, verified_marker, target_dev_ino) =
                sb.inspect_regenerable_subdir(&seg_refs);
            let zero_tracked = !has_tracked_files_under(git_bin, &lease.worktree_path, &rel_joined);
            let dir_facts = CandidateCacheDirFacts {
                verified_regenerable_marker: verified_marker,
                same_dev_and_owner,
                zero_tracked_git_files: zero_tracked,
            };
            let permit = match authorize_build_compaction(&facts, only_registry_root, &dir_facts) {
                Ok(p) => p,
                Err(r) if !facts.is_quiescent_and_confined() => {
                    return Err(io::Error::new(ErrorKind::PermissionDenied, r.as_str()));
                }
                Err(_) => continue,
            };
            if dry_run {
                compacted.push(rel_joined);
                continue;
            }
            let st = match sb.compact_subdir(&seg_refs, target_dev_ino, permit) {
                Ok(st) => st,
                Err(e) if e.to_string().contains("nested .git") => continue,
                Err(e) => return Err(e),
            };
            compacted.push(rel_joined);
            total_stats.merge(st);
        }

        if !compacted.is_empty() && !dry_run {
            add_metric(CNT_COMPACTIONS, 1);
            add_metric(CNT_BYTES_RECLAIMED, total_stats.logical_bytes_reclaimed);
        }
        Ok((compacted, total_stats))
    })
}

pub fn cmd_compact(
    git_bin: &Path,
    name: Option<&str>,
    all: bool,
    repo_dir: Option<&Path>,
    dry_run: bool,
    json: bool,
) -> i32 {
    if name.is_none() && !crate::lease::HAS_FULL_OPEN_REF_VISIBILITY {
        if json {
            println!(
                "{{\"dry_run\":{dry_run},\"sandboxes_compacted\":0,\"files_removed\":0,\"dirs_removed\":0,\"symlinks_removed\":0,\"bytes_reclaimed\":0,\"skipped_reason\":\"bulk compact requires system-wide open-fd visibility; pass explicit ztree compact <name>\"}}"
            );
        } else {
            eprintln!(
                "ztree compact: bulk compaction requires system-wide open-file visibility; pass an explicit `ztree compact <name>` on this OS"
            );
        }
        return 1;
    }

    let leases: Vec<LeaseRecord> = if let Some(n) = name {
        match resolve_named_lease(git_bin, n, repo_dir) {
            Ok(l) => vec![l],
            Err(e) => {
                eprintln!("ztree compact: {e}");
                return 1;
            }
        }
    } else if all {
        load_all_leases()
    } else if let Some(explicit) = repo_dir {
        let Ok(repo) = resolve_repo_context(git_bin, Some(explicit)) else {
            eprintln!("ztree compact: '{}' is not a valid Git repository", explicit.display());
            return 1;
        };
        let rid = compute_repo_id(&repo.common_git_dir);
        load_all_leases().into_iter().filter(|l| l.repo_id == rid).collect()
    } else if let Ok(repo) = resolve_repo_context(git_bin, None) {
        let rid = compute_repo_id(&repo.common_git_dir);
        load_all_leases().into_iter().filter(|l| l.repo_id == rid).collect()
    } else {
        load_all_leases()
    };

    let only_registry = name.is_none();
    let mut grand = ReclaimStats::default();
    let mut compacted_sandboxes = 0usize;
    let mut had_explicit_err = false;

    for lease in &leases {
        if only_registry
            && (!is_inside_workspaces_registry(&lease.worktree_path) || is_lease_owner_alive(lease))
        {
            continue;
        }
        match compact_one_sandbox(git_bin, lease, only_registry, dry_run) {
            Ok((dirs, st)) if !dirs.is_empty() => {
                compacted_sandboxes += 1;
                grand.merge(st);
                if !json {
                    println!(
                        "  compacted '{}' [{}]: {} files, {}",
                        lease.name,
                        dirs.join(", "),
                        st.files_removed,
                        format_bytes(st.logical_bytes_reclaimed)
                    );
                }
            }
            Ok(_) => {}
            Err(e) => {
                if name.is_some() {
                    eprintln!("ztree compact '{}': {e}", lease.name);
                    had_explicit_err = true;
                }
            }
        }
    }

    if json {
        println!(
            "{{\"dry_run\":{dry_run},\"sandboxes_compacted\":{compacted_sandboxes},\
             \"files_removed\":{},\"dirs_removed\":{},\"symlinks_removed\":{},\
             \"bytes_reclaimed\":{}}}",
            grand.files_removed,
            grand.dirs_removed,
            grand.symlinks_removed,
            grand.logical_bytes_reclaimed
        );
    } else {
        println!(
            "ztree compact: {} sandbox(es) compacted, {} reclaimed",
            compacted_sandboxes,
            format_bytes(grand.logical_bytes_reclaimed)
        );
    }
    if had_explicit_err { 1 } else { 0 }
}

pub fn cmd_gc(git_bin: &Path, dry_run: bool, json: bool) -> i32 {
    if !crate::lease::HAS_FULL_OPEN_REF_VISIBILITY {
        if json {
            println!(
                "{{\"dry_run\":{dry_run},\"reaped\":0,\"attic_snapshots\":0,\"bytes_reclaimed\":0,\"skipped_reason\":\"open-fd scan requires Linux /proc; use explicit ztree close <name>\"}}"
            );
        } else {
            eprintln!(
                "ztree gc: automatic background reaping requires full open-file-descriptor visibility (Linux /proc); use explicit `ztree close <name>` on this OS"
            );
        }
        return 1;
    }
    let leases = load_all_leases();
    let mut reaped = 0usize;
    let mut snapshotted = 0usize;
    let mut grand = ReclaimStats::default();

    let now = now_epoch_secs();
    for lease in &leases {
        if lease.worktree_path.symlink_metadata().is_ok()
            && (!is_inside_workspaces_registry(&lease.worktree_path)
                || !lease.is_ttl_expired(now)
                || is_lease_owner_alive(lease))
        {
            continue;
        }
        if let Ok(res) =
            close_one_sandbox_with_peers(git_bin, lease, true, true, dry_run, Some(&leases))
        {
            reaped += 1;
            if res.attic_id.is_some() || res.would_snapshot_attic {
                snapshotted += 1;
            }
            grand.merge(res.stats);
        }
    }

    // Reclaim any orphaned incomplete Attic directory (e.g. SIGKILL / abort mid-snapshot where
    // BOTH `meta.bin` and `meta.sig` are provably `NotFound`) once older than `DEFAULT_TTL_SECS`,
    // strictly via descriptor-confined `ConfinedSandbox` and ONLY when `ztree.key` is intact.
    if !dry_run
        && crate::sys::state_v1_dir()
            .is_some_and(|v1| crate::auth::load_or_init_secret(&v1).is_some())
        && let Some(aroot) = attic_dir()
        && is_safe_non_tmp_path(&aroot)
        && !is_protected_path(&aroot)
        && let Ok(rd) = fs::read_dir(&aroot)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if !m.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&m) {
                continue;
            }
            let meta_bin_missing = fs::symlink_metadata(p.join("meta.bin"))
                .err()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound);
            let meta_sig_missing = fs::symlink_metadata(p.join("meta.sig"))
                .err()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound);
            if meta_bin_missing
                && meta_sig_missing
                && m.modified()
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age.as_secs() > DEFAULT_TTL_SECS)
                && !is_protected_path(&p)
                && let Ok(sb) = crate::confinement::ConfinedSandbox::open_verified(&p, None)
            {
                let facts = crate::state::SandboxFacts {
                    managed: true,
                    inside_registry_root: true,
                    root_identity_matches_lease: true,
                    path_unprotected: true,
                    owner_alive: false,
                    open_proc_refs: 0,
                    has_dirty_tracked: false,
                    has_staged: false,
                    has_untracked: false,
                    has_unmerged_commits: false,
                    has_git_state_or_stash: false,
                    ttl_expired: true,
                };
                if let Ok(permit) = crate::state::authorize_sandbox_unlink(&facts, false, None)
                    && sb.preflight_deletable(true).is_ok()
                {
                    let _ = sb.destroy_sandbox(permit);
                }
            }
        }
    }

    // Also sweep any orphaned `refs/ztree-attic-stage/*` or `refs/ztree-attic-base/<id>` (left by
    // SIGKILL mid-snapshot when no corresponding `attic/<id>` directory remains) across known repos:
    if !dry_run {
        let mut common_dirs: std::collections::BTreeSet<PathBuf> =
            leases.iter().map(|l| l.repo_common_dir.clone()).collect();
        if let Ok(cur_repo) = resolve_repo_context(git_bin, None) {
            common_dirs.insert(cur_repo.common_git_dir);
        }
        let attic_root_opt = attic_dir();
        for cdir in common_dirs {
            if !cdir.exists() {
                continue;
            }
            let _ = crate::git_ops::with_repo_git_mutation_lock(&cdir, || {
                if let Ok(out) = crate::git_ops::run_git_ro(
                    git_bin,
                    None,
                    [
                        std::ffi::OsStr::new("--git-dir"),
                        cdir.as_os_str(),
                        std::ffi::OsStr::new("for-each-ref"),
                        std::ffi::OsStr::new("--format=%(refname)"),
                        std::ffi::OsStr::new("refs/ztree-attic-stage/"),
                        std::ffi::OsStr::new("refs/ztree-attic-base/"),
                    ],
                ) && out.status.success()
                {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let rname = line.trim();
                        let should_drop = if let Some(aid) =
                            rname.strip_prefix("refs/ztree-attic-stage/")
                        {
                            // Never delete an active in-flight `refs/ztree-attic-stage/<aid>` while a
                            // concurrent `ztree close` is still creating `attic/<aid>` (`meta.sig` not
                            // yet written and `< 600s` old)!
                            attic_root_opt.as_ref().is_some_and(|ar| {
                                let snap = ar.join(aid);
                                if !snap.exists() || snap.join("meta.sig").exists() {
                                    return true;
                                }
                                snap.symlink_metadata()
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|mt| {
                                        std::time::SystemTime::now().duration_since(mt).ok()
                                    })
                                    .is_some_and(|age| age >= std::time::Duration::from_secs(600))
                            })
                        } else if let Some(aid) = rname.strip_prefix("refs/ztree-attic-base/") {
                            attic_root_opt.as_ref().is_some_and(|ar| !ar.join(aid).exists())
                        } else {
                            false
                        };
                        if should_drop {
                            let _ = crate::git_ops::run_git_rw(
                                git_bin,
                                None,
                                [
                                    std::ffi::OsStr::new("--git-dir"),
                                    cdir.as_os_str(),
                                    std::ffi::OsStr::new("update-ref"),
                                    std::ffi::OsStr::new("-d"),
                                    std::ffi::OsStr::new(rname),
                                ],
                            );
                        }
                    }
                }
                Ok(())
            });
        }
    }

    if json {
        println!(
            "{{\"dry_run\":{dry_run},\"reaped\":{reaped},\"attic_snapshots\":{snapshotted},\
             \"bytes_reclaimed\":{}}}",
            grand.logical_bytes_reclaimed
        );
    } else {
        println!(
            "ztree gc: reaped {reaped} expired sandbox(es) ({snapshotted} saved to Attic), reclaimed {}",
            format_bytes(grand.logical_bytes_reclaimed)
        );
    }
    0
}

pub fn cmd_restore(
    git_bin: &Path,
    attic_id: &str,
    into_override: Option<&Path>,
    json: bool,
) -> i32 {
    let t0 = Instant::now();
    let pre_meta = match crate::attic::verify_attic_archive_intact(attic_id) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("ztree restore: {e}");
            return 1;
        }
    };
    let raw_target = into_override.unwrap_or(&pre_meta.original_worktree);
    let target_abs = match if raw_target.is_relative() {
        env::current_dir().map(|c| c.join(raw_target))
    } else {
        Ok(raw_target.to_path_buf())
    } {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ztree restore: {e}");
            return 1;
        }
    };
    let want_canon = canonicalize_deepest_existing(&target_abs);

    let try_restore_under_name = |chosen_name: &str,
                                  allow_alt_name_on_conflict: bool|
     -> io::Result<
        Option<(PathBuf, crate::attic::AtticMeta, String, String)>,
    > {
        let ws_id = make_workspace_id(&pre_meta.repo_id, chosen_name);
        crate::git_ops::with_workspace_mutation_lock(&ws_id, || {
            if let Some(ex) = crate::lease::load_lease(&ws_id) {
                let ex_canon = canonicalize_deepest_existing(&ex.worktree_path);
                let ex_exists = ex.worktree_path.symlink_metadata().is_ok();
                if ex_canon == want_canon {
                    if ex_exists {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!("restore destination {} already exists", target_abs.display()),
                        ));
                    }
                    verify_missing_sandbox_safe_to_reap(git_bin, &ex, false)?;
                } else if ex_exists
                    || verify_missing_sandbox_safe_to_reap(git_bin, &ex, false).is_err()
                {
                    if allow_alt_name_on_conflict {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "workspace lease '{}' is already occupied at {}",
                            chosen_name,
                            ex.worktree_path.display()
                        ),
                    ));
                }
                let _ = crate::git_ops::with_repo_git_mutation_lock(&ex.repo_common_dir, || {
                    remove_single_worktree_admin_dir(&ex.repo_common_dir, &ex.worktree_path, None);
                    Ok(())
                });
                remove_lease(&ws_id);
            }

            let (dest, meta, attached_branch) =
                restore_attic_snapshot(git_bin, attic_id, Some(&target_abs))?;
            let canon_dest =
                crate::sys::canonicalize_portable(&dest).unwrap_or_else(|_| dest.clone());
            let (dev, ino) = match path_dev_ino(&canon_dest) {
                Ok(p) => p,
                Err(e) => {
                    let _ =
                        crate::git_ops::with_repo_git_mutation_lock(&meta.repo_common_dir, || {
                            if is_worktree_owned_by_common_dir(&canon_dest, &meta.repo_common_dir) {
                                remove_dir_healing_permissions(&canon_dest);
                                remove_single_worktree_admin_dir(
                                    &meta.repo_common_dir,
                                    &canon_dest,
                                    None,
                                );
                            }
                            Ok(())
                        });
                    return Err(e);
                }
            };
            let owner_pid = default_owner_pid();
            let (boot_h, ticks) = if owner_pid != 0 {
                query_process_identity(owner_pid)
                    .unwrap_or((crate::lease::current_boot_id_hash(), 0))
            } else {
                (crate::lease::current_boot_id_hash(), 0)
            };
            let lease = LeaseRecord {
                workspace_id: ws_id.clone(),
                repo_id: meta.repo_id.clone(),
                name: chosen_name.to_string(),
                worktree_path: canon_dest.clone(),
                repo_common_dir: meta.repo_common_dir.clone(),
                donor_worktree: meta.donor_worktree.clone(),
                branch: attached_branch.clone(),
                base_oid: meta.base_oid.clone(),
                sandbox_dev: dev,
                sandbox_ino: ino,
                owner_pid,
                boot_id_hash: boot_h,
                proc_start_ticks: ticks,
                agent_session_id: detect_agent_session_id(),
                created_at: now_epoch_secs(),
                ttl_secs: DEFAULT_TTL_SECS,
                cow_strategy: "attic-restore".to_string(),
                cow_files: meta.archived_file_count,
                cow_logical_bytes: 0,
            };
            if let Err(e) = save_lease(&lease) {
                let _ = crate::git_ops::with_repo_git_mutation_lock(&meta.repo_common_dir, || {
                    if path_dev_ino(&canon_dest).ok() == Some((dev, ino)) {
                        remove_dir_healing_permissions(&canon_dest);
                        remove_single_worktree_admin_dir(&meta.repo_common_dir, &canon_dest, None);
                    }
                    Ok(())
                });
                return Err(e);
            }
            Ok(Some((dest, meta, attached_branch, chosen_name.to_string())))
        })
    };

    let restore_res = match try_restore_under_name(&pre_meta.workspace_name, true) {
        Ok(Some(done)) => Ok(done),
        Ok(None) => {
            let suffix = &pre_meta.attic_id[pre_meta.attic_id.len().saturating_sub(8)..];
            let base_alt = {
                let cand = format!("{}-restored-{suffix}", pre_meta.workspace_name);
                if validate_workspace_name(&cand).is_ok() {
                    cand
                } else {
                    format!("restored-{suffix}")
                }
            };
            let mut final_res = Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "could not allocate unique restore workspace name",
            ));
            for attempt in 0..64u32 {
                let cand_name =
                    if attempt == 0 { base_alt.clone() } else { format!("{base_alt}-{attempt}") };
                match try_restore_under_name(&cand_name, true) {
                    Ok(Some(done)) => {
                        final_res = Ok(done);
                        break;
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        final_res = Err(e);
                        break;
                    }
                }
            }
            final_res
        }
        Err(e) => Err(e),
    };

    match restore_res {
        Ok((dest, meta, attached_branch, lease_name)) => {
            add_metric(CNT_ATTIC_RESTORES, 1);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if json {
                println!(
                    "{{\"restored\":true,\"attic_id\":\"{}\",\"name\":\"{}\",\"path\":\"{}\",\"branch\":\"{}\",\
                     \"head_oid\":\"{}\",\"archived_files\":{},\"elapsed_ms\":{ms:.2}}}",
                    json_escape(&meta.attic_id),
                    json_escape(&lease_name),
                    json_escape(&dest.to_string_lossy()),
                    json_escape(&attached_branch),
                    json_escape(&meta.head_oid),
                    meta.archived_file_count
                );
            } else {
                println!(
                    "ztree restored '{}' -> {} as '{}' in {ms:.1} ms ({} dirty/untracked item(s) + commit {})",
                    meta.attic_id,
                    dest.display(),
                    lease_name,
                    meta.archived_file_count,
                    &meta.head_oid[..meta.head_oid.len().min(10)]
                );
            }
            0
        }
        Err(e) => {
            eprintln!("ztree restore: {e}");
            1
        }
    }
}

pub fn cmd_attic(sub: Option<&str>, id_arg: Option<&str>, json: bool) -> i32 {
    match sub.unwrap_or("list") {
        "list" => {
            if let Some(extra) = id_arg {
                eprintln!("ztree attic list: unexpected argument '{extra}'");
                return 2;
            }
            let snaps = list_attic_snapshots();
            if json {
                let items: Vec<String> = snaps
                    .iter()
                    .map(|m| {
                        format!(
                            "{{\"attic_id\":\"{}\",\"workspace\":\"{}\",\"branch\":\"{}\",\
                             \"head_oid\":\"{}\",\"created_at\":{},\"archived_files\":{},\
                             \"has_bundle\":{}}}",
                            json_escape(&m.attic_id),
                            json_escape(&m.workspace_name),
                            json_escape(&m.branch),
                            json_escape(&m.head_oid),
                            m.created_at,
                            m.archived_file_count,
                            m.has_bundle
                        )
                    })
                    .collect();
                println!("{{\"count\":{},\"snapshots\":[{}]}}", snaps.len(), items.join(","));
                return 0;
            }
            if snaps.is_empty() {
                println!("ztree attic: 0 snapshots stored");
                return 0;
            }
            for m in snaps {
                println!(
                    "  {:<36}  ws={:<16}  files={:<4}  bundle={}  head={}",
                    m.attic_id,
                    m.workspace_name,
                    m.archived_file_count,
                    m.has_bundle,
                    &m.head_oid[..m.head_oid.len().min(10)]
                );
            }
            0
        }
        "show" => {
            let Some(id) = id_arg else {
                eprintln!("usage: ztree attic show <attic-id>");
                return 2;
            };
            match load_attic_meta(id) {
                Some(m) => {
                    print!("{}", m.to_pretty_json());
                    0
                }
                None => {
                    eprintln!("ztree attic: snapshot '{id}' not found");
                    1
                }
            }
        }
        "drop" => {
            let Some(id) = id_arg else {
                eprintln!("usage: ztree attic drop <attic-id>");
                return 2;
            };
            match crate::attic::drop_attic_snapshot(id) {
                Ok(dropped_id) => {
                    if json {
                        println!("{{\"dropped\":\"{}\"}}", json_escape(&dropped_id));
                    } else {
                        println!("ztree attic: dropped '{dropped_id}'");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ztree attic: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("ztree attic: unknown action '{other}' (expected list, show, or drop)");
            2
        }
    }
}

fn contains_nested_git_or_gitlink(
    probe_dir: &Path,
    worktree_root: &Path,
    gitlink_paths: &std::collections::HashSet<PathBuf>,
) -> bool {
    if let Ok(rel) = probe_dir.strip_prefix(worktree_root)
        && gitlink_paths.iter().any(|gp| gp.starts_with(rel) || rel.starts_with(gp))
    {
        return true;
    }
    let mut stack = vec![(probe_dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        if depth > 64 {
            return true;
        }
        if d.join(".git").symlink_metadata().is_ok() {
            return true;
        }
        let rd = match fs::read_dir(&d) {
            Ok(rd) => rd,
            // Mode `0000` cache subdirs (Go/Bazel) cannot be read before healing; let
            // `ConfinedSandbox::compact_subdir` heal them descriptor-confined and check `.git`!
            Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
            Err(_) => return true,
        };
        for ent in rd {
            let Ok(ent) = ent else { continue };
            if ent.file_name() == ".git" {
                return true;
            }
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m) {
                stack.push((p, depth + 1));
            }
        }
    }
    false
}
