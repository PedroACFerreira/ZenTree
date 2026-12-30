//! Clean-room `merge-tree` conflict dry-runs, `DiffReceipt` synthesis, and `ztree harvest`
//! integration strategies (`CherryPick`, `Merge`, `ApplyWorkingDiff`).

use std::{
    collections::{BTreeSet, HashSet},
    ffi::OsString,
    fs,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    confinement::TestScratchDir,
    git_ops::{
        collect_populated_uninit_gitlink_entries, dry_run_merge_conflicts,
        find_dirty_hidden_index_flag_paths, find_unignored_empty_and_nested_git_dirs,
        git_cmd_clean, git_rev_parse_single_path, is_hex_oid, list_tracked_gitlink_paths,
        lstat_without_symlink_ancestors, parse_porcelain_v1_z, resolve_repo_context,
        resolve_worktree_gitdir, run_git_ro, run_git_rw, with_repo_git_mutation_lock,
    },
    sys::{json_escape, open_private_rw, path_from_os_bytes},
};

/// Upper bound (`512 MiB`) for streaming `git diff --binary` patch files on disk during
/// `ztree harvest --apply` so heap RAM remains strictly flat (`64 KiB` copy buffer).
const MAX_HARVEST_PATCH_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DiffReceipt {
    pub workspace: String,
    pub worktree_path: PathBuf,
    pub branch: String,
    pub base_head: String,
    pub final_head: String,
    pub commits_ahead: usize,
    pub has_uncommitted_changes: bool,
    pub modified_tracked: Vec<String>,
    pub modified_tracked_paths: Vec<PathBuf>,
    pub untracked_source_files: Vec<String>,
    pub untracked_source_paths: Vec<PathBuf>,
    pub touched_union: BTreeSet<String>,
    pub conflict_free_with_target: bool,
    pub conflict_files: Vec<String>,
    pub mergiraf_available: bool,
    pub mergiraf_resolvable: bool,
    pub disjoint_ok: bool,
    pub overlapping_peers: Vec<(String, Vec<String>)>,
}

impl DiffReceipt {
    pub fn to_json(&self) -> String {
        let fmt_arr = |items: &[String]| -> String {
            let inner: Vec<String> =
                items.iter().map(|s| format!("\"{}\"", json_escape(s))).collect();
            format!("[{}]", inner.join(","))
        };
        let peers_json: Vec<String> = self
            .overlapping_peers
            .iter()
            .map(|(peer, files)| {
                format!("{{\"peer\":\"{}\",\"files\":{}}}", json_escape(peer), fmt_arr(files))
            })
            .collect();
        let dry_run_status = if self.conflict_free_with_target {
            "clean"
        } else if self.mergiraf_resolvable {
            "mergiraf-resolvable"
        } else {
            "conflict"
        };
        format!(
            "{{\"workspace\":\"{}\",\"worktree\":\"{}\",\"branch\":\"{}\",\"base_head\":\"{}\",\
             \"final_head\":\"{}\",\"commits_ahead\":{},\"has_uncommitted_changes\":{},\
             \"modified_tracked\":{},\"untracked_source_files\":{},\"conflict_dry_run\":\"{}\",\
             \"conflict_free\":{},\"conflict_files\":{},\"mergiraf_available\":{},\
             \"mergiraf_resolvable\":{},\"disjoint_ok\":{},\"overlapping_peers\":[{}]}}",
            json_escape(&self.workspace),
            json_escape(&self.worktree_path.to_string_lossy()),
            json_escape(&self.branch),
            json_escape(&self.base_head),
            json_escape(&self.final_head),
            self.commits_ahead,
            self.has_uncommitted_changes,
            fmt_arr(&self.modified_tracked),
            fmt_arr(&self.untracked_source_files),
            dry_run_status,
            self.conflict_free_with_target,
            fmt_arr(&self.conflict_files),
            self.mergiraf_available,
            self.mergiraf_resolvable,
            self.disjoint_ok,
            peers_json.join(",")
        )
    }
}

pub fn compute_diff_receipt(
    git_bin: &Path,
    workspace_name: &str,
    worktree_path: &Path,
    branch: &str,
    base_oid: &str,
    target_ref_for_merge: Option<&str>,
) -> io::Result<DiffReceipt> {
    if worktree_path.join(".git").symlink_metadata().is_err() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!(
                "sandbox '{}' is missing or has no .git link ({})",
                workspace_name,
                worktree_path.display()
            ),
        ));
    }
    let head_out = run_git_ro(git_bin, Some(worktree_path), ["rev-parse", "HEAD"])?;
    if !head_out.status.success() {
        return Err(io::Error::other(format!(
            "git rev-parse HEAD failed in '{}': {}",
            workspace_name,
            String::from_utf8_lossy(&head_out.stderr).trim()
        )));
    }
    let final_head = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    let reported_top = git_rev_parse_single_path(git_bin, worktree_path, "--show-toplevel")?;
    let canon_wt = crate::sys::canonicalize_portable(worktree_path)
        .unwrap_or_else(|_| worktree_path.to_path_buf());
    let canon_top = crate::sys::canonicalize_portable(&reported_top).unwrap_or(reported_top);
    if canon_wt != canon_top || final_head.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("sandbox '{}' .git does not resolve to its worktree root", workspace_name),
        ));
    }
    let eff_base = if base_oid.is_empty() { final_head.as_str() } else { base_oid };

    let ahead_out = run_git_ro(
        git_bin,
        Some(worktree_path),
        ["rev-list", "--count", &format!("{eff_base}..HEAD")],
    )?;
    if !ahead_out.status.success() {
        return Err(io::Error::other(format!(
            "git rev-list --count failed in '{}': {}",
            workspace_name,
            String::from_utf8_lossy(&ahead_out.stderr).trim()
        )));
    }
    let commits_ahead =
        String::from_utf8_lossy(&ahead_out.stdout).trim().parse::<usize>().unwrap_or(0);

    let mut tracked_set = BTreeSet::new();
    let mut tracked_path_set = BTreeSet::new();
    // 1. Committed changes since base_oid (`--no-renames` + `--ignore-submodules=none` ensures
    //    BOTH old/new rename paths AND `160000` submodule pointer updates under `ignore = all`
    //    are captured in `modified_tracked` & `touched_union`!)
    if eff_base != final_head {
        let d_out = run_git_ro(
            git_bin,
            Some(worktree_path),
            [
                "diff",
                "--name-only",
                "--no-renames",
                "--ignore-submodules=none",
                "-z",
                eff_base,
                "HEAD",
            ],
        )?;
        if !d_out.status.success() {
            return Err(io::Error::other(format!(
                "git diff --name-only failed in '{}': {}",
                workspace_name,
                String::from_utf8_lossy(&d_out.stderr).trim()
            )));
        }
        for raw in d_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            tracked_set.insert(String::from_utf8_lossy(raw).into_owned());
            if let Some(pb) = path_from_os_bytes(raw) {
                tracked_path_set.insert(pb);
            }
        }
    }
    // 2. Working-tree & staged changes (including `--assume-unchanged` / `--skip-worktree`
    //    hidden index flags AND unignored empty dirs / unborn nested Git repos!)
    let mut untracked_set = BTreeSet::new();
    let mut untracked_path_set = BTreeSet::new();
    let mut has_uncommitted_changes = false;
    let st_out = run_git_ro(
        git_bin,
        Some(worktree_path),
        [
            "-c",
            "status.renames=false",
            "status",
            "--porcelain",
            "-z",
            "-uall",
            "--ignore-submodules=none",
        ],
    )?;
    if !st_out.status.success() || !st_out.stderr.is_empty() {
        return Err(io::Error::other(format!(
            "git status failed in '{}': {}",
            workspace_name,
            String::from_utf8_lossy(&st_out.stderr).trim()
        )));
    }
    for e in parse_porcelain_v1_z(&st_out.stdout) {
        let s = e.path.to_string_lossy().into_owned();
        if e.x == b'?' && e.y == b'?' {
            has_uncommitted_changes = true;
            untracked_set.insert(s);
            untracked_path_set.insert(e.path);
        } else if !(e.x == b'!' && e.y == b'!') {
            has_uncommitted_changes = true;
            tracked_set.insert(s);
            tracked_path_set.insert(e.path);
            if let Some(orig) = e.orig_path {
                tracked_set.insert(orig.to_string_lossy().into_owned());
                tracked_path_set.insert(orig);
            }
        }
    }

    let wt_gitdir = resolve_worktree_gitdir(worktree_path);
    for (hp, _) in find_dirty_hidden_index_flag_paths(git_bin, worktree_path, wt_gitdir.as_deref())?
    {
        has_uncommitted_changes = true;
        tracked_set.insert(hp.to_string_lossy().into_owned());
        tracked_path_set.insert(hp);
    }

    let gitlink_paths = list_tracked_gitlink_paths(git_bin, worktree_path);
    for gl in &gitlink_paths {
        for (sub_rel, is_non_empty_file) in
            collect_populated_uninit_gitlink_entries(worktree_path, gl)?
        {
            if is_non_empty_file {
                has_uncommitted_changes = true;
            }
            untracked_set.insert(sub_rel.to_string_lossy().into_owned());
            untracked_path_set.insert(sub_rel);
        }
    }
    let (empty_dirs, nested_git_dirs) =
        find_unignored_empty_and_nested_git_dirs(git_bin, worktree_path, &gitlink_paths)?;
    for empty_rel in empty_dirs {
        // Git cannot track or commit empty directories, so do NOT set `has_uncommitted_changes`
        // (allowing `--cherry-pick` and `--merge` to proceed cleanly!) while still preserving
        // empty directories in `untracked_source_paths` for `--apply`.
        untracked_set.insert(empty_rel.to_string_lossy().into_owned());
        untracked_path_set.insert(empty_rel);
    }
    for ng_rel in nested_git_dirs {
        has_uncommitted_changes = true;
        let ng_prefix = format!("{}/", ng_rel.to_string_lossy());
        untracked_set.retain(|q| !q.starts_with(&ng_prefix));
        untracked_path_set.retain(|q| q == &ng_rel || !q.starts_with(&ng_rel));
        untracked_set.insert(ng_rel.to_string_lossy().into_owned());
        untracked_path_set.insert(ng_rel);
    }

    let mut touched_union = tracked_set.clone();
    for u in &untracked_set {
        touched_union.insert(u.clone());
    }

    // 3. Zero-mutation conflict dry-run via `git merge-tree --write-tree` (with automatic
    //    3-arg `git merge-tree` fallback on Git < 2.38 such as Debian 10/11 & Ubuntu 20.04/22.04).
    let merge_target = target_ref_for_merge.unwrap_or(eff_base);
    let (conflict_free, conflict_files) =
        dry_run_merge_conflicts(git_bin, worktree_path, merge_target, &final_head);

    let mergiraf_bin = which_in_path("mergiraf");
    let mergiraf_available = mergiraf_bin.is_some();
    let mergiraf_resolvable = if !conflict_free
        && !conflict_files.is_empty()
        && conflict_files.len() <= 8
        && let Some(ref mbin) = mergiraf_bin
    {
        probe_mergiraf_resolvable(
            git_bin,
            mbin,
            worktree_path,
            merge_target,
            &final_head,
            &conflict_files,
        )
    } else {
        false
    };

    Ok(DiffReceipt {
        workspace: workspace_name.to_string(),
        worktree_path: worktree_path.to_path_buf(),
        branch: branch.to_string(),
        base_head: eff_base.to_string(),
        final_head,
        commits_ahead,
        has_uncommitted_changes,
        modified_tracked: tracked_set.into_iter().collect(),
        modified_tracked_paths: tracked_path_set.into_iter().collect(),
        untracked_source_files: untracked_set.into_iter().collect(),
        untracked_source_paths: untracked_path_set.into_iter().collect(),
        touched_union,
        conflict_free_with_target: conflict_free,
        conflict_files,
        mergiraf_available,
        mergiraf_resolvable,
        disjoint_ok: true,
        overlapping_peers: Vec::new(),
    })
}

fn probe_mergiraf_resolvable(
    git_bin: &Path,
    mergiraf_bin: &Path,
    worktree_path: &Path,
    left_ref: &str,
    right_ref: &str,
    conflict_files: &[String],
) -> bool {
    let Ok(mb_out) = run_git_ro(git_bin, Some(worktree_path), ["merge-base", left_ref, right_ref])
    else {
        return false;
    };
    if !mb_out.status.success() {
        return false;
    }
    let mb = String::from_utf8_lossy(&mb_out.stdout).trim().to_string();
    let Ok(scratch) = TestScratchDir::create("mergiraf-probe") else {
        return false;
    };
    const MAX_MERGIRAF_BLOB_BYTES: u64 = 16 * 1024 * 1024;
    for (i, rel) in conflict_files.iter().enumerate() {
        let fetch_blob = |rev: &str| -> Option<Vec<u8>> {
            let spec = format!("{rev}:{rel}");
            let sz_out =
                run_git_ro(git_bin, Some(worktree_path), ["cat-file", "-s", &spec]).ok()?;
            if !sz_out.status.success() {
                return None;
            }
            let sz: u64 = String::from_utf8_lossy(&sz_out.stdout).trim().parse().ok()?;
            if sz > MAX_MERGIRAF_BLOB_BYTES {
                return None;
            }
            let o = run_git_ro(git_bin, Some(worktree_path), ["cat-file", "blob", &spec]).ok()?;
            o.status.success().then_some(o.stdout)
        };
        let (Some(base_b), Some(left_b), Some(right_b)) =
            (fetch_blob(&mb), fetch_blob(left_ref), fetch_blob(right_ref))
        else {
            return false;
        };
        let bp = scratch.path().join(format!("b_{i}"));
        let lp = scratch.path().join(format!("l_{i}"));
        let rp = scratch.path().join(format!("r_{i}"));
        let op = scratch.path().join(format!("o_{i}"));
        if fs::write(&bp, base_b).is_err()
            || fs::write(&lp, left_b).is_err()
            || fs::write(&rp, right_b).is_err()
        {
            return false;
        }
        let ok = Command::new(mergiraf_bin)
            .arg("merge")
            .arg("-p")
            .arg(rel)
            .arg("-o")
            .arg(&op)
            .arg(&bp)
            .arg(&lp)
            .arg(&rp)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarvestStrategy {
    CherryPick,
    Merge,
    ApplyWorkingDiff,
}

fn verify_target_worktree_ready_for_commit_harvest(
    git_bin: &Path,
    target_worktree: &Path,
) -> io::Result<()> {
    let Some(gd) = resolve_worktree_gitdir(target_worktree) else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("target {} is not a valid Git worktree", target_worktree.display()),
        ));
    };
    if let Some(marker) = crate::git_ops::find_active_git_sequencer_marker(&gd)
        .or_else(|| gd.join("locked").symlink_metadata().ok().map(|_| "locked"))
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "target worktree {} has an active Git '{marker}' state; refusing harvest",
                target_worktree.display()
            ),
        ));
    }
    let st = run_git_ro(
        git_bin,
        Some(target_worktree),
        [
            "-c",
            "status.renames=false",
            "status",
            "--porcelain",
            "-z",
            "-uno",
            "--ignore-submodules=none",
        ],
    )?;
    if !st.status.success() || !st.stderr.is_empty() || !st.stdout.is_empty() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "target worktree {} has uncommitted staged or working-tree changes; commit or stash them before harvesting",
                target_worktree.display()
            ),
        ));
    }
    if !find_dirty_hidden_index_flag_paths(git_bin, target_worktree, Some(&gd))?.is_empty() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "target worktree {} has modified assume-unchanged or skip-worktree files; restore or commit them before harvesting",
                target_worktree.display()
            ),
        ));
    }
    Ok(())
}

/// Applies or integrates a sandbox's clean-room changes into `target_worktree` after verifying
/// conflict-free mergeability.
pub fn harvest_into_worktree(
    git_bin: &Path,
    receipt: &DiffReceipt,
    target_worktree: &Path,
    strategy: HarvestStrategy,
    bundle_out: Option<&Path>,
) -> io::Result<String> {
    let target_ctx = resolve_repo_context(git_bin, Some(target_worktree))?;
    let canon_src = crate::sys::canonicalize_portable(&receipt.worktree_path)
        .unwrap_or_else(|_| receipt.worktree_path.clone());
    let canon_dst = crate::sys::canonicalize_portable(&target_ctx.worktree_root)
        .unwrap_or_else(|_| target_ctx.worktree_root.clone());
    let same_worktree = canon_src == canon_dst
        || (crate::sys::path_dev_ino(&canon_src).ok().filter(|&(d, i)| d != 0 || i != 0).is_some()
            && crate::sys::path_dev_ino(&canon_src).ok()
                == crate::sys::path_dev_ino(&canon_dst).ok());
    if same_worktree {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to harvest sandbox '{}' into itself ({})",
                receipt.workspace,
                target_ctx.worktree_root.display()
            ),
        ));
    }
    with_repo_git_mutation_lock(&target_ctx.common_git_dir, || {
        harvest_into_worktree_locked(
            git_bin,
            receipt,
            &target_ctx.worktree_root,
            strategy,
            bundle_out,
        )
    })
}

fn files_equal_streaming(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b)) else {
        return false;
    };
    if !ma.file_type().is_file() || !mb.file_type().is_file() || ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) =
        (crate::sys::open_nonblocking_ro(a), crate::sys::open_nonblocking_ro(b))
    else {
        return false;
    };
    let mut ba = [0u8; 8192];
    let mut bb = [0u8; 8192];
    loop {
        let Ok(na) = fa.read(&mut ba) else { return false };
        if na == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..na]).is_err() || ba[..na] != bb[..na] {
            return false;
        }
    }
}

fn load_tracked_files_and_dirs(
    git_bin: &Path,
    worktree: &Path,
) -> io::Result<(HashSet<PathBuf>, HashSet<PathBuf>)> {
    let out = run_git_ro(git_bin, Some(worktree), ["ls-files", "-z"])?;
    if !out.status.success() {
        return Err(io::Error::other("git ls-files -z failed in target worktree"));
    }
    let mut files = HashSet::new();
    let mut dirs = HashSet::new();
    for raw in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if let Some(p) = path_from_os_bytes(raw) {
            let mut cur = p.parent();
            while let Some(anc) = cur {
                if anc.as_os_str().is_empty() || !dirs.insert(anc.to_path_buf()) {
                    break;
                }
                cur = anc.parent();
            }
            files.insert(p);
        }
    }
    Ok((files, dirs))
}

fn verify_no_untracked_or_ignored_target_collision(
    git_bin: &Path,
    target_worktree: &Path,
    tp: &Path,
    tracked_files: &HashSet<PathBuf>,
    tracked_dirs: &HashSet<PathBuf>,
    op_label: &str,
) -> io::Result<()> {
    // 1. Reject any untracked/ignored non-directory ancestor in `target_worktree` (e.g. an
    //    ignored file/symlink `data` when the commit adds `data/x`, which Git would overwrite!).
    let mut cur = target_worktree.to_path_buf();
    let mut rel_anc = PathBuf::new();
    if let Some(parent) = tp.parent() {
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            rel_anc.push(comp.as_os_str());
            if let Ok(am) = cur.symlink_metadata()
                && (!am.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&am))
                && !tracked_files.contains(&rel_anc)
            {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "target worktree already has untracked/ignored file '{}' colliding with {}",
                        cur.display(),
                        op_label
                    ),
                ));
            }
        }
    }
    // 2. Check the exact destination path `dst`:
    let dst = target_worktree.join(tp);
    if let Ok(dm) = dst.symlink_metadata() {
        if dm.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&dm) {
            // Directory replaced by file/gitlink in commit: refuse if untracked or if `dst/` holds
            // any untracked or gitignored files (e.g. `config/.env`)!
            if !tracked_dirs.contains(tp) {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "target worktree already has untracked directory '{}' colliding with {}",
                        dst.display(),
                        op_label
                    ),
                ));
            }
            let st = run_git_ro(
                git_bin,
                Some(target_worktree),
                [
                    std::ffi::OsStr::new("--literal-pathspecs"),
                    std::ffi::OsStr::new("-c"),
                    std::ffi::OsStr::new("status.renames=false"),
                    std::ffi::OsStr::new("status"),
                    std::ffi::OsStr::new("--porcelain"),
                    std::ffi::OsStr::new("-z"),
                    std::ffi::OsStr::new("-uall"),
                    std::ffi::OsStr::new("--ignored"),
                    std::ffi::OsStr::new("--"),
                    tp.as_os_str(),
                ],
            )?;
            if !st.status.success() || !st.stdout.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "target directory '{}' contains untracked or gitignored files colliding with {}",
                        dst.display(),
                        op_label
                    ),
                ));
            }
        } else if !tracked_files.contains(tp) {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "target worktree already has untracked path '{}' colliding with {}",
                    dst.display(),
                    op_label
                ),
            ));
        }
    }
    Ok(())
}

fn lookup_single_index_entry(
    git_bin: &Path,
    worktree: &Path,
    rel: &Path,
) -> Option<(String, String)> {
    let out = run_git_ro(
        git_bin,
        Some(worktree),
        [
            std::ffi::OsStr::new("--literal-pathspecs"),
            std::ffi::OsStr::new("ls-files"),
            std::ffi::OsStr::new("--stage"),
            std::ffi::OsStr::new("-z"),
            std::ffi::OsStr::new("--"),
            rel.as_os_str(),
        ],
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let rec = out.stdout.split(|&b| b == 0).find(|s| !s.is_empty())?;
    let tab = rec.iter().position(|&b| b == b'\t')?;
    let meta = std::str::from_utf8(&rec[..tab]).ok()?;
    let mut sp = meta.split_whitespace();
    let (mode, oid, stage) = (sp.next()?, sp.next()?, sp.next()?);
    (stage == "0").then(|| (mode.to_string(), oid.to_ascii_lowercase()))
}

enum SavedTargetEntry {
    Missing,
    Symlink(PathBuf),
    Regular {
        #[cfg(unix)]
        mode: u32,
        #[cfg(not(unix))]
        readonly: bool,
        backup_path: PathBuf,
    },
}

fn unlink_file_clearing_readonly(p: &Path) -> io::Result<()> {
    crate::sys::remove_reparse_or_file_clearing_readonly(p)
}

fn snapshot_target_entry_for_rollback(
    dst: &Path,
    scratch_dir: &Path,
    slot_idx: usize,
) -> io::Result<SavedTargetEntry> {
    match fs::symlink_metadata(dst) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(SavedTargetEntry::Missing),
        Err(e) => Err(e),
        Ok(m) if crate::sys::is_symlink_or_reparse(&m) => {
            Ok(SavedTargetEntry::Symlink(fs::read_link(dst)?))
        }
        Ok(m) if m.file_type().is_file() => {
            if m.len() > MAX_HARVEST_PATCH_BYTES {
                return Err(io::Error::new(
                    ErrorKind::FileTooLarge,
                    format!("target entry '{}' exceeds 512 MiB rollback safety cap", dst.display()),
                ));
            }
            let mut rf = crate::sys::open_nonblocking_ro(dst)?;
            let backup_path = scratch_dir.join(format!("rb_{slot_idx}.bak"));
            let mut bf = open_private_rw(&backup_path, true)?;
            io::copy(&mut rf, &mut bf)?;
            bf.flush()?;
            Ok(SavedTargetEntry::Regular {
                #[cfg(unix)]
                mode: {
                    use std::os::unix::fs::PermissionsExt;
                    m.permissions().mode() & 0o0777
                },
                #[cfg(not(unix))]
                readonly: m.permissions().readonly(),
                backup_path,
            })
        }
        Ok(_) => Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("refusing to overwrite non-file entry '{}'", dst.display()),
        )),
    }
}

fn restore_saved_target_entry(dst: &Path, saved: SavedTargetEntry) {
    if dst.symlink_metadata().is_ok() {
        let _ = unlink_file_clearing_readonly(dst);
    }
    match saved {
        SavedTargetEntry::Missing => {}
        SavedTargetEntry::Symlink(tgt) => {
            let _ = create_untracked_symlink(None, &tgt, dst);
        }
        SavedTargetEntry::Regular {
            #[cfg(unix)]
            mode,
            #[cfg(not(unix))]
            readonly,
            backup_path,
        } => {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
            }
            if let (Ok(mut rf), Ok(mut wf)) = (fs::File::open(&backup_path), opts.open(dst)) {
                let _ = io::copy(&mut rf, &mut wf);
                let _ = wf.flush();
                #[cfg(not(unix))]
                if readonly && let Ok(mut p) = wf.metadata().map(|m| m.permissions()) {
                    p.set_readonly(true);
                    let _ = wf.set_permissions(p);
                }
            }
        }
    }
}

fn stream_git_diff_args_to_file(
    git_bin: &Path,
    worktree_path: &Path,
    diff_args: &[&str],
    patch_path: &Path,
) -> io::Result<u64> {
    let mut wf = open_private_rw(patch_path, true)?;
    let mut cmd = git_cmd_clean(git_bin);
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    let mut child = cmd
        .current_dir(worktree_path)
        .arg("diff")
        .args(diff_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout_opt = child.stdout.take();
    let stderr_opt = child.stderr.take();
    let (copy_res, stderr_bytes, status) = std::thread::scope(|s| {
        let err_handle = s.spawn(move || {
            let mut ebuf = Vec::new();
            if let Some(mut se) = stderr_opt {
                let _ = (&mut se).take(65_536).read_to_end(&mut ebuf);
                // Drain any remaining stderr bytes so `git diff` never blocks or receives SIGPIPE!
                let _ = io::copy(&mut se, &mut io::sink());
            }
            ebuf
        });
        let c_res: io::Result<u64> = (|| {
            let mut total = 0u64;
            let mut buf = [0u8; 65_536];
            if let Some(ref mut so) = stdout_opt {
                loop {
                    let n = so.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_HARVEST_PATCH_BYTES {
                        return Err(io::Error::new(
                            ErrorKind::FileTooLarge,
                            "working-tree binary diff exceeds 512 MiB harvest --apply safety cap; commit in the sandbox instead",
                        ));
                    }
                    wf.write_all(&buf[..n])?;
                }
            }
            wf.flush()?;
            Ok(total)
        })();
        if c_res.is_err() {
            let _ = child.kill();
        }
        let st = child.wait();
        let eb = err_handle.join().unwrap_or_default();
        (c_res, eb, st)
    });
    let total_bytes = copy_res?;
    let st = status?;
    if !st.success() {
        return Err(io::Error::other(format!(
            "failed to generate binary diff from sandbox: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    Ok(total_bytes)
}

fn collect_patch_deleted_paths(
    git_bin: &Path,
    worktree: &Path,
    base_head: &str,
) -> HashSet<PathBuf> {
    let mut freed = HashSet::new();
    for args in [
        vec!["diff", "--cached", "--ignore-submodules=none", "--name-status", "-z", base_head],
        vec!["diff", "--ignore-submodules=none", "--name-status", "-z"],
    ] {
        let Ok(out) = run_git_ro(git_bin, Some(worktree), &args) else { continue };
        if !out.status.success() {
            continue;
        }
        let mut fields = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
        while let Some(st) = fields.next() {
            let code = st.first().copied().unwrap_or(0);
            if matches!(code, b'R' | b'C') {
                if let Some(old_b) = fields.next()
                    && code == b'R'
                    && let Some(p) = path_from_os_bytes(old_b)
                {
                    freed.insert(p);
                }
                let _ = fields.next();
            } else if let Some(pb) = fields.next()
                && code == b'D'
                && let Some(p) = path_from_os_bytes(pb)
            {
                freed.insert(p);
            }
        }
    }
    freed
}

fn ensure_parent_dirs_not_symlinked(
    target_root: &Path,
    rel_p: &Path,
    freed_files: Option<&HashSet<PathBuf>>,
) -> io::Result<()> {
    if rel_p.is_absolute()
        || !rel_p.components().all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing unsafe relative path '{}'", rel_p.display()),
        ));
    }
    let mut check_cur = target_root.to_path_buf();
    let mut check_rel = PathBuf::new();
    if let Some(parent) = rel_p.parent() {
        for seg in parent.components() {
            check_cur.push(seg.as_os_str());
            check_rel.push(seg.as_os_str());
            if let Ok(am) = check_cur.symlink_metadata() {
                if crate::sys::is_symlink_or_reparse(&am) {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing to write through symlinked parent '{}'",
                            check_cur.display()
                        ),
                    ));
                }
                if !am.file_type().is_dir()
                    && !freed_files
                        .is_some_and(|s| am.file_type().is_file() && s.contains(&check_rel))
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing to write through non-directory parent '{}'",
                            check_cur.display()
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn harvest_into_worktree_locked(
    git_bin: &Path,
    receipt: &DiffReceipt,
    target_worktree: &Path,
    strategy: HarvestStrategy,
    bundle_out: Option<&Path>,
) -> io::Result<String> {
    if let Some(bp_raw) = bundle_out {
        let bp = if bp_raw.is_relative() {
            std::env::current_dir()?.join(bp_raw)
        } else {
            bp_raw.to_path_buf()
        };
        if !crate::sys::is_safe_non_tmp_path(&bp) || crate::sys::is_protected_path(&bp) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("refusing to write bundle to unsafe or protected path {}", bp.display()),
            ));
        }
        if let Ok(bm) = fs::symlink_metadata(&bp)
            && (crate::sys::is_symlink_or_reparse(&bm) || bm.file_type().is_dir())
        {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite symlink or directory at bundle path {}",
                    bp.display()
                ),
            ));
        }
        if let Some(p) = bp.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p)?;
        }
        let (_tmp_f, tmp_bp) = crate::sys::open_private_temp(&bp, "bundle")?;
        drop(_tmp_f);
        // `git bundle create` acquires `<tmp_bp>.lock` (`O_CREAT|O_EXCL`) and atomically renames
        // it over `<tmp_bp>`, so keeping the `0600` `tmp_bp` placeholder avoids any unlink gap!
        // `git bundle create` requires at least one symbolic ref name (`HEAD`), never two raw OIDs.
        let range = if receipt.commits_ahead > 0 {
            format!("{}..HEAD", receipt.base_head)
        } else {
            "HEAD".to_string()
        };
        let out = run_git_rw(
            git_bin,
            Some(&receipt.worktree_path),
            [
                std::ffi::OsStr::new("bundle"),
                std::ffi::OsStr::new("create"),
                tmp_bp.as_os_str(),
                std::ffi::OsStr::new(&range),
            ],
        )?;
        if !out.status.success() {
            let _ = fs::remove_file(&tmp_bp);
            return Err(io::Error::other(format!(
                "git bundle create failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        crate::sys::atomic_replace_file(&tmp_bp, &bp)?;
    }

    match strategy {
        HarvestStrategy::CherryPick => {
            if receipt.has_uncommitted_changes {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "sandbox has uncommitted changes; commit them in the sandbox first or pass --apply",
                ));
            }
            if receipt.commits_ahead == 0 {
                let cur = run_git_ro(git_bin, Some(target_worktree), ["rev-parse", "HEAD"])?;
                return Ok(String::from_utf8_lossy(&cur.stdout).trim().to_string());
            }
            if !receipt.conflict_free_with_target && !receipt.mergiraf_resolvable {
                return Err(io::Error::other(format!(
                    "conflict dry-run detected conflicts on {:?}; aborting harvest",
                    receipt.conflict_files
                )));
            }
            verify_target_worktree_ready_for_commit_harvest(git_bin, target_worktree)?;
            let pre_head_out = run_git_ro(git_bin, Some(target_worktree), ["rev-parse", "HEAD"])?;
            if !pre_head_out.status.success() {
                return Err(io::Error::other("git rev-parse HEAD failed in target worktree"));
            }
            let pre_head = String::from_utf8_lossy(&pre_head_out.stdout).trim().to_string();
            // Select ONLY commits in `base_head..final_head` (`^base_head`) not yet cherry-picked
            // into `pre_head` so commits below `base_head` are NEVER re-picked into older targets,
            // while repeated incremental `ztree harvest` runs remain 100% idempotent!
            let sym_range = format!("{pre_head}...{}", receipt.final_head);
            let neg_base = format!("^{}", receipt.base_head);
            let rl_out = run_git_ro(
                git_bin,
                Some(target_worktree),
                ["rev-list", "--reverse", "--cherry-pick", "--right-only", &sym_range, &neg_base],
            )?;
            if !rl_out.status.success() {
                return Err(io::Error::other(format!(
                    "git rev-list --cherry-pick failed: {}",
                    String::from_utf8_lossy(&rl_out.stderr).trim()
                )));
            }
            let pending_oids: Vec<OsString> = String::from_utf8_lossy(&rl_out.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(OsString::from)
                .collect();
            if pending_oids.is_empty() {
                return Ok(pre_head);
            }
            // Reject merge commits upfront (since `git cherry-pick` without `-m` fails mid-range!)
            // and ensure no untracked file in `target_worktree` collides with touched paths!
            let mut merge_probe: Vec<OsString> =
                vec!["rev-list".into(), "--no-walk".into(), "--merges".into()];
            merge_probe.extend(pending_oids.iter().cloned());
            if let Ok(mo) = run_git_ro(git_bin, Some(target_worktree), &merge_probe)
                && !mo.stdout.trim_ascii().is_empty()
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "sandbox history contains merge commit(s); pass --merge instead of --cherry-pick",
                ));
            }
            let (tracked_files, tracked_dirs) =
                load_tracked_files_and_dirs(git_bin, target_worktree)?;
            for tp in &receipt.modified_tracked_paths {
                verify_no_untracked_or_ignored_target_collision(
                    git_bin,
                    target_worktree,
                    tp,
                    &tracked_files,
                    &tracked_dirs,
                    "sandbox commit",
                )?;
            }

            let mg_guard = if !receipt.conflict_free_with_target && receipt.mergiraf_resolvable {
                Some(TempMergirafAttr::create()?)
            } else {
                None
            };
            let mut args: Vec<OsString> = Vec::new();
            if let Some(ref mg) = mg_guard {
                args.extend(mg.git_config_args());
            }
            args.push("cherry-pick".into());
            args.extend(pending_oids);
            let out = run_git_rw(git_bin, Some(target_worktree), &args)?;
            if !out.status.success() {
                if let Some(gd) = resolve_worktree_gitdir(target_worktree)
                    && (gd.join("CHERRY_PICK_HEAD").symlink_metadata().is_ok()
                        || gd.join("sequencer").symlink_metadata().is_ok())
                {
                    let _ = run_git_rw(git_bin, Some(target_worktree), ["cherry-pick", "--abort"]);
                }
                if let Ok(cur_out) =
                    run_git_ro(git_bin, Some(target_worktree), ["rev-parse", "HEAD"])
                    && String::from_utf8_lossy(&cur_out.stdout).trim() != pre_head
                    && is_hex_oid(&pre_head)
                {
                    let _ =
                        run_git_rw(git_bin, Some(target_worktree), ["reset", "--hard", &pre_head]);
                }
                return Err(io::Error::other(format!(
                    "git cherry-pick failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
        }
        HarvestStrategy::Merge => {
            if receipt.has_uncommitted_changes {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "sandbox has uncommitted changes; commit them in the sandbox first or pass --apply",
                ));
            }
            if !receipt.conflict_free_with_target && !receipt.mergiraf_resolvable {
                return Err(io::Error::other(format!(
                    "conflict dry-run detected conflicts on {:?}",
                    receipt.conflict_files
                )));
            }
            verify_target_worktree_ready_for_commit_harvest(git_bin, target_worktree)?;
            // Check untracked & ignored target collisions using ONE `git ls-files -z` call!
            let (tracked_files, tracked_dirs) =
                load_tracked_files_and_dirs(git_bin, target_worktree)?;
            if let Ok(m_diff) = run_git_ro(
                git_bin,
                Some(target_worktree),
                [
                    "diff",
                    "--name-only",
                    "--no-renames",
                    "--ignore-submodules=none",
                    "-z",
                    "HEAD",
                    &receipt.final_head,
                ],
            ) && m_diff.status.success()
            {
                for raw in m_diff.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    if let Some(tp) = path_from_os_bytes(raw) {
                        verify_no_untracked_or_ignored_target_collision(
                            git_bin,
                            target_worktree,
                            &tp,
                            &tracked_files,
                            &tracked_dirs,
                            "merge",
                        )?;
                    }
                }
            }
            let mg_guard = if !receipt.conflict_free_with_target && receipt.mergiraf_resolvable {
                Some(TempMergirafAttr::create()?)
            } else {
                None
            };
            let mut args: Vec<OsString> = Vec::new();
            if let Some(ref mg) = mg_guard {
                args.extend(mg.git_config_args());
            }
            args.extend(["merge".into(), "--no-edit".into(), receipt.final_head.clone().into()]);
            let out = run_git_rw(git_bin, Some(target_worktree), &args)?;
            if !out.status.success() {
                if resolve_worktree_gitdir(target_worktree)
                    .is_some_and(|gd| gd.join("MERGE_HEAD").symlink_metadata().is_ok())
                {
                    let _ = run_git_rw(git_bin, Some(target_worktree), ["merge", "--abort"]);
                }
                return Err(io::Error::other(format!(
                    "git merge failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
        }
        HarvestStrategy::ApplyWorkingDiff => {
            verify_target_worktree_ready_for_commit_harvest(git_bin, target_worktree)?;
            // Refuse unmerged conflicts in the source sandbox upfront (`git diff --cached` cannot
            // serialize stage 1/2/3 conflict entries cleanly).
            let src_unmerged =
                run_git_ro(git_bin, Some(&receipt.worktree_path), ["ls-files", "-u"])?;
            if !src_unmerged.status.success() || !src_unmerged.stdout.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "sandbox has unresolved merge conflicts; resolve them before harvest --apply",
                ));
            }
            // Refuse unstaged `160000` gitlink pointer changes (`git apply` without `--index`
            // silently skips `Subproject commit` hunks; staging or committing applies cleanly!).
            if let Ok(df) = run_git_ro(
                git_bin,
                Some(&receipt.worktree_path),
                ["diff-files", "--ignore-submodules=none", "-z"],
            ) && df.status.success()
            {
                let mut recs = df.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
                while let Some(meta) = recs.next() {
                    let _ = recs.next();
                    if meta.starts_with(b":160000 ") || meta.windows(8).any(|w| w == b" 160000 ") {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            "sandbox has unstaged submodule pointer changes; stage or commit the submodule in the sandbox first, or pass --merge",
                        ));
                    }
                }
            }

            let src_wt_gitdir = resolve_worktree_gitdir(&receipt.worktree_path);
            let hidden_dirty = find_dirty_hidden_index_flag_paths(
                git_bin,
                &receipt.worktree_path,
                src_wt_gitdir.as_deref(),
            )?;
            // Verify every hidden-flagged (`--assume-unchanged` / `--skip-worktree`) path is a
            // non-directory entry AND that `target_worktree` is still at the exact same base
            // `(mode, oid)` as the sandbox's index (preventing silent overwrite of diverged targets!).
            for (hp, is_present) in &hidden_dirty {
                ensure_parent_dirs_not_symlinked(target_worktree, hp, None)?;
                let src = receipt.worktree_path.join(hp);
                let dst = target_worktree.join(hp);
                if *is_present {
                    let sm = src.symlink_metadata()?;
                    if sm.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&sm) {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "sandbox hidden-flagged path '{}' was replaced by a directory; restore or commit before harvest --apply",
                                hp.display()
                            ),
                        ));
                    }
                    verify_untracked_source_readable(&src, 0)?;
                }
                let src_idx = lookup_single_index_entry(git_bin, &receipt.worktree_path, hp);
                let dst_idx = lookup_single_index_entry(git_bin, target_worktree, hp);
                if let Ok(dm_pre) = dst.symlink_metadata() {
                    if dm_pre.file_type().is_file() && dm_pre.len() > MAX_HARVEST_PATCH_BYTES {
                        return Err(io::Error::new(
                            ErrorKind::FileTooLarge,
                            format!(
                                "target entry '{}' exceeds 512 MiB rollback safety cap; commit in the sandbox instead",
                                dst.display()
                            ),
                        ));
                    }
                    let same_as_src = *is_present
                        && match (src.symlink_metadata(), dst.symlink_metadata()) {
                            (Ok(sm), Ok(dm))
                                if crate::sys::is_symlink_or_reparse(&sm)
                                    && crate::sys::is_symlink_or_reparse(&dm) =>
                            {
                                fs::read_link(&src).ok() == fs::read_link(&dst).ok()
                            }
                            (Ok(sm), Ok(dm))
                                if sm.file_type().is_file() && dm.file_type().is_file() =>
                            {
                                #[cfg(unix)]
                                let mode_eq = {
                                    use std::os::unix::fs::PermissionsExt;
                                    ((sm.permissions().mode() & 0o111) != 0)
                                        == ((dm.permissions().mode() & 0o111) != 0)
                                };
                                #[cfg(not(unix))]
                                let mode_eq = true;
                                mode_eq && files_equal_streaming(&src, &dst)
                            }
                            _ => false,
                        };
                    if !same_as_src && (src_idx.is_none() || src_idx != dst_idx) {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!(
                                "target path '{}' diverged from sandbox hidden-flag base; refusing overwrite",
                                dst.display()
                            ),
                        ));
                    }
                } else if !*is_present {
                    // Already absent in target -> idempotent no-op.
                } else if src_idx.is_some() && dst_idx.is_some() && src_idx != dst_idx {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "target path '{}' diverged from sandbox hidden-flag base; refusing overwrite",
                            dst.display()
                        ),
                    ));
                }
            }

            // Collect paths freed (deleted or renamed away) by the staged/unstaged patches, plus
            // any `git rm --cached` files that remain on disk in the sandbox (even if added to
            // `.gitignore`!), so `git rm --cached keep.db` and `git mv old new` + new `old` work!
            let freed_by_patch =
                collect_patch_deleted_paths(git_bin, &receipt.worktree_path, &receipt.base_head);
            let mut extra_kept_local: Vec<PathBuf> = Vec::new();
            let untracked_lookup: HashSet<&Path> =
                receipt.untracked_source_paths.iter().map(PathBuf::as_path).collect();
            for fp in &freed_by_patch {
                if !untracked_lookup.contains(fp.as_path())
                    && let Some(m) = lstat_without_symlink_ancestors(&receipt.worktree_path, fp)
                    && (crate::sys::is_symlink_or_reparse(&m) || m.file_type().is_file())
                {
                    ensure_parent_dirs_not_symlinked(target_worktree, fp, None)?;
                    verify_untracked_source_readable(&receipt.worktree_path.join(fp), 0)?;
                    extra_kept_local.push(fp.clone());
                }
            }

            // Pre-validate untracked paths AND ensure no existing destination in `target_worktree`
            // (not freed by the patch itself!) would be overwritten before touching `target_worktree`!
            for rel_p in &receipt.untracked_source_paths {
                ensure_parent_dirs_not_symlinked(target_worktree, rel_p, Some(&freed_by_patch))?;
                let src = receipt.worktree_path.join(rel_p);
                verify_untracked_source_readable(&src, 0)?;
                if freed_by_patch.contains(rel_p) {
                    continue;
                }
                let dst = target_worktree.join(rel_p);
                if let Ok(dm) = dst.symlink_metadata()
                    && let Ok(sm) = src.symlink_metadata()
                {
                    let identical = if crate::sys::is_symlink_or_reparse(&sm)
                        && crate::sys::is_symlink_or_reparse(&dm)
                    {
                        fs::read_link(&src).ok().map(|t| {
                            crate::sys::rebase_intra_tree_link_target(
                                t,
                                &receipt.worktree_path,
                                target_worktree,
                            )
                        }) == fs::read_link(&dst)
                            .ok()
                            .map(crate::sys::strip_windows_verbatim_prefix)
                    } else if sm.file_type().is_dir()
                        && dm.file_type().is_dir()
                        && !crate::sys::is_symlink_or_reparse(&sm)
                        && !crate::sys::is_symlink_or_reparse(&dm)
                    {
                        verify_untracked_dir_merge_compatible(
                            &src,
                            &dst,
                            &receipt.worktree_path,
                            target_worktree,
                            0,
                        )?;
                        true
                    } else if dm.file_type().is_dir()
                        && !crate::sys::is_symlink_or_reparse(&dm)
                        && !sm.file_type().is_dir()
                    {
                        is_dir_wholly_freed_by_patch(target_worktree, &dst, &freed_by_patch, 0)
                    } else {
                        sm.file_type().is_file()
                            && dm.file_type().is_file()
                            && files_equal_streaming(&src, &dst)
                    };
                    if !identical {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!(
                                "target already contains '{}' with different content; refusing overwrite",
                                dst.display()
                            ),
                        ));
                    }
                }
            }

            // Two-stage index + worktree patch (`staged.patch` with `git apply --index`, then
            // `unstaged.patch` with `git apply`) preserves `AD`, `MM`, `MD`, `RD`, `git rm --cached`,
            // AND staged/committed `160000` submodule pointer updates!
            let patch_scratch = TestScratchDir::create("harvest-patch")?;
            let staged_patch_path = patch_scratch.path().join("staged.patch");
            let unstaged_patch_path = patch_scratch.path().join("unstaged.patch");
            let staged_len = stream_git_diff_args_to_file(
                git_bin,
                &receipt.worktree_path,
                &[
                    "--cached",
                    "--binary",
                    "--submodule=short",
                    "--ignore-submodules=none",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    &receipt.base_head,
                ],
                &staged_patch_path,
            )?;
            let unstaged_len = stream_git_diff_args_to_file(
                git_bin,
                &receipt.worktree_path,
                &[
                    "--binary",
                    "--submodule=short",
                    "--ignore-submodules=none",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                ],
                &unstaged_patch_path,
            )?;

            let mut applied_staged = false;
            let mut applied_unstaged = false;
            if staged_len > 0 {
                let chk_out = run_git_ro(
                    git_bin,
                    Some(target_worktree),
                    [
                        OsString::from("apply"),
                        OsString::from("--check"),
                        OsString::from("--index"),
                        OsString::from("--binary"),
                        OsString::from("--whitespace=nowarn"),
                        staged_patch_path.as_os_str().to_os_string(),
                    ],
                )?;
                if !chk_out.status.success() {
                    return Err(io::Error::other(format!(
                        "git apply --check --index failed cleanly without modifying target: {}",
                        String::from_utf8_lossy(&chk_out.stderr).trim()
                    )));
                }
                let app_out = run_git_rw(
                    git_bin,
                    Some(target_worktree),
                    [
                        OsString::from("apply"),
                        OsString::from("--index"),
                        OsString::from("--binary"),
                        OsString::from("--whitespace=nowarn"),
                        staged_patch_path.as_os_str().to_os_string(),
                    ],
                )?;
                if !app_out.status.success() {
                    return Err(io::Error::other(format!(
                        "git apply --index failed: {}",
                        String::from_utf8_lossy(&app_out.stderr).trim()
                    )));
                }
                applied_staged = true;
            }
            if unstaged_len > 0 {
                let chk_u = run_git_ro(
                    git_bin,
                    Some(target_worktree),
                    [
                        OsString::from("apply"),
                        OsString::from("--check"),
                        OsString::from("--binary"),
                        OsString::from("--whitespace=nowarn"),
                        unstaged_patch_path.as_os_str().to_os_string(),
                    ],
                )?;
                if !chk_u.status.success() {
                    if applied_staged {
                        let _ = run_git_rw(
                            git_bin,
                            Some(target_worktree),
                            [
                                OsString::from("apply"),
                                OsString::from("-R"),
                                OsString::from("--index"),
                                OsString::from("--binary"),
                                OsString::from("--whitespace=nowarn"),
                                staged_patch_path.as_os_str().to_os_string(),
                            ],
                        );
                    }
                    return Err(io::Error::other(format!(
                        "git apply --check failed cleanly without modifying target: {}",
                        String::from_utf8_lossy(&chk_u.stderr).trim()
                    )));
                }
                let app_u = run_git_rw(
                    git_bin,
                    Some(target_worktree),
                    [
                        OsString::from("apply"),
                        OsString::from("--binary"),
                        OsString::from("--whitespace=nowarn"),
                        unstaged_patch_path.as_os_str().to_os_string(),
                    ],
                )?;
                if !app_u.status.success() {
                    if applied_staged {
                        let _ = run_git_rw(
                            git_bin,
                            Some(target_worktree),
                            [
                                OsString::from("apply"),
                                OsString::from("-R"),
                                OsString::from("--index"),
                                OsString::from("--binary"),
                                OsString::from("--whitespace=nowarn"),
                                staged_patch_path.as_os_str().to_os_string(),
                            ],
                        );
                    }
                    return Err(io::Error::other(format!(
                        "git apply failed: {}",
                        String::from_utf8_lossy(&app_u.stderr).trim()
                    )));
                }
                applied_unstaged = true;
            }

            let mut created_files: Vec<PathBuf> = Vec::new();
            let mut created_dirs: Vec<PathBuf> = Vec::new();
            let mut hidden_rollbacks: Vec<(PathBuf, SavedTargetEntry)> = Vec::new();
            let copy_res: io::Result<()> = (|| {
                // Sync verified `--assume-unchanged` / `--skip-worktree` entries with bounded
                // disk-streamed rollback, Windows `readonly` clearing, and error propagation!
                for (slot_idx, (hp, is_present)) in hidden_dirty.iter().enumerate() {
                    let src = receipt.worktree_path.join(hp);
                    let dst = target_worktree.join(hp);
                    let saved =
                        snapshot_target_entry_for_rollback(&dst, patch_scratch.path(), slot_idx)?;
                    hidden_rollbacks.push((dst.clone(), saved));
                    if *is_present {
                        let sm = src.symlink_metadata()?;
                        if let Some(p) = dst.parent() {
                            create_dirs_recorded(target_worktree, p, &mut created_dirs)?;
                        }
                        if dst.symlink_metadata().is_ok() {
                            unlink_file_clearing_readonly(&dst)?;
                        }
                        if crate::sys::is_symlink_or_reparse(&sm) {
                            let tgt = crate::sys::rebase_intra_tree_link_target(
                                fs::read_link(&src)?,
                                &receipt.worktree_path,
                                target_worktree,
                            );
                            create_untracked_symlink(Some(&src), &tgt, &dst)?;
                        } else {
                            copy_single_untracked_file(&src, &dst, &sm)?;
                        }
                    } else if dst.symlink_metadata().is_ok() {
                        unlink_file_clearing_readonly(&dst)?;
                    }
                }
                let mut deferred_symlinks: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
                for u_rel in receipt.untracked_source_paths.iter().chain(extra_kept_local.iter()) {
                    let src = receipt.worktree_path.join(u_rel);
                    let dst = target_worktree.join(u_rel);
                    let sm = src.symlink_metadata().map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!(
                                "untracked source file vanished during harvest: {}",
                                src.display()
                            ),
                        )
                    })?;
                    if let Some(p) = dst.parent() {
                        create_dirs_recorded(target_worktree, p, &mut created_dirs)?;
                    }
                    if crate::sys::is_symlink_or_reparse(&sm) {
                        let tgt = crate::sys::rebase_intra_tree_link_target(
                            fs::read_link(&src)?,
                            &receipt.worktree_path,
                            target_worktree,
                        );
                        deferred_symlinks.push((src, tgt, dst));
                    } else if sm.file_type().is_dir() {
                        copy_untracked_dir_recursive(
                            &receipt.worktree_path,
                            target_worktree,
                            &src,
                            &dst,
                            0,
                            &mut created_files,
                            &mut created_dirs,
                            &mut deferred_symlinks,
                        )?;
                    } else if sm.file_type().is_file() && dst.symlink_metadata().is_err() {
                        copy_single_untracked_file(&src, &dst, &sm)?;
                        created_files.push(dst);
                    }
                }
                for (orig_src, tgt, dst) in deferred_symlinks {
                    if dst.symlink_metadata().is_err() {
                        create_untracked_symlink(Some(&orig_src), &tgt, &dst)?;
                        created_files.push(dst);
                    }
                }
                Ok(())
            })();
            if let Err(copy_err) = copy_res {
                for f in created_files.iter().rev() {
                    let _ = unlink_file_clearing_readonly(f);
                }
                for (dst_hp, saved) in hidden_rollbacks.into_iter().rev() {
                    restore_saved_target_entry(&dst_hp, saved);
                }
                for d in created_dirs.iter().rev() {
                    let _ = fs::remove_dir(d);
                }
                if applied_unstaged {
                    let _ = run_git_rw(
                        git_bin,
                        Some(target_worktree),
                        [
                            OsString::from("apply"),
                            OsString::from("-R"),
                            OsString::from("--binary"),
                            OsString::from("--whitespace=nowarn"),
                            unstaged_patch_path.as_os_str().to_os_string(),
                        ],
                    );
                }
                if applied_staged {
                    let _ = run_git_rw(
                        git_bin,
                        Some(target_worktree),
                        [
                            OsString::from("apply"),
                            OsString::from("-R"),
                            OsString::from("--index"),
                            OsString::from("--binary"),
                            OsString::from("--whitespace=nowarn"),
                            staged_patch_path.as_os_str().to_os_string(),
                        ],
                    );
                }
                return Err(copy_err);
            }
        }
    }

    let head = run_git_ro(git_bin, Some(target_worktree), ["rev-parse", "HEAD"])?;
    Ok(String::from_utf8_lossy(&head.stdout).trim().to_string())
}

fn create_untracked_symlink(orig_src: Option<&Path>, tgt: &Path, dst: &Path) -> io::Result<()> {
    crate::sys::create_symlink_or_fallback(orig_src, tgt, dst)
}

fn is_dir_wholly_freed_by_patch(
    target_root: &Path,
    dir: &Path,
    freed_by_patch: &HashSet<PathBuf>,
    depth: usize,
) -> bool {
    if depth > 128 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else { return false };
    let mut count = 0usize;
    for ent in rd {
        let Ok(ent) = ent else { return false };
        count += 1;
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else { return false };
        let Ok(rel) = p.strip_prefix(target_root) else { return false };
        if m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m) {
            if !is_dir_wholly_freed_by_patch(target_root, &p, freed_by_patch, depth + 1) {
                return false;
            }
        } else if !freed_by_patch.contains(rel) {
            return false;
        }
    }
    count > 0
}

fn verify_untracked_source_readable(src: &Path, depth: usize) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory depth (> 128) during untracked pre-check",
        ));
    }
    let sm = src.symlink_metadata().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("untracked source file unavailable during harvest: {}", src.display()),
        )
    })?;
    if crate::sys::is_symlink_or_reparse(&sm) {
        let _ = fs::read_link(src)?;
    } else if sm.file_type().is_dir() {
        for ent in fs::read_dir(src)? {
            let ent = ent?;
            verify_untracked_source_readable(&ent.path(), depth + 1)?;
        }
    } else if sm.file_type().is_file() {
        let f = crate::sys::open_nonblocking_ro(src)?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("non-regular untracked source file: {}", src.display()),
            ));
        }
    } else {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("unsupported special untracked source file: {}", src.display()),
        ));
    }
    Ok(())
}

fn verify_untracked_dir_merge_compatible(
    src: &Path,
    dst: &Path,
    sandbox_root: &Path,
    target_root: &Path,
    depth: usize,
) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory depth (> 128) during untracked directory pre-check",
        ));
    }
    let dm_root = dst.symlink_metadata()?;
    if !dm_root.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&dm_root) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing to merge into symlinked or non-directory path '{}'", dst.display()),
        ));
    }
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        let sm = sp.symlink_metadata()?;
        let Ok(dm) = dp.symlink_metadata() else {
            continue;
        };
        if crate::sys::is_symlink_or_reparse(&sm) {
            let src_rebased = fs::read_link(&sp)
                .ok()
                .map(|t| crate::sys::rebase_intra_tree_link_target(t, sandbox_root, target_root));
            let dst_norm = fs::read_link(&dp).ok().map(crate::sys::strip_windows_verbatim_prefix);
            if !crate::sys::is_symlink_or_reparse(&dm) || src_rebased != dst_norm {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "target already contains '{}' with different symlink target; refusing overwrite",
                        dp.display()
                    ),
                ));
            }
        } else if sm.file_type().is_dir() {
            if !dm.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&dm) {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "target already contains non-directory or symlink '{}' colliding with directory",
                        dp.display()
                    ),
                ));
            }
            verify_untracked_dir_merge_compatible(&sp, &dp, sandbox_root, target_root, depth + 1)?;
        } else if sm.file_type().is_file()
            && (!dm.file_type().is_file() || !files_equal_streaming(&sp, &dp))
        {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "target already contains '{}' with different content; refusing overwrite",
                    dp.display()
                ),
            ));
        }
    }
    Ok(())
}

fn create_dirs_recorded(
    root: &Path,
    leaf_dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let Ok(rel) = leaf_dir.strip_prefix(root) else {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing directory creation outside target root '{}'", leaf_dir.display()),
        ));
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match cur.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                created_dirs.push(cur.clone());
            }
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m) => {}
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to write through symlinked or non-directory component '{}'",
                        cur.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn copy_single_untracked_file(src: &Path, dst: &Path, sm: &fs::Metadata) -> io::Result<()> {
    let mut rf = crate::sys::open_nonblocking_ro(src)?;
    if !rf.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("non-regular untracked source file: {}", src.display()),
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(sm.permissions().mode() & 0o0777).custom_flags(libc::O_NOFOLLOW);
    }
    let mut wf = opts.open(dst)?;
    if let Err(e) = io::copy(&mut rf, &mut wf).and_then(|_| wf.flush()) {
        drop(wf);
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    #[cfg(not(unix))]
    if sm.permissions().readonly()
        && let Ok(mut perms) = wf.metadata().map(|m| m.permissions())
    {
        perms.set_readonly(true);
        let _ = wf.set_permissions(perms);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_untracked_dir_recursive(
    source_root: &Path,
    target_root: &Path,
    src: &Path,
    dst: &Path,
    depth: usize,
    created_files: &mut Vec<PathBuf>,
    created_dirs: &mut Vec<PathBuf>,
    deferred_symlinks: &mut Vec<(PathBuf, PathBuf, PathBuf)>,
) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory depth (> 128) during untracked copy",
        ));
    }
    create_dirs_recorded(target_root, dst, created_dirs)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        let sm = fs::symlink_metadata(&sp)?;
        if crate::sys::is_symlink_or_reparse(&sm) {
            let tgt = crate::sys::rebase_intra_tree_link_target(
                fs::read_link(&sp)?,
                source_root,
                target_root,
            );
            deferred_symlinks.push((sp, tgt, dp));
        } else if sm.file_type().is_dir() {
            copy_untracked_dir_recursive(
                source_root,
                target_root,
                &sp,
                &dp,
                depth + 1,
                created_files,
                created_dirs,
                deferred_symlinks,
            )?;
        } else if sm.file_type().is_file() && dp.symlink_metadata().is_err() {
            copy_single_untracked_file(&sp, &dp, &sm)?;
            created_files.push(dp);
        }
    }
    Ok(())
}

struct TempMergirafAttr {
    _scratch: TestScratchDir,
    attr_file: PathBuf,
}

impl TempMergirafAttr {
    fn create() -> io::Result<Self> {
        let scratch = TestScratchDir::create("mergiraf-attr")?;
        let attr_file = scratch.path().join("gitattributes");
        fs::write(&attr_file, b"* merge=mergiraf\n")?;
        Ok(Self { _scratch: scratch, attr_file })
    }

    fn git_config_args(&self) -> [OsString; 6] {
        [
            "-c".into(),
            format!("core.attributesFile={}", self.attr_file.display()).into(),
            "-c".into(),
            "merge.mergiraf.name=mergiraf".into(),
            "-c".into(),
            "merge.mergiraf.driver=mergiraf merge --git %O %A %B -p %P".into(),
        ]
    }
}

pub fn which_in_path(stem: &str) -> Option<PathBuf> {
    let bin = format!("{stem}{}", std::env::consts::EXE_SUFFIX);
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(&bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
