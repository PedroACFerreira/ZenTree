//! Pure, mathematically checkable lifecycle state machine for `ZenTree` sandboxes.
//!
//! Every destructive filesystem action in `confinement` requires a linear capability token
//! (`UnlinkSandboxPermit` or `CompactBuildPermit`) whose constructor is private to this module.
//! The transition predicates here match the Z3 SMT proof in `tests/z3_invariants.rs` 1-for-1.

/// Observed, uncached runtime facts about a worktree prior to any lifecycle action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxFacts {
    /// Authenticated NH-SipHash lease exists and marks this sandbox as `ztree`-created.
    pub managed: bool,
    /// For `gc` auto-sweeps: sandbox path physically resides inside `~/.cache/ztree/workspaces`.
    pub inside_registry_root: bool,
    /// Current `O_NOFOLLOW` `(st_dev, st_ino)` of sandbox root matches the lease's creation tuple.
    pub root_identity_matches_lease: bool,
    /// Sandbox path is NOT a protected system, `$HOME`, `~/.cache/kache`, `/tmp`, or main repo path.
    pub path_unprotected: bool,
    /// Owner process `(boot_id, owner_pid, proc_start_ticks)` is still alive.
    pub owner_alive: bool,
    /// Count of live user processes holding `cwd` or open `fd` inside the sandbox (`0` = idle).
    pub open_proc_refs: u32,
    /// Unstaged tracked modifications or deletions exist (`git status --porcelain=v1 -z`).
    pub has_dirty_tracked: bool,
    /// Staged index modifications exist (`git status --porcelain=v1 -z`).
    pub has_staged: bool,
    /// Untracked non-ignored files exist (`??` in `git status --porcelain=v1 -z -uall`).
    pub has_untracked: bool,
    /// `HEAD` or worktree refs contain commits unreachable from permanent trunk/remote branches.
    pub has_unmerged_commits: bool,
    /// In-progress `rebase`, `merge`, `cherry-pick`, `bisect`, or worktree stash exists.
    pub has_git_state_or_stash: bool,
    /// Lease TTL has expired (`now >= created_at + ttl_secs` and `ttl_secs > 0`).
    pub ttl_expired: bool,
}

impl SandboxFacts {
    /// True whenever unlinking the sandbox without an Attic snapshot could lose user/agent work.
    #[inline]
    pub const fn has_precious_work(&self) -> bool {
        self.has_dirty_tracked
            || self.has_staged
            || self.has_untracked
            || self.has_unmerged_commits
            || self.has_git_state_or_stash
    }

    /// Common structural precondition before *any* file deletion or build compaction may touch disk.
    #[inline]
    pub const fn is_quiescent_and_confined(&self) -> bool {
        self.managed
            && self.root_identity_matches_lease
            && self.path_unprotected
            && !self.owner_alive
            && self.open_proc_refs == 0
            && !self.has_git_state_or_stash
    }
}

/// Proof of an `fsync`-verified Attic quarantine snapshot on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtticVerification {
    /// `commits.bundle` written, `git bundle verify` passed, and `fsync`ed (or no unmerged commits).
    pub bundle_synced_and_verified: bool,
    /// `dirty.tar.zst` + `manifest.nul` written, XXH64 verified, and `fsync`ed (or tree was clean).
    pub tar_synced_and_verified: bool,
    /// `meta.json` + NH-SipHash `meta.sig` written and parent `attic/<id>` directory `fsync`ed.
    pub metadata_mac_and_dir_synced: bool,
}

impl AtticVerification {
    #[inline]
    pub const fn satisfies(&self, facts: &SandboxFacts) -> bool {
        if !facts.has_precious_work() {
            return true;
        }
        let need_bundle = facts.has_unmerged_commits || facts.has_git_state_or_stash;
        let need_tar = facts.has_dirty_tracked
            || facts.has_staged
            || facts.has_untracked
            || facts.has_git_state_or_stash;
        (!need_bundle || self.bundle_synced_and_verified)
            && (!need_tar || self.tar_synced_and_verified)
            && self.metadata_mac_and_dir_synced
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefuseReason {
    UnmanagedExternalWorktree,
    OutsideRegistryForAutoGc,
    RootIdentityMismatch,
    ProtectedPath,
    OwnerProcessAlive,
    LiveOpenProcessRefs(u32),
    ActiveGitSequencerState,
    TtlNotExpired,
    AtticSnapshotIncomplete,
    NotVerifiedRegenerableCache,
    CrossDeviceMountOrForeignOwner,
    ContainsTrackedGitFiles,
}

impl RefuseReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UnmanagedExternalWorktree => {
                "worktree was not created by ztree (external worktrees are read-only)"
            }
            Self::OutsideRegistryForAutoGc => {
                "sandbox lies outside ~/.cache/ztree/workspaces (never auto-swept by gc)"
            }
            Self::RootIdentityMismatch => {
                "sandbox root (st_dev, st_ino) no longer matches creation lease"
            }
            Self::ProtectedPath => "target path is a protected user, system, kache, or /tmp path",
            Self::OwnerProcessAlive => "sandbox owner process lease is still active",
            Self::LiveOpenProcessRefs(_) => {
                "one or more live processes still hold cwd or open descriptors inside sandbox"
            }
            Self::ActiveGitSequencerState => {
                "sandbox has an in-progress git rebase, merge, cherry-pick, revert, or bisect; finish or abort it first"
            }
            Self::TtlNotExpired => "sandbox lease TTL has not expired yet",
            Self::AtticSnapshotIncomplete => {
                "dirty or unmerged work was not fsync-verified in Attic; refusing unlink"
            }
            Self::NotVerifiedRegenerableCache => {
                "directory lacks verified CACHEDIR.TAG or regenerable cache marker"
            }
            Self::CrossDeviceMountOrForeignOwner => {
                "entry crosses filesystem st_dev/mount boundary or is owned by another uid"
            }
            Self::ContainsTrackedGitFiles => {
                "directory contains tracked Git files; refusing build-cache compaction"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseStage1Plan {
    /// Clean, fully merged, quiescent managed sandbox: safe to unlink directly.
    ReadyToUnlinkClean,
    /// Contains dirty, untracked, or unmerged work: caller MUST snapshot to Attic before stage 2.
    RequiresAtticSnapshotFirst,
}

/// Linear capability token proving Invariant 1 (Attic-Before-Unlink + Quiescent + Confined).
pub struct UnlinkSandboxPermit {
    _private: (),
}

/// Linear capability token proving Invariant 2 (Quiescent + Confined + Verified Regenerable Dir).
pub struct CompactBuildPermit {
    _private: (),
}

fn check_common_gates(facts: &SandboxFacts, is_auto_gc: bool) -> Result<(), RefuseReason> {
    if !facts.managed {
        return Err(RefuseReason::UnmanagedExternalWorktree);
    }
    if is_auto_gc && !facts.inside_registry_root {
        return Err(RefuseReason::OutsideRegistryForAutoGc);
    }
    if !facts.path_unprotected {
        return Err(RefuseReason::ProtectedPath);
    }
    if !facts.root_identity_matches_lease {
        return Err(RefuseReason::RootIdentityMismatch);
    }
    if facts.owner_alive {
        return Err(RefuseReason::OwnerProcessAlive);
    }
    if facts.open_proc_refs > 0 {
        return Err(RefuseReason::LiveOpenProcessRefs(facts.open_proc_refs));
    }
    if facts.has_git_state_or_stash {
        return Err(RefuseReason::ActiveGitSequencerState);
    }
    if is_auto_gc && !facts.ttl_expired {
        return Err(RefuseReason::TtlNotExpired);
    }
    Ok(())
}

/// Evaluates Stage 1 of `ztree close` or `ztree gc`: determines whether an Attic snapshot is
/// required or whether the action must be refused outright.
pub fn plan_close_or_gc(
    facts: &SandboxFacts,
    is_auto_gc: bool,
) -> Result<CloseStage1Plan, RefuseReason> {
    check_common_gates(facts, is_auto_gc)?;
    if facts.has_precious_work() {
        Ok(CloseStage1Plan::RequiresAtticSnapshotFirst)
    } else {
        Ok(CloseStage1Plan::ReadyToUnlinkClean)
    }
}

/// Stage 2 gate: issues an `UnlinkSandboxPermit` ONLY when all safety & Attic invariants hold.
pub fn authorize_sandbox_unlink(
    facts: &SandboxFacts,
    is_auto_gc: bool,
    attic: Option<&AtticVerification>,
) -> Result<UnlinkSandboxPermit, RefuseReason> {
    check_common_gates(facts, is_auto_gc)?;
    if facts.has_precious_work() {
        let Some(v) = attic else {
            return Err(RefuseReason::AtticSnapshotIncomplete);
        };
        if !v.satisfies(facts) {
            return Err(RefuseReason::AtticSnapshotIncomplete);
        }
    }
    Ok(UnlinkSandboxPermit { _private: () })
}

/// Candidate build-cache facts for `ztree compact` (Invariant 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateCacheDirFacts {
    /// Directory name & marker match the strict regenerable allowlist (`target` + `CACHEDIR.TAG`,
    /// `.pytest_cache` + marker, `.ruff_cache` + `CACHEDIR.TAG`, `.mypy_cache` + `CACHEDIR.TAG`,
    /// `.next/cache`, `.turbo/cache`).
    pub verified_regenerable_marker: bool,
    /// `st_dev` matches sandbox root `st_dev` and `st_uid == euid()`.
    pub same_dev_and_owner: bool,
    /// Zero tracked Git files exist anywhere under this candidate directory prefix.
    pub zero_tracked_git_files: bool,
}

/// Issues a `CompactBuildPermit` for one regenerable build directory inside a quiescent sandbox.
pub fn authorize_build_compaction(
    sandbox: &SandboxFacts,
    only_registry_root: bool,
    dir: &CandidateCacheDirFacts,
) -> Result<CompactBuildPermit, RefuseReason> {
    if !sandbox.managed {
        return Err(RefuseReason::UnmanagedExternalWorktree);
    }
    if only_registry_root && !sandbox.inside_registry_root {
        return Err(RefuseReason::OutsideRegistryForAutoGc);
    }
    if !sandbox.path_unprotected {
        return Err(RefuseReason::ProtectedPath);
    }
    if !sandbox.root_identity_matches_lease {
        return Err(RefuseReason::RootIdentityMismatch);
    }
    if sandbox.owner_alive {
        return Err(RefuseReason::OwnerProcessAlive);
    }
    if sandbox.open_proc_refs > 0 {
        return Err(RefuseReason::LiveOpenProcessRefs(sandbox.open_proc_refs));
    }
    if sandbox.has_git_state_or_stash {
        return Err(RefuseReason::ActiveGitSequencerState);
    }
    if !dir.same_dev_and_owner {
        return Err(RefuseReason::CrossDeviceMountOrForeignOwner);
    }
    if !dir.zero_tracked_git_files {
        return Err(RefuseReason::ContainsTrackedGitFiles);
    }
    if !dir.verified_regenerable_marker {
        return Err(RefuseReason::NotVerifiedRegenerableCache);
    }
    Ok(CompactBuildPermit { _private: () })
}
