# ZenTree Architecture

`ZenTree` (`ztree` / `zwt`) is a ~1.5 MiB single-binary Rust sandbox manager (`memmap2` + `libc` on Unix; zero runtime crates on Windows beyond `memmap2`) engineered for parallel coding agents and developer worktrees.

## 1. Storage Layout & `/tmp` Confinement

`ztree` never modifies repository internals carelessly and never writes to `/tmp`, `/private/tmp`, `/dev/shm`, or `/run/shm`. All registry, lease, Attic, and optional telemetry state lives in private user directories (`0700` dirs, `0600` files):

```text
~/.cache/ztree/                    (or %LOCALAPPDATA%\ztree on Windows)
├── workspaces/<repo_id>/<name>/   # Default sandbox worktrees outside the repo tree
├── attic/<attic_id>/              # Authenticated Zstd snapshots + git bundles before unlink
│   ├── meta.bin                   # ZTRATT01 NH-SipHash-2-4 authenticated manifest
│   ├── dirty.tar.zst              # Modified, staged, & untracked working-tree payload
│   ├── deleted.zst                # NUL-delimited tracked deletion list
│   ├── modules.tar.zst            # Initialized submodule gitdirs (when present)
│   └── commits.bundle             # Unmerged commit graph (git bundle)
└── v1/
    ├── ztree.key                  # 256-bit OS CSPRNG secret (0600)
    ├── leases/<workspace_id>.lease# ZTRLSE01 signed sandbox lease records
    ├── clean_stamps/              # Sub-millisecond .git mtime clean-worktree memoization
    └── stats.bin                  # Opt-in 4 KiB memory-mapped local telemetry counters
```

## 2. Sub-30ms Copy-on-Write Provisioning (`src/cow.rs`, `src/ops.rs`)

1. **Decoupled Git registration:** When no `post-checkout` hook is active, `ztree new` registers the worktree under `repo_lock` with `git worktree add --no-checkout` (~1 ms), writes a provisional `ZTRLSE01` lease record in VFS cache, releases `repo_lock`, and materializes tracked files in parallel via `git checkout -f -q HEAD` so 64+ concurrent workers never serialize on `repo_lock`.
2. **Zero-copy environment reflinks:** Untracked gitignored directories (`.venv`, `venv`, `node_modules`, `.pnpm-store`, `.pixi`, `.conda`, `.uv-cache`, `vendor`) are verified via a zero-subprocess `.gitignore` fast-path (with `git check-ignore --no-index -z --stdin` fallback) and cloned via:
   - **Linux:** Multi-threaded `openat` + `ioctl(FICLONE)` across Btrfs, XFS, and bcachefs (`copy_file_range` isolated fallback on ext4/NFS).
   - **macOS:** APFS directory `clonefile(2)` resolved dynamically via `dlsym` (preserving compatibility with older macOS releases and HFS+/ExFAT volumes).
   - **Windows & BSD:** Isolated directory + file copy with deferred intra-tree link rebasing (`ERROR_PRIVILEGE_NOT_HELD`, FAT32, ExFAT, and SMB safe).
3. **In-place `.venv` relocation:** `.venv/bin/*` Python shebangs (respecting 124-byte legacy Linux `< 5.1` / OpenBSD kernel `BINPRM_BUF_SIZE` caps via `#!/bin/sh` trampolines), activation scripts, and editable `.pth` / `.egg-link` / `__editable__*.py` files are atomically rewritten via copy-on-write temp-and-rename so the donor `.venv` never mutates.

## 3. Attic-Before-Unlink & Formal Invariants (`src/attic.rs`, `src/attic_zstd.rs`)

Before `ztree close` or `ztree gc` unlinks any sandbox directory, `gather_sandbox_facts` inspects:
- Byte-exact `git status --porcelain=v1 -z --untracked-files=all` output (preserving leading spaces and control bytes),
- Unmerged index stages (`1..=3`), `assume-unchanged` / `skip-worktree` drift (`DIRC` v2..=v4 binary parser),
- Populated `160000` gitlinks, `.git/worktrees/<id>/modules`, `refs/worktree/*`, active sequencer markers, and unignored nested `.git` repositories (including inside `.venv` / `node_modules` and non-searchable `0400` folders),
- Unmerged commits ahead of the target branch or `HEAD`.

If any item is non-empty, `create_verified_attic_snapshot` streams a pure-Rust RFC 8878 Zstandard archive + `git bundle`, flushes file and directory descriptors, **decompresses and verifies the archive back in memory**, checks pre- vs. post-snapshot worktree fingerprints to catch concurrent mid-close edits, and signs `meta.bin` (`ZTRATT01`) before deletion proceeds. These invariants are machine-checked in `tests/z3_invariants.rs`.

## 4. Descriptor-Confined Deletion & Live Process Guards (`src/confinement.rs`, `src/lease.rs`)

- **No symlink escape:** `remove_dir_confined` opens every subdirectory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verifies `(st_dev, st_ino)` matches `fstatat` on the parent descriptor, and deletes children via `unlinkat`. Symlinks and Windows reparse points are unlinked as links without ever descending into targets.
- **PID-reuse-proof liveness:** Leases store `(owner_pid, boot_id_hash, proc_start_ticks)` alongside a single-pass `O(log N)` `/proc` open-descriptor and mount-namespace translator (`ProcRefSnapshot`), preventing `ztree compact`, `ztree close`, and `ztree gc` from sweeping directories held open by host or container processes.
