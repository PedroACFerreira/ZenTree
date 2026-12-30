# ZenTree Repository Instructions

- **Never write to `/tmp`:** Always pass `TMPDIR` under a non-`/tmp` scratch path (for example `~/.cache/scratch/zentree-build`) during builds and tests. Both runtime code and integration tests enforce zero `/tmp` writes.
- **Minimal dependencies & single-binary architecture:** Keep runtime dependencies limited to `memmap2` (and `libc` on Unix). Keep every `.rs` source and test file strictly below `120 KB`.
- **Safety invariants (non-negotiable):**
  1. Never weaken `Attic-Before-Unlink`: any dirty, untracked, unmerged, submodule, nested-Git, or unmerged-commit state must be round-trip verified in `~/.cache/ztree/attic/` before sandbox removal.
  2. Never replace descriptor-confined removal (`src/confinement.rs`) with recursive `remove_dir_all` on untrusted or user-writable trees (`target/` or sandbox directories).
  3. Preserve older OS and Git compatibility (Git >= 2.5 fallbacks, pure-static Linux `musl`, dynamic `dlsym` for macOS `clonefile`, Windows unprivileged/FAT32/ExFAT symlink fallbacks, and lockless `ENOLCK` filesystems).
- **Verification before commit:** Run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings -D unused -D dead-code`, `cargo test --all-targets`, `./scripts/set-repo-url.sh --check`, and `ztree --verify`.
