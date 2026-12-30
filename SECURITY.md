# Security Policy

## Threat Model & Safety Boundaries

`ZenTree` (`ztree` / `zwt`) creates, inspects, harvests, compacts, and closes parallel Git worktree sandboxes for developers and autonomous coding-agent swarms. Data preservation and filesystem confinement take priority over speed:

- **Attic-Before-Unlink zero-work-loss guarantee (`src/attic.rs`, `src/attic_zstd.rs`, `src/ops.rs`):** `ztree close` and `ztree gc` never delete a sandbox with uncommitted changes, untracked files, unmerged index stages (`1..=3`), populated submodules, nested Git repositories (even inside ignored `.venv`/`node_modules` directories or `+r,-x` `0400` folders), worktree-scoped refs (`refs/worktree/*`), or unmerged commits without first writing, flushing, round-trip reading back, and authenticating a Zstandard (RFC 8878) snapshot under `~/.cache/ztree/attic/<attic_id>/` (`0700`/`0600`). Pre- and post-snapshot worktree fingerprints detect concurrent edits mid-close and abort deletion rather than losing bytes.
- **Descriptor-confined deletion (`src/confinement.rs`):** `ztree compact`, `ztree close`, and `ztree gc` walk directory trees exclusively via `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `(st_dev, st_ino)` child verification + `unlinkat` on Unix (and reparse-point-aware `FILE_ATTRIBUTE_REPARSE_POINT` handle confinement on Windows). Hostile symlinks or junctions inside `target/` or a sandbox pointing at external volumes or directories are unlinked as links without ever traversing into their targets. `ztree compact` additionally requires a valid `CACHEDIR.TAG` signature inside `target/` and zero open process references.
- **Refusal of `/tmp` and volatile RAM `tmpfs` paths (`src/sys.rs`, `src/confinement.rs`):** `ztree` and `scripts/install.sh` refuse workspace, cache, and scratch paths resolving into `/tmp`, `/private/tmp`, `/dev/shm`, or `/run/shm`, preventing symlink pre-creation races and RAM `tmpfs` exhaustion on multi-user workstations.
- **PID-reuse-proof leases & container/bind-mount `/proc` awareness (`src/lease.rs`):** Sandbox leases record `(owner_pid, boot_id_hash, proc_start_ticks)` and verify open file descriptors, memory maps, and working directories across Linux `/proc/<pid>/{fd,maps,cwd,mountinfo}` (translating both container mount namespaces and host `mount --bind` aliases), macOS `proc_pidinfo`, FreeBSD `procstat`, NetBSD, and illumos so active sandboxes are never reaped prematurely.
- **Keyed state authentication (`ztree.key`, `src/auth.rs`):** Lease records (`ZTRLSE01`), Attic manifests (`ZTRATT01`), clean-worktree mtime stamps, and telemetry headers are authenticated with a 128-bit NH-SipHash-2-4 MAC keyed by a `0600` user-private 256-bit OS CSPRNG secret (`getrandom` / `arc4random_buf` / `BCryptGenRandom`). Tampered or foreign cache files are rejected cleanly.
- **SHA-256-verified GitHub Release updates (`src/self_update.rs`):** `ztree --update` and the 24-hour background auto-updater (enabled for standalone user-writable installs, skipped automatically for package managers, Cargo `target/` builds, CI, and tests; configurable via `ztree --auto-update on|off|status` or `ZTREE_NO_AUTO_UPDATE=1`) fetch `SHA256SUMS` over HTTPS (enforcing TLS 1.2+), verify the full 256-bit FIPS 180-4 SHA-256 digest in pure safe Rust before unpacking inside a `0700` staging directory, reject archive symlinks/reparse points/path traversal, smoke-test `--ztree-version` (falling back automatically from `gnu` to static `musl` on older glibc hosts), and atomically swap binaries.
- **Zero telemetry exfiltration (`src/stats.rs`):** Opt-in local counters (`ztree --telemetry on`, `~/.cache/ztree/v1/stats.bin`, `0600`) live strictly in a local 4 KiB memory-mapped file and never open network sockets or record paths, branch names, or repository contents.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/PedroACFerreira/ZenTree/security/advisories/new) on `PedroACFerreira/ZenTree` rather than opening a public issue. Include reproduction steps and the output of `ztree --ztree-version`. You can expect an initial response within 72 hours.
