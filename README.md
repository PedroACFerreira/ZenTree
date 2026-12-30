<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="ZenTree" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**Instant Copy-on-Write Git worktree sandboxes for parallel coding agents.**

[![ci](https://github.com/PedroACFerreira/ZenTree/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenTree/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenTree)](https://github.com/PedroACFerreira/ZenTree/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-blue)](#credits-and-license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="ZenTree vs stock git worktree + environment unpack: 1.04 GiB Python + Node monorepo spins up in 53.5 ms vs 1,133.5 ms (21.2x faster) with 3.1 KB exclusive disk vs 1.04 GB; 16 parallel agent sandboxes use 50 KB exclusive disk vs 16.6 GB." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

`ztree` (alias `zwt`) is a `~1.5 MiB` standalone Rust binary that provisions isolated Git worktrees outside your repository (`~/.cache/ztree/workspaces/<repo_id>/<name>`) with zero-copy filesystem reflinks (`ioctl(FICLONE)` on Linux Btrfs/XFS/bcachefs, `clonefile(2)` on macOS APFS, and safe isolated fallbacks everywhere else), relocates `.venv` shebangs and editable installs in place, tracks live process leases so active sandboxes are never reaped, harvests verified diffs cleanly, and snapshots any dirty or unmerged state to an authenticated Zstandard Attic before unlinking a single file.

- **Millisecond sandboxes with near-zero exclusive disk.** Spinning up an isolated worktree with a `1.04 GiB` `.venv` + `node_modules` drops from `1.13 s` and `1.04 GB` of duplicate blocks to **`53.5 ms`** and **`3.1 KB`** of exclusive disk (`28.4 ms` and `969 B` on a `387 MiB` Python environment). Sixteen parallel coding agents share `99.9997%` of dependency blocks (`~50 KB` total exclusive disk instead of `16.6 GB`).
- **Attic-Before-Unlink zero-work-loss guarantee.** Closing or garbage-collecting a sandbox with uncommitted edits, untracked files, unmerged index stages, submodules, nested Git repos, or unmerged commits writes and round-trip verifies a keyed RFC 8878 Zstandard snapshot + `git bundle` in `~/.cache/ztree/attic/` before unlinking, recoverable byte for byte via `ztree restore <attic-id>`.
- **Built for massive swarms and every OS.** PID-reuse-safe `(pid, boot_id, start_ticks)` leases, single-pass `/proc` open-descriptor and container/bind-mount guards, `openat(O_NOFOLLOW)` descriptor-confined `target/` compaction, pure-static Linux `musl` builds for older Debian/RHEL kernels (`>= 3.2`), dynamic macOS `clonefile` lookup, and Windows 7 through 11 PowerShell/Win32 support.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenTree/main/scripts/install.sh | bash
```

This installs `ztree` and `zwt` into `~/.local/bin` while leaving your `git` binary untouched. To also wire `git-ztree`, `git-zwt`, and coding-agent skills (Claude Code, Codex, Cursor, Grok Build, OpenCode, Aider, Raptor), pass `--auto`:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenTree/main/scripts/install.sh | bash -s -- --auto
```

On Windows (`x86_64` or `ARM64`, Windows 7 SP1 through Windows 11), run in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenTree/main/scripts/install.ps1 | iex
```

Or build from source with Cargo (Rust `1.89+`):

```sh
cargo install --locked --git https://github.com/PedroACFerreira/ZenTree zentree
```

Prebuilt binaries for Linux (`x86_64` and `aarch64`, both static `musl` and `gnu`), macOS 11+ (`arm64` and `x86_64`), and Windows (`x86_64` and `aarch64`) are attached to each [release](https://github.com/PedroACFerreira/ZenTree/releases). Standalone installs check GitHub Releases in the background at most once every 24 hours and verify `SHA256SUMS` before atomic replacement (toggle anytime with `ztree --auto-update on|off|status` or `ZTREE_NO_AUTO_UPDATE=1`).

## Quick tour

```sh
# Create a Copy-on-Write sandbox or run a command inside one with a live PID lease
ztree new feat-auth
ztree run --name test-shard-1 -- pytest -q
cd "$(ztree path feat-auth)"

# Inspect fleet liveness, kernel FIEMAP shared vs exclusive bytes, and disjoint diffs
ztree status
ztree diff feat-auth --check-disjoint fix-billing --json

# Harvest verified commits cleanly, compact stale Rust target/ dirs, or restore from Attic
ztree harvest feat-auth --cherry-pick --close
ztree compact --all
ztree attic list
ztree restore <attic-id>

# Diagnostics, self-verification, benchmarks, local telemetry, and self-update
ztree --doctor
ztree --verify
ztree --bench
ztree --telemetry on
ztree --update
```

## Benchmarks

| Workload | Stock `git worktree` + unpack | `ztree` 0.1.0 | Speedup | Exclusive Disk (`ztree` vs Stock) |
| :--- | ---: | ---: | ---: | ---: |
| `1.04 GiB` Python + Node monorepo (`2,464` files) | 1,133.5 ms | **53.5 ms** | **21.2x** | **3.1 KB** vs 1.04 GB (`329,452x` less) |
| `387 MiB` Python + native wheels (`752` files) | 408.8 ms cold / 94.3 ms warm | **28.4 ms** | **14.4x / 3.3x** | **969 B** vs 387.3 MB (`399,709x` less) |
| Clean Rust/Go/C repo (`0` heavy env dirs) | 22.4 ms | **20.8 ms** | **1.1x** | ~36 KB vs ~36 KB |
| 16-agent parallel swarm (`1.04 GiB` monorepo) | 18.14 s | **0.86 s** | **21.2x** | **50 KB** vs 16.6 GB |

Measured on AMD Ryzen 9 9950X3D (NVMe Btrfs, Fedora Linux `x86_64`, `5.2 MiB` peak RSS), verified by kernel `FS_IOC_FIEMAP` shared-extent flags and 23 integration, confinement, 64-worker swarm, and formal state-bijection test suites. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full methodology.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="How ZenTree works: 28-54 ms CoW reflinks, clean-room merge-tree diff and harvest, and Attic-Before-Unlink Zstd recovery." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **Decoupled worktree registration & CoW environment reflinks.** `ztree new` registers the Git worktree under a fast sharded lock (`--no-checkout`), checks out tracked files in parallel, reflinks gitignored `.venv` / `node_modules` trees via `ioctl(FICLONE)` or `clonefile(2)`, and rewrites Python shebangs and editable `.pth` links without mutating your donor environment.
2. **Clean-room diff receipts & AST-aware conflict previews.** `ztree diff` and `ztree harvest` compute conflict dry-runs in memory via `git merge-tree` (plus `mergiraf` when installed) and prove pairwise file disjointness across concurrent worker lanes before applying changes.
3. **Descriptor-confined cleanup & Attic snapshots.** `ztree compact`, `ztree close`, and `ztree gc` walk directories via `openat(O_NOFOLLOW | O_DIRECTORY)` + `(st_dev, st_ino)` checks so symlinks can never escape, check live `/proc` descriptors across host and container mount namespaces, and verify an authenticated RFC 8878 Zstandard snapshot in `~/.cache/ztree/attic/` before deleting dirty worktrees.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) for binary wire formats and safety invariants.

## Companion tools

`ZenTree` pairs naturally with [ZenGit](https://github.com/PedroACFerreira/ZenGit) (`zgit`, millisecond `git log -S` / `-G` history search), `ZenGrep` (`zrg`), `ZenFind` (`zf`), `ZenMap` (`zmap`), and `mergiraf`, pre-warming companion indexes asynchronously in a bounded 4-slot background pool when present.

## Credits and license

Created by Pedro Ferreira. Dual-licensed under [MIT](LICENSE-MIT) or [The Unlicense](UNLICENSE) ([COPYING](COPYING)).
