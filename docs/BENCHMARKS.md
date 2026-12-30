# ZenTree Benchmarks

Measured on an AMD Ryzen 9 9950X3D (16C/32T, 256 GiB DDR5-5600, NVMe Btrfs, Fedora Linux `x86_64`) with release LTO binaries (`ztree 0.1.0`, `1.5 MiB` `gnu` / `1.6 MiB` static `musl`, `5.2 MiB` peak RSS). Shared vs. exclusive disk extents are kernel-verified via Linux `FS_IOC_FIEMAP` (`FIEMAP_EXTENT_SHARED`).

## Sandbox Spin-Up & Exclusive Disk Usage

| Workload | Stock `git worktree` + env unpack | `ztree new` (`ficlone-cow`) | Speedup | Stock Exclusive Disk | `ztree` Exclusive Disk |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **1.04 GiB Python + Node monorepo** (`.venv` + `node_modules`, 2,464 files) | 1,133.5 ms | **53.5 ms** | **21.2x** | 1,036.1 MB | **3.1 KB** (`329,452x` less) |
| **387 MiB Python + native wheels** (`.venv`, 752 files) | 94.3 ms (page cache) / 408.8 ms (cold) | **28.4 ms** | **3.3x - 14.4x** | 387.3 MB | **969 B** (`399,709x` less) |
| **Clean Rust/Go/C repository** (no `.venv` / `node_modules`) | 22.4 ms | **20.8 ms** | **1.1x** | ~36 KB | **~36 KB** |

For a 16-agent parallel coding swarm on the 1.04 GiB monorepo, stock worktrees + unpacked environments allocate **16.6 GB** of duplicate blocks and spend **18.1 seconds** unpacking; `ztree` provisions all 16 isolated sandboxes in **< 0.9 seconds** while consuming **~50 KB** of exclusive disk blocks until an agent actually mutates a file inside `.venv` or `node_modules`.

## Lifecycle, Memory, & Binary Footprint

| Metric | Measured Value |
| :--- | ---: |
| Stripped binary size (`x86_64-unknown-linux-gnu` / pure-static `musl`) | **1.5 MiB / 1.6 MiB** |
| Peak resident memory (`ztree --verify` end-to-end CoW + Attic restore) | **5.2 MiB RSS** |
| `ztree status` across 7 active sandboxes (including single-pass `/proc` fd guard) | **36.9 ms** |
| 64-agent concurrent swarm (`new` + edit + `harvest` + `close` + Attic verify) | **0 lock failures, 0 lost bytes** |

## Reproducing Locally

Run the built-in self-contained benchmark on a synthetic `.venv` repository or pass any local Git repository path:

```sh
ztree --bench
ztree --bench /path/to/your/repo
ztree --bench --json /path/to/your/repo
```
