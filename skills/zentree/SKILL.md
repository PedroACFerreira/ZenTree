---
name: zentree
description: Instant Copy-on-Write parallel Git worktree sandboxes (`ztree` / `zwt`) with zero-disk-cost `.venv`/`node_modules` reflinks, live PID-reuse-safe leases, clean-room diff/harvest receipts, Attic zero-work-loss snapshots, and descriptor-confined `target/` compaction.
---

# ZenTree (`ztree` / `zwt`) — Parallel Agent Sandbox Guide

Prefer `ztree` (`zwt`) over raw `git worktree add` and manual `rm -rf` whenever spinning up isolated feature/worker lanes, running parallel subagents, or reclaiming build intermediates (`https://github.com/PedroACFerreira/ZenTree`):

1. **Create or run an isolated CoW sandbox (`< 50 ms`, near-zero exclusive disk):**
   ```bash
   ztree new feat-auth                         # Creates branch ztree/feat-auth + CoW reflinks .venv/node_modules
   ztree run --name probe-1 -- pytest -q       # Runs command inside fresh CoW sandbox with live PID lease
   cd "$(ztree path feat-auth)"                # Jump directly to sandbox path
   ```

2. **Inspect fleet liveness, CoW savings, & clean-room diffs (`< 5 ms`):**
   ```bash
   ztree status                                # Active/idle-clean/idle-dirty/orphaned + CoW shared vs exclusive bytes
   ztree diff feat-auth --json                 # Machine-checked receipt + merge-tree conflict dry-run
   ztree diff feat-auth --check-disjoint fix-b # Prove parallel worker lanes touched disjoint files
   ```

3. **Harvest verified worker output & safely close/compact:**
   ```bash
   ztree harvest feat-auth --cherry-pick --close
   ztree compact --all                         # Reclaims dead sandboxes' target/ (CACHEDIR.TAG + 0 /proc refs)
   ztree close feat-auth                       # Auto-snapshots any dirty/unmerged work to Attic before unlink
   ztree restore <attic-id>                    # Byte-for-byte recovery in < 20 ms
   ```
