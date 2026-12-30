mod common;

#[cfg(unix)]
use std::process::Command;
use std::{fs, path::PathBuf};

#[test]
fn disjoint_scope_conflict_dryrun_mergiraf_ast_harvest_and_git_companion() {
    let env = common::TestEnv::new("harvest-mergiraf");

    // 1. Disjoint vs overlapping scope checks between two sandboxes (`a1` and `a2`):
    let a1 = PathBuf::from(env.run_ok(&["new", "a1", "--owner-pid", "0", "--no-warm"]).trim());
    let a2 = PathBuf::from(env.run_ok(&["new", "a2", "--owner-pid", "0", "--no-warm"]).trim());

    fs::write(a1.join("mod_a.rs"), b"pub fn a() -> u32 { 10 }\n").unwrap();
    env.git(&a1, &["add", "mod_a.rs"]);
    env.git(&a1, &["commit", "-q", "-m", "add mod_a"]);

    fs::write(a2.join("mod_b.rs"), b"pub fn b() -> u32 { 20 }\n").unwrap();
    env.git(&a2, &["add", "mod_b.rs"]);
    env.git(&a2, &["commit", "-q", "-m", "add mod_b"]);

    // Disjoint files -> exits 0 with `disjoint_ok: true`!
    let disj_ok = env.run_ok(&["diff", "a1", "--check-disjoint", "a2", "--json"]);
    assert!(disj_ok.contains("\"disjoint_ok\":true"), "disj_ok: {disj_ok}");

    // Now touch `mod_a.rs` inside `a2` as well -> `--check-disjoint` MUST exit non-zero!
    fs::write(a2.join("mod_a.rs"), b"pub fn a() -> u32 { 999 }\n").unwrap();
    let overlap_out = env.run_err(&["diff", "a1", "--check-disjoint", "a2", "--json"]);
    let overlap_stdout = String::from_utf8_lossy(&overlap_out.stdout);
    assert!(overlap_stdout.contains("\"disjoint_ok\":false"), "stdout: {overlap_stdout}");
    fs::remove_file(a2.join("mod_a.rs")).unwrap();

    // 2. Verify `harvest --cherry-pick` refuses if sandbox ALSO has uncommitted edits alongside commits!
    fs::write(a1.join("uncommitted_extra.txt"), b"dont-forget-me").unwrap();
    env.run_err(&["harvest", "a1", "--cherry-pick"]);
    fs::remove_file(a1.join("uncommitted_extra.txt")).unwrap();

    // Dirty/staged changes in target `main` MUST block `harvest` without destroying staged work!
    fs::write(env.repo_dir.join("staged_in_main.txt"), b"precious-staged-main").unwrap();
    env.git(&env.repo_dir, &["add", "staged_in_main.txt"]);
    env.run_err(&["harvest", "a1", "--cherry-pick"]);
    assert_eq!(
        fs::read(env.repo_dir.join("staged_in_main.txt")).unwrap(),
        b"precious-staged-main",
        "harvest refusal must NEVER wipe staged changes in target worktree!"
    );
    env.git(&env.repo_dir, &["reset", "-q", "HEAD", "--", "staged_in_main.txt"]);
    fs::remove_file(env.repo_dir.join("staged_in_main.txt")).unwrap();

    // Clean committed sandbox -> `harvest a1 --cherry-pick --close` integrates cleanly into `main`!
    let harv_a1 = env.run_ok(&["harvest", "a1", "--cherry-pick", "--close", "--json"]);
    assert!(harv_a1.contains("\"closed\":true"), "harv_a1: {harv_a1}");
    assert_eq!(fs::read(env.repo_dir.join("mod_a.rs")).unwrap(), b"pub fn a() -> u32 { 10 }\n");
    assert!(!a1.exists());

    // Telemetry opt-in (`ZTREE_NO_STATS=0` override) -> `list` -> `reset` -> `--stats` must record `1` then reset cleanly to `0`!
    env.ztree_cmd().env("ZTREE_NO_STATS", "0").args(["--telemetry", "on"]).status().unwrap();
    env.ztree_cmd().env("ZTREE_NO_STATS", "0").args(["list"]).output().unwrap();
    let stats_one = String::from_utf8_lossy(
        &env.ztree_cmd()
            .env("ZTREE_NO_STATS", "0")
            .args(["--stats", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(stats_one.contains("\"total_calls\":1"), "stats_one: {stats_one}");
    env.ztree_cmd().env("ZTREE_NO_STATS", "0").args(["--telemetry", "reset"]).status().unwrap();
    let stats_zero = String::from_utf8_lossy(
        &env.ztree_cmd()
            .env("ZTREE_NO_STATS", "0")
            .args(["--stats", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        stats_zero.contains("\"total_calls\":0"),
        "telemetry reset must not self-increment stats.bin: {stats_zero}"
    );
    env.ztree_cmd().env("ZTREE_NO_STATS", "0").args(["--telemetry", "off"]).status().unwrap();

    // 3. Test true conflict rejection (`git merge-tree --write-tree`) leaving `main` 100% clean,
    //    AND test `mergiraf` AST-aware structural merge when adjacent Rust items collide textually!
    let base_rs =
        b"pub struct Calc;\n\nimpl Calc {\n    pub fn base_fn() -> i32 {\n        0\n    }\n}\n";
    fs::write(env.repo_dir.join("src/lib.rs"), base_rs).unwrap();
    env.git(&env.repo_dir, &["add", "src/lib.rs"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "calc base"]);

    let ast_sb =
        PathBuf::from(env.run_ok(&["new", "ast-sb", "--owner-pid", "0", "--no-warm"]).trim());
    let conflict_sb =
        PathBuf::from(env.run_ok(&["new", "conflict-sb", "--owner-pid", "0", "--no-warm"]).trim());

    // Advance `main` by adding `left_fn` inside `impl Calc` right after `base_fn`:
    let main_rs = b"pub struct Calc;\n\nimpl Calc {\n    pub fn base_fn() -> i32 {\n        0\n    }\n\n    pub fn left_fn() -> i32 {\n        11\n    }\n}\n";
    fs::write(env.repo_dir.join("src/lib.rs"), main_rs).unwrap();
    env.git(&env.repo_dir, &["add", "src/lib.rs"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "main adds left_fn"]);

    // In `ast-sb`, add a DIFFERENT method `right_fn` at the exact same insertion line in `impl Calc`
    // (a classic textual Git conflict that `mergiraf` resolves cleanly via Rust AST!):
    let right_rs = b"pub struct Calc;\n\nimpl Calc {\n    pub fn base_fn() -> i32 {\n        0\n    }\n\n    pub fn right_fn() -> i32 {\n        22\n    }\n}\n";
    fs::write(ast_sb.join("src/lib.rs"), right_rs).unwrap();
    env.git(&ast_sb, &["add", "src/lib.rs"]);
    env.git(&ast_sb, &["commit", "-q", "-m", "ast-sb adds right_fn"]);

    if zentree::git_ops::which_in_path("mergiraf").is_some() {
        let ast_diff = env.run_ok(&["diff", "ast-sb", "--json"]);
        assert!(
            ast_diff.contains("\"mergiraf_resolvable\":true")
                || ast_diff.contains("\"conflict_free\":true"),
            "mergiraf should resolve sibling Rust impl methods cleanly: {ast_diff}"
        );
        env.run_ok(&["harvest", "ast-sb", "--cherry-pick", "--close"]);
        let merged_src = fs::read_to_string(env.repo_dir.join("src/lib.rs")).unwrap();
        assert!(merged_src.contains("fn left_fn") && merged_src.contains("fn right_fn"));
    }

    // In `conflict-sb`, mutate `base_fn` body incompatibly while `main` also mutates `base_fn` body -> TRUE unresolvable conflict!
    let main_conflict =
        b"pub struct Calc;\n\nimpl Calc {\n    pub fn base_fn() -> i32 {\n        777\n    }\n}\n";
    fs::write(env.repo_dir.join("src/lib.rs"), main_conflict).unwrap();
    env.git(&env.repo_dir, &["add", "src/lib.rs"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "main mutates base_fn"]);

    let sb_conflict =
        b"pub struct Calc;\n\nimpl Calc {\n    pub fn base_fn() -> i32 {\n        888\n    }\n}\n";
    fs::write(conflict_sb.join("src/lib.rs"), sb_conflict).unwrap();
    env.git(&conflict_sb, &["add", "src/lib.rs"]);
    env.git(&conflict_sb, &["commit", "-q", "-m", "sb mutates base_fn incompatibly"]);

    env.run_err(&["harvest", "conflict-sb", "--cherry-pick"]);
    // Verify `main` working tree has ZERO conflict markers and ZERO dirty files!
    let main_st = env.git(&env.repo_dir, &["status", "--porcelain=v1"]);
    assert!(main_st.stdout.is_empty(), "main must remain 100% clean after aborted dry-run!");

    // 4. Verify `git-ztree` / `zwt` companion alias & `ZTREE_BYPASS=1` loop-prevention!
    #[cfg(unix)]
    {
        let bin_dir = env.scratch.path().join("companion-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let zbin = PathBuf::from(env!("CARGO_BIN_EXE_ztree"));
        std::os::unix::fs::symlink(&zbin, bin_dir.join("zwt")).unwrap();
        std::os::unix::fs::symlink(&zbin, bin_dir.join("git-ztree")).unwrap();

        let path_with_bin =
            format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());
        let zwt_out = Command::new(bin_dir.join("zwt"))
            .current_dir(&env.repo_dir)
            .env("PATH", &path_with_bin)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .args(["list", "--json"])
            .output()
            .unwrap();
        assert!(zwt_out.status.success());

        let git_sub = Command::new("git")
            .current_dir(&env.repo_dir)
            .env("PATH", &path_with_bin)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .args(["ztree", "list", "--json"])
            .output()
            .unwrap();
        assert!(
            git_sub.status.success(),
            "git ztree list failed: {}",
            String::from_utf8_lossy(&git_sub.stderr)
        );

        // Verify `ZTREE_BYPASS=1` refuses direct `ztree` execution with exit code 2:
        let bypass_out = Command::new(&zbin)
            .current_dir(&env.repo_dir)
            .env("ZTREE_BYPASS", "1")
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .args(["list"])
            .output()
            .unwrap();
        assert_eq!(bypass_out.status.code(), Some(2));

        // Verify `ztree run sh -c 'echo "$1 $2"' _ -- --nocapture` forwards `-- --nocapture` intact
        // AND `ztree run --name` with missing value exits 2 without panicking!
        let bad_run = env.run_err(&["run", "--name"]);
        assert_eq!(bad_run.status.code(), Some(2));
        let fwd_out = env.run_ok(&[
            "run",
            "--rm",
            "--no-warm",
            "sh",
            "-c",
            "printf '%s|%s' \"$1\" \"$2\"",
            "sh",
            "--",
            "--nocapture",
        ]);
        assert!(fwd_out.contains("--|--nocapture"), "fwd_out: {fwd_out}");

        // 5. Verify Git < 2.38 / < 2.36 legacy Debian/Ubuntu fallbacks (`ZTREE_TEST_LEGACY_GIT=1`):
        let leg_list = env
            .ztree_cmd()
            .env("ZTREE_TEST_LEGACY_GIT", "1")
            .args(["list", "--json"])
            .output()
            .unwrap();
        assert!(leg_list.status.success());
        let leg_diff = env
            .ztree_cmd()
            .env("ZTREE_TEST_LEGACY_GIT", "1")
            .args(["diff", "conflict-sb", "--json"])
            .output()
            .unwrap();
        assert!(leg_diff.status.success());
        let leg_diff_s = String::from_utf8_lossy(&leg_diff.stdout);
        assert!(
            leg_diff_s.contains("\"conflict_free\":false") && leg_diff_s.contains("src/lib.rs"),
            "legacy 3-arg merge-tree fallback must detect src/lib.rs conflict: {leg_diff_s}"
        );

        // 6. Verify failing `post-checkout` hook rolls back `ztree new` completely (`0` orphan branch/worktree):
        use std::os::unix::fs::PermissionsExt;
        let hooks_dir = env.repo_dir.join(".git/hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook_path = hooks_dir.join("post-checkout");
        fs::write(&hook_path, b"#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = env.run_err(&["new", "hook-fail-sb", "--no-warm"]);
        fs::remove_file(&hook_path).unwrap();
        let br_check = Command::new("git")
            .current_dir(&env.repo_dir)
            .args(["show-ref", "--verify", "--quiet", "refs/heads/ztree/hook-fail-sb"])
            .status()
            .unwrap();
        assert!(
            !br_check.success(),
            "rollback_worktree must delete ztree/hook-fail-sb when post-checkout hook fails!"
        );
    }
}

#[test]
fn sixty_four_worktree_concurrent_agent_swarm_zero_lock_contention_and_zero_work_loss() {
    let env = common::TestEnv::new("swarm-64");

    // Seed a realistic `.venv` so all 64 workers exercise concurrent CoW cloning + Git worktrees + leases!
    let pkg_dir = env.repo_dir.join(".venv/lib/python3/site-packages/swarm_pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let blob = vec![0x7au8; 64 * 1024];
    for k in 0..8 {
        fs::write(pkg_dir.join(format!("mod_{k}.so")), &blob).unwrap();
    }

    // Launch 64 sandboxes in parallel 8-worker waves (respecting 8-thread workstation cap!)
    let total_workers = 64usize;
    let worker_ids: Vec<usize> = (0..total_workers).collect();
    for chunk in worker_ids.chunks(8) {
        std::thread::scope(|s| {
            for &idx in chunk {
                let env_ref = &env;
                s.spawn(move || {
                    let name = format!("swarm-{idx:02}");
                    let sb = PathBuf::from(
                        env_ref
                            .run_ok(&["new", &name, "--owner-pid", "0", "--ttl", "1", "--no-warm"])
                            .trim(),
                    );
                    fs::write(
                        sb.join(format!("worker_{idx:02}.txt")),
                        format!("payload-from-worker-{idx:02}\n"),
                    )
                    .unwrap();
                    fs::create_dir_all(sb.join("target")).unwrap();
                    fs::write(
                        sb.join("target/CACHEDIR.TAG"),
                        zentree::confinement::CACHEDIR_TAG_SIGNATURE,
                    )
                    .unwrap();
                    fs::write(sb.join("target/tmp.rlib"), vec![0x11u8; 4096]).unwrap();

                    // Even-indexed workers (32) commit cleanly; odd-indexed workers (32) leave dirty untracked work
                    // so `gc` MUST quarantine all 32 odd workers into the Attic automatically!
                    if idx % 2 == 0 {
                        env_ref.git(&sb, &["add", &format!("worker_{idx:02}.txt")]);
                        env_ref.git(&sb, &["commit", "-q", "-m", &format!("worker {idx}")]);
                    }
                });
            }
        });
    }

    // Concurrent status & list reads across all 64 sandboxes (zero `.git/index.lock` contention!):
    std::thread::scope(|s| {
        for _ in 0..8 {
            let env_ref = &env;
            s.spawn(move || {
                let js = env_ref.run_ok(&["list", "--json"]);
                assert!(js.contains("\"count\":65"), "64 sandboxes + 1 primary = 65: {js}");
            });
        }
    });

    // Harvest all 32 even-indexed workers CONCURRENTLY across 8 threads (proving `with_repo_git_mutation_lock`!):
    let even_ids: Vec<usize> = (0..total_workers).step_by(2).collect();
    for chunk in even_ids.chunks(8) {
        std::thread::scope(|s| {
            for &idx in chunk {
                let env_ref = &env;
                s.spawn(move || {
                    let name = format!("swarm-{idx:02}");
                    env_ref.run_ok(&["harvest", &name, "--cherry-pick"]);
                });
            }
        });
    }

    #[cfg(target_os = "linux")]
    {
        // Compact build caches across all 64 sandboxes in one sweep:
        let comp_js = env.run_ok(&["compact", "--all", "--json"]);
        assert!(comp_js.contains("\"sandboxes_compacted\":64"), "comp_js: {comp_js}");

        // Sleep 1.15s so the 1-second TTL expires, then run `ztree gc --json`:
        std::thread::sleep(std::time::Duration::from_millis(1150));
        let gc_js = env.run_ok(&["gc", "--json"]);
        assert!(
            gc_js.contains("\"reaped\":64"),
            "expected all 64 expired sandboxes swept: {gc_js}"
        );
        assert!(
            gc_js.contains("\"attic_snapshots\":32"),
            "expected all 32 dirty sandboxes quarantined to Attic: {gc_js}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        // On non-Linux OSes without system-wide `/proc` FD visibility, bulk `compact --all` / `gc`
        // fail closed while explicit named `compact <name>` and `close <name>` work concurrently:
        env.run_err(&["compact", "--all", "--json"]);
        env.run_err(&["gc", "--json"]);
        std::thread::scope(|s| {
            for t in 0..8usize {
                let env_ref = &env;
                s.spawn(move || {
                    for k in 0..8usize {
                        let name = format!("swarm-{}", t * 8 + k);
                        env_ref.run_ok(&["compact", &name, "--json"]);
                        env_ref.run_ok(&["close", &name, "--json"]);
                    }
                });
            }
        });
    }

    let attic_js = env.run_ok(&["attic", "list", "--json"]);
    assert!(attic_js.contains("\"count\":32"), "expected 32 Attic snapshots: {attic_js}");
}

#[test]
fn rename_disjoint_incremental_harvest_new_race_shared_commit_and_legacy_3arg_edges() {
    let env = common::TestEnv::new("edge-swarm-races");

    // 1. Concurrent `ztree new race-box` across 8 threads: exactly 1 wins, 7 fail cleanly,
    //    and the winner's sandbox is NEVER deleted by a loser's rollback!
    let wins = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            let env_ref = &env;
            let wins_ref = &wins;
            s.spawn(move || {
                let out =
                    env_ref.ztree_cmd().args(["new", "race-box", "--no-warm"]).output().unwrap();
                if out.status.success() {
                    wins_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(std::sync::atomic::Ordering::SeqCst), 1);
    let race_path = PathBuf::from(env.run_ok(&["path", "race-box"]).trim());
    assert!(race_path.join(".git").exists(), "winning sandbox must remain intact!");
    env.run_ok(&["close", "race-box", "--delete-branch"]);

    // 2. Committed rename (`git mv`) caught by `--check-disjoint`, AND incremental second `harvest`!
    let ren_a = PathBuf::from(env.run_ok(&["new", "ren-a", "--no-warm"]).trim());
    let ren_b = PathBuf::from(env.run_ok(&["new", "ren-b", "--no-warm"]).trim());
    env.git(&ren_a, &["mv", "src/lib.rs", "src/renamed_lib.rs"]);
    env.git(&ren_a, &["commit", "-q", "-m", "rename lib"]);
    fs::write(ren_b.join("src/lib.rs"), b"pub fn peer_edit() {}\n").unwrap();
    let disj_err = env.run_err(&["diff", "ren-a", "--check-disjoint", "ren-b", "--json"]);
    let disj_stdout = String::from_utf8_lossy(&disj_err.stdout);
    assert!(
        disj_stdout.contains("\"disjoint_ok\":false") && disj_stdout.contains("src/lib.rs"),
        "committed rename old path must collide with peer touching src/lib.rs: {disj_stdout}"
    );
    env.run_ok(&["close", "ren-b", "--delete-branch"]);
    env.run_ok(&["close", "ren-a", "--delete-branch"]);

    // Incremental 2-step `harvest --cherry-pick` on a live sandbox:
    let inc_sb = PathBuf::from(env.run_ok(&["new", "inc-sb", "--no-warm"]).trim());
    fs::write(inc_sb.join("step1.txt"), b"step1\n").unwrap();
    env.git(&inc_sb, &["add", "step1.txt"]);
    env.git(&inc_sb, &["commit", "-q", "-m", "step 1"]);
    env.run_ok(&["harvest", "inc-sb", "--cherry-pick"]);
    // Re-running immediately is an idempotent no-op:
    env.run_ok(&["harvest", "inc-sb", "--cherry-pick"]);
    // Adding commit #2 in the SAME live sandbox harvests ONLY commit #2 cleanly!
    fs::write(inc_sb.join("step2.txt"), b"step2\n").unwrap();
    env.git(&inc_sb, &["add", "step2.txt"]);
    env.git(&inc_sb, &["commit", "-q", "-m", "step 2"]);
    env.run_ok(&["harvest", "inc-sb", "--cherry-pick"]);
    assert!(env.repo_dir.join("step1.txt").is_file() && env.repo_dir.join("step2.txt").is_file());
    env.run_ok(&["close", "inc-sb", "--delete-branch"]);

    // 3. Shared commit between two ephemeral `ztree/*` sandboxes (`--exclude=ztree/*` ensures
    //    NEITHER treats the other ephemeral branch as merged into trunk!):
    let sh1 = PathBuf::from(env.run_ok(&["new", "shared-1", "--no-warm"]).trim());
    fs::write(sh1.join("shared_only.txt"), b"ephemeral-commit\n").unwrap();
    env.git(&sh1, &["add", "shared_only.txt"]);
    env.git(&sh1, &["commit", "-q", "-m", "ephemeral commit"]);
    let sh_oid =
        String::from_utf8_lossy(&env.git(&sh1, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    let _sh2 =
        PathBuf::from(env.run_ok(&["new", "shared-2", "--base", &sh_oid, "--no-warm"]).trim());
    let c1 = env.run_ok(&["close", "shared-1", "--delete-branch", "--json"]);
    let c2 = env.run_ok(&["close", "shared-2", "--delete-branch", "--json"]);
    assert!(!c1.contains("\"attic_id\":null"), "shared-1 must snapshot unmerged commit: {c1}");
    assert!(!c2.contains("\"attic_id\":null"), "shared-2 must snapshot unmerged commit: {c2}");

    // 4. Legacy Git < 2.38 3-arg `merge-tree`: clean remote `git rm` is conflict-free, while
    //    conflicting binary edits are flagged as conflicts!
    let rm_sb = PathBuf::from(env.run_ok(&["new", "legacy-rm", "--no-warm"]).trim());
    env.git(&rm_sb, &["rm", "-q", "step1.txt"]);
    env.git(&rm_sb, &["commit", "-q", "-m", "cleanly delete step1"]);
    let rm_diff = env
        .ztree_cmd()
        .env("ZTREE_TEST_FORCE_LEGACY_GIT", "1")
        .args(["diff", "legacy-rm", "--json"])
        .output()
        .unwrap();
    assert!(rm_diff.status.success());
    let rm_js = String::from_utf8_lossy(&rm_diff.stdout);
    assert!(
        rm_js.contains("\"conflict_free\":true"),
        "clean remote git rm on Git < 2.38 must NOT be a false-positive conflict: {rm_js}"
    );
    env.run_ok(&["close", "legacy-rm", "--delete-branch"]);

    // Conflicting binary blob under `ZTREE_TEST_FORCE_LEGACY_GIT=1`:
    fs::write(env.repo_dir.join("blob.bin"), b"\x00\x01\x02BASE\x00").unwrap();
    env.git(&env.repo_dir, &["add", "blob.bin"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "add binary base"]);
    let bin_sb = PathBuf::from(env.run_ok(&["new", "legacy-bin", "--no-warm"]).trim());
    fs::write(env.repo_dir.join("blob.bin"), b"\x00\x01\x02TRUNK_A\x00").unwrap();
    env.git(&env.repo_dir, &["add", "blob.bin"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "trunk binary edit"]);
    fs::write(bin_sb.join("blob.bin"), b"\x00\x01\x02SANDBOX_B\x00").unwrap();
    fs::write(bin_sb.join("clean_companion.txt"), b"clean-side-file\n").unwrap();
    env.git(&bin_sb, &["add", "blob.bin", "clean_companion.txt"]);
    env.git(&bin_sb, &["commit", "-q", "-m", "sandbox binary edit"]);
    let bin_diff = env
        .ztree_cmd()
        .env("ZTREE_TEST_FORCE_LEGACY_GIT", "1")
        .args(["diff", "legacy-bin", "--json"])
        .output()
        .unwrap();
    let bin_js = String::from_utf8_lossy(&bin_diff.stdout);
    assert!(
        bin_js.contains("\"conflict_free\":false")
            && bin_js.contains("blob.bin")
            && !bin_js.contains("\"conflict_files\":[\"blob.bin\",\"clean_companion.txt\"]"),
        "conflicting binary blobs on Git < 2.38 must flag ONLY blob.bin, not clean_companion.txt: {bin_js}"
    );
    env.run_ok(&["close", "legacy-bin", "--delete-branch"]);
}

#[test]
fn precious_env_secrets_sparse_checkout_sigpipe_and_checked_out_branch_guards() {
    let env = common::TestEnv::new("precious-sparse-guards");

    // 1. Add `.gitignore` ignoring `.env*` and `secrets/`:
    //    - `.env.example` is a safe template -> sandbox stays CLEAN!
    //    - `.env` and `secrets/prod.key` are precious gitignored secrets -> archived into Attic!
    fs::write(env.repo_dir.join(".gitignore"), b".env*\nsecrets/\n").unwrap();
    fs::create_dir_all(env.repo_dir.join("sparse_dir")).unwrap();
    fs::write(env.repo_dir.join("sparse_dir/excluded.txt"), b"sparse-content\n").unwrap();
    env.git(&env.repo_dir, &["add", ".gitignore", "sparse_dir/excluded.txt"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "add gitignore and sparse dir"]);

    let tmpl_sb = PathBuf::from(env.run_ok(&["new", "tmpl-clean", "--no-warm"]).trim());
    fs::write(tmpl_sb.join(".env.example"), b"API_KEY=placeholder\n").unwrap();
    let tmpl_close = env.run_ok(&["close", "tmpl-clean", "--delete-branch", "--json"]);
    assert!(
        tmpl_close.contains("\"attic_id\":null"),
        "safe .env.example template should close cleanly without Attic: {tmpl_close}"
    );

    let sec_sb = PathBuf::from(env.run_ok(&["new", "secret-env", "--no-warm"]).trim());
    fs::write(sec_sb.join(".env"), b"OPENAI_API_KEY=sk-live-precious\n").unwrap();
    fs::create_dir_all(sec_sb.join("secrets")).unwrap();
    fs::write(sec_sb.join("secrets/prod.key"), b"PRIVATE-KEY-BYTES\n").unwrap();
    env.git(&sec_sb, &["commit", "--allow-empty", "-q", "-m", "checkpoint"]);
    let sec_close = env.run_ok(&["close", "secret-env", "--delete-branch", "--json"]);
    assert!(
        !sec_close.contains("\"attic_id\":null"),
        "gitignored .env and secrets/ MUST be snapshotted into Attic: {sec_close}"
    );
    let attic_id =
        sec_close.split("\"attic_id\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();

    // `git gc --prune=now` in parent repo MUST NOT invalidate incremental bundle or base pin,
    // and relative `--into` MUST work across multiple restores!
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);
    let rel_base = env.scratch.path().join("rel-cwd");
    fs::create_dir_all(&rel_base).unwrap();
    let r1 = env
        .ztree_cmd()
        .current_dir(&rel_base)
        .args(["attic", "restore", &attic_id, "--into", "./restored-1"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "r1: {:?}", r1);
    assert_eq!(
        fs::read_to_string(rel_base.join("restored-1/.env")).unwrap(),
        "OPENAI_API_KEY=sk-live-precious\n"
    );
    assert_eq!(
        fs::read_to_string(rel_base.join("restored-1/secrets/prod.key")).unwrap(),
        "PRIVATE-KEY-BYTES\n"
    );
    // Second restore after another `git gc --prune=now` proves `refs/ztree-attic*` remained pinned!
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);
    let r2 = env
        .ztree_cmd()
        .current_dir(&rel_base)
        .args(["attic", "restore", &attic_id, "--into", "./restored-2"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "r2: {:?}", r2);
    env.run_ok(&["attic", "drop", &attic_id]);

    // 2. Sparse-checkout (`skip-worktree` `S` on excluded files) + clean `assume-unchanged` MUST close clean,
    //    while modified `assume-unchanged` MUST snapshot into Attic!
    let sp_sb = PathBuf::from(env.run_ok(&["new", "sparse-clean", "--no-warm"]).trim());
    env.git(&sp_sb, &["sparse-checkout", "init", "--no-cone"]);
    env.git(&sp_sb, &["sparse-checkout", "set", "README.md", ".gitignore"]);
    assert!(!sp_sb.join("sparse_dir/excluded.txt").exists());
    env.git(&sp_sb, &["update-index", "--assume-unchanged", "README.md"]);
    let sp_close = env.run_ok(&["close", "sparse-clean", "--delete-branch", "--json"]);
    assert!(
        sp_close.contains("\"attic_id\":null"),
        "clean sparse-checkout + clean assume-unchanged must NOT false-trigger Attic: {sp_close}"
    );

    let au_sb = PathBuf::from(env.run_ok(&["new", "au-dirty", "--no-warm"]).trim());
    env.git(&au_sb, &["update-index", "--assume-unchanged", "README.md"]);
    fs::write(au_sb.join("README.md"), b"secretly-modified-under-assume-unchanged\n").unwrap();
    let au_close = env.run_ok(&["close", "au-dirty", "--delete-branch", "--json"]);
    assert!(
        !au_close.contains("\"attic_id\":null"),
        "modified assume-unchanged file MUST be caught and archived into Attic: {au_close}"
    );

    // 3. Checked-out-elsewhere branch guard: if `ztree/shared-br` is detached in sandbox and
    //    checked out in primary repo, `ztree close --delete-branch` MUST NOT delete the active branch!
    let br_sb = PathBuf::from(env.run_ok(&["new", "shared-br", "--no-warm"]).trim());
    env.git(&br_sb, &["checkout", "--detach", "-q"]);
    env.git(&env.repo_dir, &["checkout", "-q", "ztree/shared-br"]);
    env.run_ok(&["close", "shared-br", "--delete-branch"]);
    let active_br = env.git(&env.repo_dir, &["symbolic-ref", "--short", "HEAD"]);
    assert_eq!(String::from_utf8_lossy(&active_br.stdout).trim(), "ztree/shared-br");
    let rev_ok = env.git(&env.repo_dir, &["rev-parse", "--verify", "refs/heads/ztree/shared-br"]);
    assert!(
        !String::from_utf8_lossy(&rev_ok.stdout).trim().is_empty(),
        "checked-out branch must remain intact!"
    );
    env.git(&env.repo_dir, &["checkout", "-q", "main"]);

    // 4. `SIGPIPE` clean termination (`ztree --doctor` into an immediately closed stdout pipe):
    #[cfg(unix)]
    {
        use std::process::Stdio;
        let mut child = env
            .ztree_cmd()
            .arg("--doctor")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take()); // Close read end immediately!
        let out = child.wait_with_output().unwrap();
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err_s.contains("panicked") && !err_s.contains("Broken pipe"),
            "SIGPIPE must never panic: {err_s}"
        );
    }

    // 5. Round 7 regressions:
    //    (a) Nested precious secret (`config/prod.pem`) inside pattern-ignored `config/` is archived;
    //    (b) Untracked nested `git init subrepo` (with unborn HEAD!) is archived & restored;
    //    (c) Default `ztree close` (keeping branch) + `ztree restore` re-attaches `ztree/<name>`;
    //    (d) `ZTREE_TEST_FORCE_LEGACY_GIT=1` `ztree close` succeeds cleanly on Git < 2.16 fallback;
    //    (e) `harvest --cherry-pick` rejects merge commits upfront without moving target HEAD;
    //    (f) `--check-disjoint=a,b` equals-syntax parses peers without stealing `b` as `<name>`.
    fs::write(env.repo_dir.join(".gitignore"), b".env*\nsecrets/\nconfig/\n").unwrap();
    env.git(&env.repo_dir, &["add", ".gitignore"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "ignore config dir"]);

    let r7_sb = PathBuf::from(env.run_ok(&["new", "r7-box", "--no-warm"]).trim());
    fs::create_dir_all(r7_sb.join("config")).unwrap();
    fs::write(r7_sb.join("config/prod.pem"), b"-----BEGIN PRIVATE KEY-----\n").unwrap();
    let subrepo = r7_sb.join("subrepo");
    fs::create_dir_all(&subrepo).unwrap();
    env.git(&subrepo, &["init", "-q"]);
    fs::write(subrepo.join("unborn.txt"), b"unborn-subrepo-work\n").unwrap();

    // Default `close` WITHOUT `--delete-branch`: keeps `ztree/r7-box` AND legacy `--ignored` fallback!
    let r7_close_out = env
        .ztree_cmd()
        .env("ZTREE_TEST_FORCE_LEGACY_GIT", "1")
        .args(["close", "r7-box", "--json"])
        .output()
        .unwrap();
    assert!(r7_close_out.status.success(), "r7_close_out: {:?}", r7_close_out);
    let r7_close = String::from_utf8_lossy(&r7_close_out.stdout);
    assert!(
        !r7_close.contains("\"attic_id\":null"),
        "nested config/prod.pem + unborn subrepo MUST trigger Attic snapshot: {r7_close}"
    );
    let r7_attic =
        r7_close.split("\"attic_id\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let r7_rest = env.run_ok(&["restore", &r7_attic, "--json"]);
    assert!(
        r7_rest.contains("\"branch\":\"ztree/r7-box\""),
        "default close + restore must re-attach existing ztree/r7-box branch: {r7_rest}"
    );
    let r7_path = PathBuf::from(env.run_ok(&["path", "r7-box"]).trim());
    assert_eq!(
        fs::read_to_string(r7_path.join("config/prod.pem")).unwrap(),
        "-----BEGIN PRIVATE KEY-----\n"
    );
    assert!(
        r7_path.join("subrepo/.git/HEAD").is_file() && r7_path.join("subrepo/unborn.txt").is_file(),
        "unborn nested git subrepo must round-trip through Attic!"
    );
    // Clean up restored dirty artifacts so we can close `r7-box`:
    fs::remove_dir_all(r7_path.join("config")).unwrap();
    fs::remove_dir_all(r7_path.join("subrepo")).unwrap();
    env.run_ok(&["close", "r7-box", "--delete-branch"]);
    env.run_ok(&["attic", "drop", &r7_attic]);

    // Merge commit rejected cleanly on `--cherry-pick` without moving target HEAD, accepted by `--merge`,
    // and `--check-disjoint=peer1,peer2` equals-syntax parsed properly:
    let m_sb = PathBuf::from(env.run_ok(&["new", "merge-sb", "--no-warm"]).trim());
    let p1 = PathBuf::from(env.run_ok(&["new", "eq-peer-1", "--no-warm"]).trim());
    let p2 = PathBuf::from(env.run_ok(&["new", "eq-peer-2", "--no-warm"]).trim());
    fs::write(p1.join("p1.txt"), b"p1\n").unwrap();
    fs::write(p2.join("p2.txt"), b"p2\n").unwrap();

    env.git(&m_sb, &["checkout", "-q", "-b", "side-merge"]);
    fs::write(m_sb.join("side.txt"), b"side\n").unwrap();
    env.git(&m_sb, &["add", "side.txt"]);
    env.git(&m_sb, &["commit", "-q", "-m", "side commit"]);
    env.git(&m_sb, &["checkout", "-q", "ztree/merge-sb"]);
    fs::write(m_sb.join("mainline.txt"), b"mainline\n").unwrap();
    env.git(&m_sb, &["add", "mainline.txt"]);
    env.git(&m_sb, &["commit", "-q", "-m", "mainline commit"]);
    env.git(&m_sb, &["merge", "--no-ff", "-q", "-m", "merge side", "side-merge"]);

    let eq_diff =
        env.run_ok(&["diff", "merge-sb", "--check-disjoint=eq-peer-1,eq-peer-2", "--json"]);
    assert!(
        eq_diff.contains("\"workspace\":\"merge-sb\"") && eq_diff.contains("\"disjoint_ok\":true"),
        "{eq_diff}"
    );

    let pre_trunk_head =
        String::from_utf8_lossy(&env.git(&env.repo_dir, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
    let cp_err = env.run_err(&[
        "harvest",
        "merge-sb",
        "--cherry-pick",
        "--check-disjoint=eq-peer-1,eq-peer-2",
    ]);
    let cp_stderr = String::from_utf8_lossy(&cp_err.stderr);
    assert!(cp_stderr.contains("--merge"), "cherry-pick must point user to --merge: {cp_stderr}");
    let post_trunk_head =
        String::from_utf8_lossy(&env.git(&env.repo_dir, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
    assert_eq!(
        pre_trunk_head, post_trunk_head,
        "rejected merge cherry-pick must leave target HEAD untouched!"
    );

    env.run_ok(&[
        "harvest",
        "merge-sb",
        "--merge",
        "--check-disjoint=eq-peer-1,eq-peer-2",
        "--close",
    ]);
    assert!(env.repo_dir.join("side.txt").is_file() && env.repo_dir.join("mainline.txt").is_file());
    fs::remove_file(p1.join("p1.txt")).unwrap();
    fs::remove_file(p2.join("p2.txt")).unwrap();
    env.run_ok(&["close", "eq-peer-1", "--delete-branch"]);
    env.run_ok(&["close", "eq-peer-2", "--delete-branch"]);
}

#[test]
fn reftable_fifo_unignored_vendor_apply_atomicity_and_missing_restore_guards() {
    let env = common::TestEnv::new("r8-reftable-fifo-guards");

    // 1. Unignored untracked `vendor/` in donor MUST NOT be copied into a new sandbox as untracked dirt!
    fs::create_dir_all(env.repo_dir.join("vendor")).unwrap();
    fs::write(env.repo_dir.join("vendor/unignored.py"), b"x = 1\n").unwrap();
    let v_sb = PathBuf::from(env.run_ok(&["new", "no-unignored-vendor", "--no-warm"]).trim());
    assert!(
        !v_sb.join("vendor").exists(),
        "unignored donor vendor/ must NOT be cloned into sandbox!"
    );
    let st_js = env.run_ok(&["status", "no-unignored-vendor", "--json"]);
    assert!(st_js.contains("\"dirty_files\":0"), "new sandbox must be genuinely clean: {st_js}");
    env.run_ok(&["close", "no-unignored-vendor", "--delete-branch"]);
    fs::remove_dir_all(env.repo_dir.join("vendor")).unwrap();

    // 2. `harvest --apply` with regular-file parent collision (`notes` file vs `notes/x.md`) MUST
    //    reject upfront without half-modifying tracked files in the target!
    let orig_readme = fs::read_to_string(env.repo_dir.join("README.md")).unwrap();
    fs::write(env.repo_dir.join("notes"), b"regular-file-blocking-dir\n").unwrap();
    let app_sb = PathBuf::from(env.run_ok(&["new", "apply-parent-clash", "--no-warm"]).trim());
    fs::write(app_sb.join("README.md"), b"modified-by-sandbox\n").unwrap();
    fs::create_dir_all(app_sb.join("notes")).unwrap();
    fs::write(app_sb.join("notes/x.md"), b"nested-note\n").unwrap();
    let _ = env.run_err(&["harvest", "apply-parent-clash", "--apply"]);
    assert_eq!(
        fs::read_to_string(env.repo_dir.join("README.md")).unwrap(),
        orig_readme,
        "target tracked README.md must remain 100% untouched when untracked parent collides!"
    );
    fs::remove_file(env.repo_dir.join("notes")).unwrap();
    fs::write(app_sb.join("README.md"), &orig_readme).unwrap();
    fs::remove_dir_all(app_sb.join("notes")).unwrap();
    env.run_ok(&["close", "apply-parent-clash", "--delete-branch"]);

    // 3. `ztree restore` MUST NOT delete `.git/worktrees/<name>` when a recreated detached sandbox
    //    at the same path was externally `rm -rf`'d while holding an unmerged commit!
    let det1 = PathBuf::from(env.run_ok(&["new", "same-slot", "--detach", "--no-warm"]).trim());
    fs::write(det1.join("snap_a.txt"), b"snapshot-a\n").unwrap();
    let close_a = env.run_ok(&["close", "same-slot", "--json"]);
    let attic_a =
        close_a.split("\"attic_id\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();

    let det2 = PathBuf::from(env.run_ok(&["new", "same-slot", "--detach", "--no-warm"]).trim());
    fs::write(det2.join("precious_commit.txt"), b"commit-c\n").unwrap();
    env.git(&det2, &["add", "precious_commit.txt"]);
    env.git(&det2, &["commit", "-q", "-m", "detached commit C"]);
    let commit_c =
        String::from_utf8_lossy(&env.git(&det2, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    fs::remove_dir_all(&det2).unwrap();

    // Restoring `attic_a` onto default original path MUST fail closed, keeping `.git/worktrees/same-slot`!
    let rest_clash = env.run_err(&["restore", &attic_a]);
    let rest_stderr = String::from_utf8_lossy(&rest_clash.stderr);
    assert!(
        rest_stderr.contains("unmerged commit"),
        "restore must refuse to orphan missing detached sandbox's unmerged commit: {rest_stderr}"
    );
    assert!(
        env.repo_dir.join(".git/worktrees/same-slot").is_dir(),
        ".git/worktrees/same-slot must remain intact so commit {commit_c} is never orphaned!"
    );
    // Meanwhile restoring `attic_a` into an explicit `--into` path succeeds cleanly under a suffixed lease!
    let alt_dest = env.scratch.path().join("recovered-same-slot");
    let rest_alt =
        env.run_ok(&["restore", &attic_a, "--into", alt_dest.to_str().unwrap(), "--json"]);
    assert!(rest_alt.contains("\"restored\":true") && alt_dest.join("snap_a.txt").is_file());
    // Merge `commit_c` into trunk so `same-slot` becomes safe to reap!
    env.git(&env.repo_dir, &["branch", "keep-commit-c", &commit_c]);
    env.run_ok(&["close", "same-slot"]);

    // 4. FIFO replacing an `--assume-unchanged` tracked file MUST NOT block `ztree close` in `git hash-object`!
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let fifo_sb = PathBuf::from(env.run_ok(&["new", "fifo-au", "--no-warm"]).trim());
        env.git(&fifo_sb, &["update-index", "--assume-unchanged", "README.md"]);
        let fifo_target = fifo_sb.join("README.md");
        fs::remove_file(&fifo_target).unwrap();
        let c_fifo = CString::new(fifo_target.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        // Must return promptly (fail-closed in Attic or close) without hanging on FIFO open!
        let _ = env.ztree_cmd().args(["close", "fifo-au", "--delete-branch"]).output().unwrap();
        let _ = fs::remove_file(&fifo_target);
        let _ = env.ztree_cmd().args(["close", "fifo-au", "--delete-branch"]).output();
    }

    // 5. Git 2.45+ `--ref-format=reftable` repository: missing detached unmerged commit guard +
    //    checked-out-elsewhere branch guard!
    let rt_repo = env.scratch.path().join("reftable-repo");
    fs::create_dir_all(&rt_repo).unwrap();
    let rt_init = std::process::Command::new("git")
        .current_dir(&rt_repo)
        .args(["init", "-q", "--ref-format=reftable", "-b", "main"])
        .output()
        .unwrap();
    if rt_init.status.success() {
        env.git(&rt_repo, &["config", "user.email", "test@zentree.local"]);
        env.git(&rt_repo, &["config", "user.name", "ZenTree Test"]);
        fs::write(rt_repo.join("init.txt"), b"reftable\n").unwrap();
        env.git(&rt_repo, &["add", "init.txt"]);
        env.git(&rt_repo, &["commit", "-q", "-m", "init reftable"]);

        let rt_det_out = env
            .ztree_cmd()
            .current_dir(&rt_repo)
            .args(["new", "rt-det", "--detach", "--no-warm"])
            .output()
            .unwrap();
        assert!(rt_det_out.status.success(), "rt_det_out: {:?}", rt_det_out);
        let rt_det = PathBuf::from(String::from_utf8_lossy(&rt_det_out.stdout).trim());
        fs::write(rt_det.join("rt_unmerged.txt"), b"precious\n").unwrap();
        env.git(&rt_det, &["add", "rt_unmerged.txt"]);
        env.git(&rt_det, &["commit", "-q", "-m", "reftable detached commit"]);
        fs::remove_dir_all(&rt_det).unwrap();

        let rt_close =
            env.ztree_cmd().current_dir(&rt_repo).args(["close", "rt-det"]).output().unwrap();
        assert!(
            !rt_close.status.success(),
            "reftable missing detached sandbox with unmerged commit MUST NOT be pruned!"
        );
        assert!(rt_repo.join(".git/worktrees/rt-det").is_dir());

        // Checked-out branch guard in `reftable` repo:
        let rt_br_out = env
            .ztree_cmd()
            .current_dir(&rt_repo)
            .args(["new", "rt-shared", "--no-warm"])
            .output()
            .unwrap();
        assert!(rt_br_out.status.success());
        let rt_br = PathBuf::from(String::from_utf8_lossy(&rt_br_out.stdout).trim());
        env.git(&rt_br, &["checkout", "--detach", "-q"]);
        env.git(&rt_repo, &["checkout", "-q", "ztree/rt-shared"]);
        let rt_sh_close = env
            .ztree_cmd()
            .current_dir(&rt_repo)
            .args(["close", "rt-shared", "--delete-branch"])
            .output()
            .unwrap();
        assert!(rt_sh_close.status.success(), "rt_sh_close: {:?}", rt_sh_close);
        let verify_br = env.git(&rt_repo, &["rev-parse", "--verify", "refs/heads/ztree/rt-shared"]);
        assert!(
            !String::from_utf8_lossy(&verify_br.stdout).trim().is_empty(),
            "checked-out branch in reftable repo must NOT be deleted!"
        );
    }
}

#[test]
fn round11_dir_file_swap_ignored_guard_nested_untracked_dir_and_ignore_all_submodules() {
    let env = common::TestEnv::new("round11-harvest");

    // 1. Dir->file swap in sandbox commit vs ignored `config/.env` inside target directory:
    fs::create_dir_all(env.repo_dir.join("config")).unwrap();
    fs::write(env.repo_dir.join("config/app.toml"), b"port = 8080\n").unwrap();
    fs::write(env.repo_dir.join(".gitignore"), b".venv/\nconfig/*.env\n").unwrap();
    env.git(&env.repo_dir, &["add", "config/app.toml", ".gitignore"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "seed config dir"]);

    let swap_sb = PathBuf::from(env.run_ok(&["new", "swap-sb", "--no-warm"]).trim());
    env.git(&swap_sb, &["rm", "-rf", "-q", "config"]);
    fs::write(swap_sb.join("config"), b"regular-file-replacing-dir\n").unwrap();
    env.git(&swap_sb, &["add", "config"]);
    env.git(&swap_sb, &["commit", "-q", "-m", "replace config dir with file"]);

    let swap_tgt = PathBuf::from(env.run_ok(&["new", "swap-tgt", "--no-warm"]).trim());
    fs::write(swap_tgt.join("config/prod.env"), b"PROD_DB_SECRET=keep_me\n").unwrap();
    // Both `--cherry-pick` and `--merge` MUST refuse before touching `config/prod.env`!
    let _ =
        env.run_err(&["harvest", "swap-sb", "--cherry-pick", "--into", swap_tgt.to_str().unwrap()]);
    let _ = env.run_err(&["harvest", "swap-sb", "--merge", "--into", swap_tgt.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(swap_tgt.join("config/prod.env")).unwrap(),
        "PROD_DB_SECRET=keep_me\n",
        "ignored config/prod.env MUST survive dir->file swap harvest attempts!"
    );

    // 2. Nested untracked file/dir collision + symlink inside existing target dir in `harvest --apply`:
    let nest_sb = PathBuf::from(env.run_ok(&["new", "nest-sb", "--no-warm"]).trim());
    fs::create_dir_all(nest_sb.join("pkg/sub/blocker")).unwrap();
    fs::write(nest_sb.join("pkg/sub/blocker/leaf.txt"), b"leaf\n").unwrap();

    let nest_tgt = PathBuf::from(env.run_ok(&["new", "nest-tgt", "--no-warm"]).trim());
    fs::create_dir_all(nest_tgt.join("pkg/sub")).unwrap();
    fs::write(nest_tgt.join("pkg/sub/blocker"), b"untracked-regular-file\n").unwrap();
    let _ = env.run_err(&["harvest", "nest-sb", "--apply", "--into", nest_tgt.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(nest_tgt.join("pkg/sub/blocker")).unwrap(),
        "untracked-regular-file\n"
    );

    #[cfg(unix)]
    {
        let sym_sb = PathBuf::from(env.run_ok(&["new", "sym-dir-sb", "--no-warm"]).trim());
        fs::create_dir_all(sym_sb.join("existing_pkg/escape")).unwrap();
        fs::write(sym_sb.join("existing_pkg/escape/pwn.txt"), b"pwn\n").unwrap();

        let outside = env.scratch.path().join("outside-sym-canary");
        fs::create_dir_all(&outside).unwrap();
        let sym_tgt = PathBuf::from(env.run_ok(&["new", "sym-dir-tgt", "--no-warm"]).trim());
        fs::create_dir_all(sym_tgt.join("existing_pkg")).unwrap();
        std::os::unix::fs::symlink(&outside, sym_tgt.join("existing_pkg/escape")).unwrap();
        let _ =
            env.run_err(&["harvest", "sym-dir-sb", "--apply", "--into", sym_tgt.to_str().unwrap()]);
        assert!(
            !outside.join("pwn.txt").exists(),
            "harvest --apply MUST NOT write through symlink inside existing target directory!"
        );
    }

    // 3. Submodule configured with `ignore = all` MUST still harvest updated gitlink pointer in `--apply`:
    let sub_origin = env.scratch.path().join("sub-ignore-origin");
    fs::create_dir_all(&sub_origin).unwrap();
    env.git(&sub_origin, &["init", "-q", "-b", "main"]);
    env.git(&sub_origin, &["config", "user.email", "test@zentree.local"]);
    env.git(&sub_origin, &["config", "user.name", "ZenTree Test"]);
    fs::write(sub_origin.join("s.txt"), b"v1\n").unwrap();
    env.git(&sub_origin, &["add", "s.txt"]);
    env.git(&sub_origin, &["commit", "-q", "-m", "sub v1"]);
    fs::write(sub_origin.join("s.txt"), b"v2\n").unwrap();
    env.git(&sub_origin, &["commit", "-q", "-am", "sub v2"]);
    let sub_v2 = String::from_utf8_lossy(&env.git(&sub_origin, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();
    let sub_v1 = String::from_utf8_lossy(&env.git(&sub_origin, &["rev-parse", "HEAD~1"]).stdout)
        .trim()
        .to_string();

    env.git(
        &env.repo_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_origin.to_str().unwrap(),
            "sub_ignored",
        ],
    );
    env.git(&env.repo_dir.join("sub_ignored"), &["checkout", "-q", &sub_v1]);
    env.git(&env.repo_dir, &["config", "-f", ".gitmodules", "submodule.sub_ignored.ignore", "all"]);
    env.git(&env.repo_dir, &["add", ".gitmodules", "sub_ignored"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "add ignore=all submodule at v1"]);

    let sub_sb = PathBuf::from(env.run_ok(&["new", "sub-ign-sb", "--no-warm"]).trim());
    env.git(&sub_sb, &["-c", "protocol.file.allow=always", "submodule", "update", "--init", "-q"]);
    env.git(&sub_sb.join("sub_ignored"), &["checkout", "-q", &sub_v2]);

    let sub_tgt = PathBuf::from(env.run_ok(&["new", "sub-ign-tgt", "--no-warm"]).trim());
    env.run_ok(&["harvest", "sub-ign-sb", "--apply", "--into", sub_tgt.to_str().unwrap()]);
    let tgt_ls =
        String::from_utf8_lossy(&env.git(&sub_tgt, &["ls-files", "--stage", "sub_ignored"]).stdout)
            .into_owned();
    assert!(
        tgt_ls.contains(&sub_v2),
        "harvest --apply must propagate ignore=all submodule gitlink update: {tgt_ls}"
    );
}
