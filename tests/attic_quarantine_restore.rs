mod common;

use std::{fs, path::PathBuf, process::Command, time::Instant};
use zentree::git_ops::parse_porcelain_v1_z;

#[test]
fn porcelain_v1_z_preserves_leading_space_and_renames_byte_for_byte() {
    let raw = b" M src/leading_space.rs\0A  staged_new.rs\0R  new_name.rs\0old_name.rs\0?? notes/bin.dat\0";
    let parsed = parse_porcelain_v1_z(raw);
    assert_eq!(parsed.len(), 4);
    assert_eq!((parsed[0].x, parsed[0].y), (b' ', b'M'));
    assert_eq!(parsed[0].path, PathBuf::from("src/leading_space.rs"));
    assert_eq!((parsed[1].x, parsed[1].y), (b'A', b' '));
    assert_eq!(parsed[1].path, PathBuf::from("staged_new.rs"));
    assert_eq!((parsed[2].x, parsed[2].y), (b'R', b' '));
    assert_eq!(parsed[2].path, PathBuf::from("new_name.rs"));
    assert_eq!(parsed[2].orig_path, Some(PathBuf::from("old_name.rs")));
    assert_eq!((parsed[3].x, parsed[3].y), (b'?', b'?'));
    assert_eq!(parsed[3].path, PathBuf::from("notes/bin.dat"));
}

#[test]
fn attic_quarantine_zstd_wire_validity_tamper_rejection_and_byte_exact_restore() {
    let env = common::TestEnv::new("attic-restore");

    let sb_path =
        PathBuf::from(env.run_ok(&["new", "dirty-agent", "--owner-pid", "0", "--no-warm"]).trim());

    // 1. Create 2 unmerged commits on `ztree/dirty-agent`!
    fs::write(sb_path.join("committed_feature.rs"), b"pub const ANSWER: u32 = 42;\n").unwrap();
    env.git(&sb_path, &["add", "committed_feature.rs"]);
    env.git(&sb_path, &["commit", "-q", "-m", "unmerged commit 1"]);

    fs::write(sb_path.join("second_commit.txt"), b"commit-two-payload\n").unwrap();
    env.git(&sb_path, &["add", "second_commit.txt"]);
    env.git(&sb_path, &["commit", "-q", "-m", "unmerged commit 2"]);

    let expected_head = String::from_utf8_lossy(&env.git(&sb_path, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();

    // 2. Add unstaged leading-space `' M '` edit, staged file, deleted tracked file, binary untracked
    //    file, PAX >135-char path, and intra-sandbox relative symlink!
    fs::write(
        sb_path.join("src/lib.rs"),
        b"pub fn alpha() -> i32 {\n    999 // unstaged edit\n}\n",
    )
    .unwrap();
    fs::write(sb_path.join("staged_only.txt"), b"staged-bytes-v1\n").unwrap();
    env.git(&sb_path, &["add", "staged_only.txt"]);

    // Delete tracked README.md in working tree:
    fs::remove_file(sb_path.join("README.md")).unwrap();

    // Binary untracked file containing NULs and high bytes (> 128 KiB to span 3 RFC 8878 Zstd blocks):
    let bin_payload: Vec<u8> = (0..=255u8).cycle().take(327_680).collect();
    fs::create_dir_all(sb_path.join("scratch_notes")).unwrap();
    fs::write(sb_path.join("scratch_notes/raw.bin"), &bin_payload).unwrap();

    // Deep PAX path (> 135 bytes so USTAR 100-byte name limit is exceeded):
    let deep_rel = format!(
        "deep_pax_dir/{}/{}/leaf_payload.txt",
        "segment_alpha_".repeat(5),
        "segment_beta_".repeat(5)
    );
    assert!(deep_rel.len() > 140);
    let deep_abs = sb_path.join(&deep_rel);
    fs::create_dir_all(deep_abs.parent().unwrap()).unwrap();
    fs::write(&deep_abs, b"PAX_EXTENDED_HEADER_EXACT_BYTES\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink("raw.bin", sb_path.join("scratch_notes/link_to_raw")).unwrap();

    // 3. Close sandbox AND delete `ztree/dirty-agent` branch, then run `git gc --prune=now` on donor
    //    so the 2 unmerged commits ONLY survive inside the Attic's `commits.bundle`!
    let close_out = env.run_ok(&["close", "dirty-agent", "--delete-branch", "--json"]);
    assert!(close_out.contains("\"closed\":true"), "close output: {close_out}");
    assert!(!sb_path.exists(), "sandbox directory should be unlinked after Attic quarantine");

    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);

    let attic_list = env.run_ok(&["attic", "list", "--json"]);
    assert!(attic_list.contains("\"count\":1"), "expected 1 attic snapshot: {attic_list}");

    // Locate the Attic snapshot folder on disk:
    let attic_root = env.cache_dir.join("attic");
    let snap_dir = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("attic snapshot dir");
    let attic_id = snap_dir.file_name().unwrap().to_str().unwrap().to_string();

    // 4. Verify genuine RFC 8878 Zstd + XXH64 wire compatibility with system `/usr/bin/zstd -t`!
    let tar_zst = snap_dir.join("dirty.tar.zst");
    assert!(tar_zst.is_file());
    if PathBuf::from("/usr/bin/zstd").is_file() {
        let zst_chk = Command::new("/usr/bin/zstd")
            .args(["-t", "-q"])
            .arg(&tar_zst)
            .status()
            .expect("run zstd -t");
        assert!(zst_chk.success(), "/usr/bin/zstd -t rejected our RFC 8878 dirty.tar.zst!");
    }

    // 5. Verify tamper detection on `meta.sig` (including non-ASCII 32-byte UTF-8 boundary test!)
    //    AND `dirty.tar.zst`, PLUS `ztree.key` loose-permission self-healing without key rotation!
    let sig_path = snap_dir.join("meta.sig");
    let orig_sig = fs::read(&sig_path).unwrap();
    let mut bad_sig = orig_sig.clone();
    bad_sig[0] = if bad_sig[0] == b'0' { b'1' } else { b'0' };
    fs::write(&sig_path, &bad_sig).unwrap();
    let restore_bad_sig = env.scratch.path().join("restore-bad-sig");
    env.run_err(&["restore", &attic_id, "--into", restore_bad_sig.to_str().unwrap()]);
    assert!(!restore_bad_sig.exists());

    // 32-byte multi-byte UTF-8 string (`"𝄞" * 8` == 32 bytes!) MUST fail closed cleanly without panicking!
    fs::write(&sig_path, "𝄞𝄞𝄞𝄞𝄞𝄞𝄞𝄞").unwrap();
    let _ = env.run_ok(&["attic", "list"]);
    env.run_err(&["restore", &attic_id, "--into", restore_bad_sig.to_str().unwrap()]);
    fs::write(&sig_path, &orig_sig).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_file = env.cache_dir.join("v1/ztree.key");
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        let list_after_loose = env.run_ok(&["attic", "list", "--json"]);
        assert!(
            list_after_loose.contains(&attic_id),
            "loose ztree.key permissions must be tightened in place without rotating the key! got: {list_after_loose}"
        );
        let healed_mode = fs::symlink_metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(healed_mode, 0o600, "ztree.key should be tightened back to 0600");
    }

    let orig_zst = fs::read(&tar_zst).unwrap();
    let mut bad_zst = orig_zst.clone();
    let mid = bad_zst.len() / 2;
    bad_zst[mid] ^= 0xff;
    fs::write(&tar_zst, &bad_zst).unwrap();
    let restore_bad_zst = env.scratch.path().join("restore-bad-zst");
    env.run_err(&["restore", &attic_id, "--into", restore_bad_zst.to_str().unwrap()]);
    fs::write(&tar_zst, &orig_zst).unwrap();

    // 6. Verify sub-20ms in-memory Zstd+PAX archive decode (median of 5 runs so CFS cgroup period
    //    preemption under CPUQuota=200% doesn't mask actual ~0.01 ms CPU decode time) AND full restore!
    let mut dec_times = Vec::with_capacity(5);
    let mut raw_tar = Vec::new();
    for _ in 0..5 {
        let t_decode = Instant::now();
        raw_tar = zentree::attic::decode_zstd_frame(&orig_zst).expect("decompress zst");
        dec_times.push(t_decode.elapsed().as_secs_f64() * 1000.0);
    }
    assert!(!raw_tar.is_empty());
    dec_times.sort_by(f64::total_cmp);
    let decode_ms = dec_times[2];
    assert!(
        decode_ms < 20.0,
        "Attic Zstd archive decode median took {decode_ms:.3} ms (budget < 20 ms)"
    );

    let restored_wt = env.scratch.path().join("restored-dirty-agent");
    env.run_ok(&["restore", &attic_id, "--into", restored_wt.to_str().unwrap()]);

    let got_head = String::from_utf8_lossy(&env.git(&restored_wt, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();
    assert_eq!(
        got_head, expected_head,
        "unmerged commit OID must be restored after git gc --prune=now!"
    );
    assert_eq!(
        fs::read(restored_wt.join("committed_feature.rs")).unwrap(),
        b"pub const ANSWER: u32 = 42;\n"
    );
    assert_eq!(fs::read(restored_wt.join("second_commit.txt")).unwrap(), b"commit-two-payload\n");
    assert_eq!(
        fs::read(restored_wt.join("src/lib.rs")).unwrap(),
        b"pub fn alpha() -> i32 {\n    999 // unstaged edit\n}\n"
    );
    assert_eq!(fs::read(restored_wt.join("staged_only.txt")).unwrap(), b"staged-bytes-v1\n");
    assert!(!restored_wt.join("README.md").exists(), "deleted tracked file must remain deleted!");
    assert_eq!(fs::read(restored_wt.join("scratch_notes/raw.bin")).unwrap(), bin_payload);
    assert_eq!(
        fs::read(restored_wt.join(&deep_rel)).unwrap(),
        b"PAX_EXTENDED_HEADER_EXACT_BYTES\n"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(restored_wt.join("scratch_notes/link_to_raw")).unwrap(),
        PathBuf::from("raw.bin")
    );

    // 7. Also verify a CLEAN working tree with ONLY an unmerged commit (`dirty=0`, `unmerged=1`)
    //    is quarantined to `commits.bundle` before branch deletion + `git gc --prune=now`!
    let co_sb = PathBuf::from(
        env.run_ok(&["new", "commit-only-agent", "--owner-pid", "0", "--no-warm"]).trim(),
    );
    fs::write(co_sb.join("only_committed.rs"), b"pub const ONLY: usize = 7;\n").unwrap();
    env.git(&co_sb, &["add", "only_committed.rs"]);
    env.git(&co_sb, &["commit", "-q", "-m", "sole unmerged commit"]);
    let co_close = env.run_ok(&["close", "commit-only-agent", "--delete-branch", "--json"]);
    assert!(
        !co_close.contains("\"attic_id\":null"),
        "clean worktree with unmerged commit MUST quarantine to Attic before branch deletion! got: {co_close}"
    );
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);
    let co_snaps = env.run_ok(&["attic", "list", "--json"]);
    assert!(co_snaps.contains("\"count\":2"), "expected 2 attic snapshots: {co_snaps}");

    // 8. Verify Round-1 adversarial edge cases:
    //    (a) Staged `AD` (staged new file deleted from disk) + `MM` (staged v1 + unstaged v2)
    //    (b) Untracked nested Git repository (`?? subrepo/.git/...`) + empty untracked directory
    //    (c) Detached `HEAD` while `ztree/edge-agent` branch tip has an unmerged commit!
    let edge_sb =
        PathBuf::from(env.run_ok(&["new", "edge-agent", "--owner-pid", "0", "--no-warm"]).trim());
    fs::write(edge_sb.join("branch_only_commit.rs"), b"pub const BR_TIP: u8 = 9;\n").unwrap();
    env.git(&edge_sb, &["add", "branch_only_commit.rs"]);
    env.git(&edge_sb, &["commit", "-q", "-m", "commit on ztree/edge-agent before detach"]);
    let branch_tip_oid = String::from_utf8_lossy(&env.git(&edge_sb, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();
    // Detach HEAD back to `HEAD~1` (leaving commit ONLY on `ztree/edge-agent`!):
    env.git(&edge_sb, &["checkout", "-q", "--detach", "HEAD~1"]);

    // Create `AD` state: stage `ad_file.txt`, then delete it from working tree!
    fs::write(edge_sb.join("ad_file.txt"), b"staged-then-deleted-bytes\n").unwrap();
    env.git(&edge_sb, &["add", "ad_file.txt"]);
    fs::remove_file(edge_sb.join("ad_file.txt")).unwrap();

    // Create `MM` state: stage v1 of `src/lib.rs`, then write v2 to working tree!
    fs::write(edge_sb.join("src/lib.rs"), b"pub fn staged_v1() {}\n").unwrap();
    env.git(&edge_sb, &["add", "src/lib.rs"]);
    fs::write(edge_sb.join("src/lib.rs"), b"pub fn unstaged_v2() {}\n").unwrap();

    // Create untracked nested Git repo (`subrepo/.git/...`) AND empty untracked directory (`empty_dir/`):
    fs::create_dir_all(edge_sb.join("empty_untracked_dir")).unwrap();
    let subrepo = edge_sb.join("nested_subrepo");
    fs::create_dir_all(&subrepo).unwrap();
    env.git(&subrepo, &["init", "-q", "-b", "main"]);
    fs::write(subrepo.join("inner.txt"), b"nested-git-repo-file\n").unwrap();

    // Typo flag `close edge-agent --dryrun` MUST exit 2 without deleting `edge_sb`!
    let typo_out = env.run_err(&["close", "edge-agent", "--dryrun"]);
    assert_eq!(typo_out.status.code(), Some(2));
    assert!(edge_sb.exists(), "close --dryrun typo must NEVER delete sandbox!");

    let edge_close = env.run_ok(&["close", "edge-agent", "--delete-branch", "--json"]);
    assert!(!edge_close.contains("\"attic_id\":null"));
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);

    // Parse latest attic_id and restore:
    let edge_restored = env.scratch.path().join("restored-edge-agent");
    let edge_attic_id = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.starts_with("edge-agent-"))
        .expect("edge-agent attic snapshot");
    env.run_ok(&["restore", &edge_attic_id, "--into", edge_restored.to_str().unwrap()]);

    // Verify `ztree/edge-agent` branch commit survived `git gc --prune=now`!
    let rev_chk = env.git(&env.repo_dir, &["cat-file", "-e", &branch_tip_oid]);
    assert!(rev_chk.status.success(), "detached-HEAD branch commit MUST survive in Attic!");
    // Verify `AD` staged blob + `MM` staged & unstaged blobs + nested Git repo + empty dir!
    let staged_ad = env.git(&edge_restored, &["show", ":ad_file.txt"]);
    assert_eq!(staged_ad.stdout, b"staged-then-deleted-bytes\n");
    assert!(!edge_restored.join("ad_file.txt").exists());
    let staged_mm = env.git(&edge_restored, &["show", ":src/lib.rs"]);
    assert_eq!(staged_mm.stdout, b"pub fn staged_v1() {}\n");
    assert_eq!(fs::read(edge_restored.join("src/lib.rs")).unwrap(), b"pub fn unstaged_v2() {}\n");
    assert!(edge_restored.join("empty_untracked_dir").is_dir());
    assert!(edge_restored.join("nested_subrepo/.git/HEAD").is_file());
    assert_eq!(
        fs::read(edge_restored.join("nested_subrepo/inner.txt")).unwrap(),
        b"nested-git-repo-file\n"
    );

    // 7. Hidden `skip-worktree` edit + read-only `0500` `--dry-run` mode preservation!
    let skip_sb = PathBuf::from(
        env.run_ok(&["new", "skip-wt-agent", "--owner-pid", "0", "--ttl", "1", "--no-warm"]).trim(),
    );
    env.git(&skip_sb, &["update-index", "--skip-worktree", "src/lib.rs"]);
    fs::write(skip_sb.join("src/lib.rs"), b"pub fn hidden_behind_skip_worktree() -> u8 { 99 }\n")
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_dir = skip_sb.join("ro_dir");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::write(ro_dir.join("note.txt"), b"readonly-dir-note\n").unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();

        // `close --dry-run` MUST report `would_snapshot_attic:true` AND NEVER mutate `0500` mode bits!
        let dry_js = env.run_ok(&["close", "skip-wt-agent", "--dry-run", "--json"]);
        assert!(dry_js.contains("\"would_snapshot_attic\":true"), "dry_js: {dry_js}");
        let mode_after_dry = fs::symlink_metadata(&ro_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_dry, 0o500, "--dry-run must NEVER mutate directory mode bits!");
    }

    // Explicit `close` archives hidden `skip-worktree` edit into Attic and restores byte-for-byte!
    let skip_close = env.run_ok(&["close", "skip-wt-agent", "--delete-branch", "--json"]);
    assert!(!skip_close.contains("\"attic_id\":null"));
    let skip_attic_id = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.starts_with("skip-wt-agent-"))
        .expect("skip-wt-agent attic snapshot");
    let skip_restored = env.scratch.path().join("restored-skip-wt");
    env.run_ok(&["restore", &skip_attic_id, "--into", skip_restored.to_str().unwrap()]);
    assert_eq!(
        fs::read(skip_restored.join("src/lib.rs")).unwrap(),
        b"pub fn hidden_behind_skip_worktree() -> u8 { 99 }\n"
    );
}

#[test]
fn round9_cached_rm_unmerged_uu_submodules_dir_modes_deleted_zst_and_cherry_pick_bounds() {
    let env = common::TestEnv::new("round9-attic-harvest");
    let attic_root = env.cache_dir.join("attic");

    // 1. Fail-closed `ZTREE_CACHE_DIR=/tmp/...` (Unix) or `C:\Windows` (Windows):
    #[cfg(unix)]
    {
        let bad_tmp = Command::new(env!("CARGO_BIN_EXE_ztree"))
            .current_dir(&env.repo_dir)
            .env("ZTREE_CACHE_DIR", "/tmp/ztree-forbidden-cache")
            .env("TMPDIR", env.scratch.path().join("tmp"))
            .args(["new", "must-fail-tmp-cache", "--no-warm"])
            .output()
            .unwrap();
        assert!(!bad_tmp.status.success(), "ZTREE_CACHE_DIR=/tmp/... must fail closed!");
    }
    #[cfg(windows)]
    {
        let bad_win = Command::new(env!("CARGO_BIN_EXE_ztree"))
            .current_dir(&env.repo_dir)
            .env("ZTREE_CACHE_DIR", "C:\\Windows")
            .args(["new", "must-fail-win-cache", "--no-warm"])
            .output()
            .unwrap();
        assert!(!bad_win.status.success(), "ZTREE_CACHE_DIR=C:\\Windows must fail closed!");
    }

    // 2. `git rm --cached` + `.gitignore` + `0700` `secrets/` dir + `> 256` tracked deletions (`deleted.zst`)!
    fs::write(env.repo_dir.join("local_keep.db"), b"tracked-v1-later-untracked-local-v2\n")
        .unwrap();
    let bulk_dir = env.repo_dir.join("bulk_del");
    fs::create_dir_all(&bulk_dir).unwrap();
    for i in 0..300 {
        fs::write(bulk_dir.join(format!("f_{i:03}.txt")), format!("row-{i}\n")).unwrap();
    }
    env.git(&env.repo_dir, &["add", "local_keep.db", "bulk_del"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "seed local_keep and 300 bulk files"]);

    let sb_rm =
        PathBuf::from(env.run_ok(&["new", "cached-rm-sb", "--owner-pid", "0", "--no-warm"]).trim());
    // Untrack `local_keep.db` from index while keeping modified local data on disk AND adding to `.gitignore`!
    fs::write(sb_rm.join("local_keep.db"), b"precious-local-sqlite-v2-bytes\n").unwrap();
    env.git(&sb_rm, &["rm", "--cached", "local_keep.db"]);
    fs::write(sb_rm.join(".gitignore"), b"/target/\n/local_keep.db\n").unwrap();
    // Delete all 300 `bulk_del` files so `deleted.zst` (> 256 threshold) is exercised!
    env.git(&sb_rm, &["rm", "-q", "-r", "bulk_del"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sec = sb_rm.join("secrets");
        fs::create_dir_all(&sec).unwrap();
        fs::set_permissions(&sec, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(sec.join("api.key"), b"sk-round9-secret\n").unwrap();
    }

    let close_rm = env.run_ok(&["close", "cached-rm-sb", "--delete-branch", "--json"]);
    assert!(!close_rm.contains("\"attic_id\":null"), "close_rm: {close_rm}");
    let rm_attic_id = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.starts_with("cached-rm-sb-"))
        .expect("cached-rm-sb attic snapshot");
    assert!(
        attic_root.join(&rm_attic_id).join("deleted.zst").is_file(),
        ">256 tracked deletions must spill to deleted.zst!"
    );

    let rm_restored = env.scratch.path().join("restored-cached-rm");
    env.run_ok(&["restore", &rm_attic_id, "--into", rm_restored.to_str().unwrap()]);
    assert_eq!(
        fs::read(rm_restored.join("local_keep.db")).unwrap(),
        b"precious-local-sqlite-v2-bytes\n",
        "git rm --cached + .gitignore local file MUST survive Attic restore!"
    );
    assert!(
        !rm_restored.join("bulk_del/f_000.txt").exists()
            && !rm_restored.join("bulk_del/f_299.txt").exists(),
        "all 300 deleted.zst tracked deletions must replay on restore!"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sec_mode =
            fs::symlink_metadata(rm_restored.join("secrets")).unwrap().permissions().mode() & 0o777;
        assert_eq!(sec_mode, 0o700, "0700 directory mode MUST NOT widen to 0755 on restore!");
    }

    // 3. Unmerged `UU` conflict index (e.g. `git stash pop` conflict, where `MERGE_HEAD` is absent
    //    and `git write-tree` fails) closes cleanly into Attic & restores! (While an active
    //    `MERGE_HEAD` sequencer still refuses `ztree close` until aborted!)
    let sb_uu = PathBuf::from(
        env.run_ok(&["new", "uu-conflict-sb", "--owner-pid", "0", "--no-warm"]).trim(),
    );
    fs::write(sb_uu.join("README.md"), b"# Stashed Conflicting Line\n").unwrap();
    env.git(&sb_uu, &["stash", "push", "-q", "-m", "conflict-stash"]);
    fs::write(sb_uu.join("README.md"), b"# Committed Main Conflicting Line\n").unwrap();
    env.git(&sb_uu, &["commit", "-q", "-am", "conflicting commit in sb_uu"]);
    let stash_pop =
        Command::new("git").current_dir(&sb_uu).args(["stash", "pop"]).output().unwrap();
    assert!(!stash_pop.status.success(), "expected UU stash pop conflict");
    let conflict_bytes = fs::read(sb_uu.join("README.md")).unwrap();
    assert!(
        String::from_utf8_lossy(&conflict_bytes).contains("<<<<<<<"),
        "expected conflict markers in README.md"
    );
    let close_uu = env.run_ok(&["close", "uu-conflict-sb", "--delete-branch", "--json"]);
    assert!(!close_uu.contains("\"attic_id\":null"), "UU conflict sandbox must snapshot to Attic!");
    let uu_attic_id = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.starts_with("uu-conflict-sb-"))
        .expect("uu-conflict-sb attic snapshot");
    let uu_restored = env.scratch.path().join("restored-uu");
    env.run_ok(&["restore", &uu_attic_id, "--into", uu_restored.to_str().unwrap()]);
    assert_eq!(
        fs::read(uu_restored.join("README.md")).unwrap(),
        conflict_bytes,
        "UU conflict markers must round-trip byte-for-byte!"
    );

    // 4. Populated `git submodule` closes cleanly into `modules.tar.zst`, survives `git worktree prune`
    //    AND immediate `ztree new` name reuse, and restores healthy submodule at custom `--into` depth!
    let sub_src = env.scratch.path().join("ext-submod-origin");
    fs::create_dir_all(&sub_src).unwrap();
    env.git(&sub_src, &["init", "-q", "-b", "main"]);
    env.git(&sub_src, &["config", "user.email", "sub@ztree.local"]);
    env.git(&sub_src, &["config", "user.name", "Sub"]);
    fs::write(sub_src.join("mod.rs"), b"pub const SUB_V: u32 = 1;\n").unwrap();
    env.git(&sub_src, &["add", "mod.rs"]);
    env.git(&sub_src, &["commit", "-q", "-m", "sub v1"]);

    env.git(
        &env.repo_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.to_str().unwrap(),
            "deps/submod",
        ],
    );
    env.git(&env.repo_dir, &["commit", "-q", "-m", "add submodule"]);

    let sb_sub =
        PathBuf::from(env.run_ok(&["new", "submod-sb", "--owner-pid", "0", "--no-warm"]).trim());
    env.git(&sb_sub, &["-c", "protocol.file.allow=always", "submodule", "update", "--init", "-q"]);
    // Create an unpushed commit INSIDE the populated worktree submodule!
    let sub_wt = sb_sub.join("deps/submod");
    env.git(&sub_wt, &["config", "user.email", "sub@ztree.local"]);
    env.git(&sub_wt, &["config", "user.name", "Sub"]);
    fs::write(sub_wt.join("mod.rs"), b"pub const SUB_V: u32 = 2;\n").unwrap();
    env.git(&sub_wt, &["commit", "-q", "-am", "unpushed sub v2"]);
    let sub_v2_oid = String::from_utf8_lossy(&env.git(&sub_wt, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();

    let close_sub = env.run_ok(&["close", "submod-sb", "--delete-branch", "--json"]);
    assert!(
        !close_sub.contains("\"attic_id\":null"),
        "populated submodule must snapshot to Attic!"
    );
    // Immediate name reuse AND `git worktree prune` in parent repo MUST succeed without harming Attic!
    let reused_sb =
        PathBuf::from(env.run_ok(&["new", "submod-sb", "--owner-pid", "0", "--no-warm"]).trim());
    assert!(reused_sb.exists());
    env.git(&env.repo_dir, &["worktree", "prune"]);
    env.run_ok(&["close", "submod-sb", "--delete-branch"]);

    let sub_attic_id = fs::read_dir(&attic_root)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.starts_with("submod-sb-"))
        .expect("submod-sb attic snapshot");
    let deep_dest = env.scratch.path().join("deep/nested/restored-submod");
    env.run_ok(&["restore", &sub_attic_id, "--into", deep_dest.to_str().unwrap()]);
    let restored_sub_head = String::from_utf8_lossy(
        &env.git(&deep_dest.join("deps/submod"), &["rev-parse", "HEAD"]).stdout,
    )
    .trim()
    .to_string();
    assert_eq!(
        restored_sub_head, sub_v2_oid,
        "unpushed submodule commit must survive worktree prune!"
    );
    let sub_status = env.git(&deep_dest.join("deps/submod"), &["status", "--porcelain"]);
    assert!(
        sub_status.status.success() && sub_status.stdout.is_empty(),
        "restored submodule gitdir & core.worktree must be 100% healthy at new depth!"
    );

    // 5. `harvest --cherry-pick` into an older target branch MUST NOT cherry-pick commits below `base_oid`!
    let older_wt = env.scratch.path().join("older-target-wt");
    env.git(
        &env.repo_dir,
        &["worktree", "add", "-q", "-b", "older-target", older_wt.to_str().unwrap(), "HEAD~1"],
    );
    // Advance `main` with a commit `below_base.txt` that is NOT in `older-target`:
    fs::write(env.repo_dir.join("below_base.txt"), b"commit-below-sandbox-base\n").unwrap();
    env.git(&env.repo_dir, &["add", "below_base.txt"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "advance main before spawning child"]);

    let sb_cp =
        PathBuf::from(env.run_ok(&["new", "cp-bound-sb", "--owner-pid", "0", "--no-warm"]).trim());
    fs::write(sb_cp.join("only_sandbox.txt"), b"commit-above-sandbox-base\n").unwrap();
    env.git(&sb_cp, &["add", "only_sandbox.txt"]);
    env.git(&sb_cp, &["commit", "-q", "-m", "sandbox-only commit"]);

    env.run_ok(&[
        "harvest",
        "cp-bound-sb",
        "--cherry-pick",
        "--into",
        older_wt.to_str().unwrap(),
        "--close",
    ]);
    assert!(
        older_wt.join("only_sandbox.txt").is_file(),
        "sandbox commit above base_oid must be cherry-picked!"
    );
    assert!(
        !older_wt.join("below_base.txt").exists(),
        "commits below sandbox base_oid MUST NOT be cherry-picked into older target!"
    );

    // 6. O(1) `ztree gc` fast-filter over 16 live non-expired sandboxes!
    let my_pid = std::process::id().to_string();
    for i in 0..16 {
        env.run_ok(&[
            "new",
            &format!("live-gc-{i}"),
            "--owner-pid",
            &my_pid,
            "--ttl",
            "3600",
            "--no-warm",
        ]);
    }
    #[cfg(target_os = "linux")]
    {
        let t_gc = Instant::now();
        let gc_js = env.run_ok(&["gc", "--json"]);
        let gc_ms = t_gc.elapsed().as_millis();
        assert!(gc_js.contains("\"reaped\":0"), "gc_js: {gc_js}");
        assert!(gc_ms < 250, "O(1) gc pre-filter over 16 live sandboxes took {gc_ms} ms!");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = Instant::now();
        let gc_out = env.run_err(&["gc", "--json"]);
        assert!(String::from_utf8_lossy(&gc_out.stdout).contains("skipped_reason"));
    }
}

#[test]
fn round10_unmerged_index_blobs_symlink_ancestors_precious_data_status_clean_and_two_stage_apply() {
    let extract_json_str = |js: &str, key: &str| -> String {
        let pat = format!("\"{key}\":\"");
        js.split(&pat).nth(1).unwrap().split('"').next().unwrap().to_string()
    };
    let env = common::TestEnv::new("round10-edges");
    fs::create_dir_all(env.repo_dir.join("sub")).unwrap();
    fs::write(env.repo_dir.join("sub/file.txt"), b"tracked-sub-file\n").unwrap();
    fs::write(env.repo_dir.join("tracked_file"), b"was-regular-file\n").unwrap();
    fs::write(env.repo_dir.join("both.txt"), b"v0\n").unwrap();
    fs::write(env.repo_dir.join("keep_local.db"), b"seed-db\n").unwrap();
    fs::write(env.repo_dir.join("tool.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        env.repo_dir.join(".gitignore"),
        b".venv/\nnode_modules/\n.pytest_cache/\n*.env\n*.sqlite\ndata/\n",
    )
    .unwrap();
    env.git(&env.repo_dir, &["add", "."]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "seed round10"]);

    // 1. Unmerged `UU` conflict + coexisting `AD` + `MM` staged blobs (`index.raw.zst` + `git gc`)!
    let sb_uu = PathBuf::from(env.run_ok(&["new", "uu-staged", "--no-warm"]).trim());
    fs::write(sb_uu.join("staged_del.txt"), b"staged-only-payload-999\n").unwrap();
    env.git(&sb_uu, &["add", "staged_del.txt"]);
    fs::remove_file(sb_uu.join("staged_del.txt")).unwrap(); // `AD staged_del.txt`!

    fs::write(sb_uu.join("both.txt"), b"v1-staged-unique\n").unwrap();
    env.git(&sb_uu, &["add", "both.txt"]);
    fs::write(sb_uu.join("both.txt"), b"v2-worktree-unique\n").unwrap(); // `MM both.txt`!

    // Inject unmerged stages 1, 2, 3 for `conflict.txt` via `hash-object -w` + `update-index --index-info`!
    let write_blob = |content: &[u8]| -> String {
        let tmp_p = env.scratch.path().join("blob_tmp");
        fs::write(&tmp_p, content).unwrap();
        let ho = env.git(&sb_uu, &["hash-object", "-w", tmp_p.to_str().unwrap()]);
        String::from_utf8_lossy(&ho.stdout).trim().to_string()
    };
    let b1 = write_blob(b"base-stage-1\n");
    let b2 = write_blob(b"ours-stage-2\n");
    let b3 = write_blob(b"theirs-stage-3\n");
    let mut ui = std::process::Command::new("git")
        .current_dir(&sb_uu)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        let sin = ui.stdin.as_mut().unwrap();
        writeln!(sin, "100644 {b1} 1\tconflict.txt").unwrap();
        writeln!(sin, "100644 {b2} 2\tconflict.txt").unwrap();
        writeln!(sin, "100644 {b3} 3\tconflict.txt").unwrap();
    }
    assert!(ui.wait().unwrap().success());
    fs::write(sb_uu.join("conflict.txt"), b"<<<<<<< ours\nours\n=======\ntheirs\n>>>>>>>\n")
        .unwrap();

    let uu_close = env.run_ok(&["close", "uu-staged", "--delete-branch", "--json"]);
    let uu_attic = extract_json_str(&uu_close, "attic_id");
    // Prune unreachable loose objects in parent repo to prove all stage 0/1/2/3 blobs were bundled!
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);

    let uu_rest = env.run_ok(&["restore", &uu_attic, "--json"]);
    let uu_path = PathBuf::from(extract_json_str(&uu_rest, "path"));
    let por =
        String::from_utf8_lossy(&env.git(&uu_path, &["status", "--porcelain"]).stdout).into_owned();
    assert!(por.contains("UU conflict.txt"), "UU stage lost: {por}");
    assert!(por.contains("AD staged_del.txt"), "AD staged blob lost: {por}");
    assert!(por.contains("MM both.txt"), "MM staged+worktree state lost: {por}");
    // Checkout staged version of `staged_del.txt` to prove the staged-only blob survived `git gc`!
    assert!(env.git(&uu_path, &["checkout", "--", "staged_del.txt"]).status.success());
    assert_eq!(
        fs::read_to_string(uu_path.join("staged_del.txt")).unwrap(),
        "staged-only-payload-999\n"
    );

    // 2. Symlinked parent dir (`rm -rf sub && ln -s <ext> sub`) + file->dir typechange + precious ignored data!
    #[cfg(unix)]
    {
        let ext_dir = env.scratch.path().join("external-real-dir");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(ext_dir.join("file.txt"), b"EXTERNAL-DO-NOT-INGEST\n").unwrap();

        let sb_sym = PathBuf::from(env.run_ok(&["new", "sym-typechange", "--no-warm"]).trim());
        fs::remove_dir_all(sb_sym.join("sub")).unwrap();
        std::os::unix::fs::symlink(&ext_dir, sb_sym.join("sub")).unwrap();

        fs::remove_file(sb_sym.join("tracked_file")).unwrap();
        fs::create_dir_all(sb_sym.join("tracked_file")).unwrap();
        fs::write(sb_sym.join("tracked_file/inner.txt"), b"inside-replaced-dir\n").unwrap();

        // Precious gitignored user files (`prod.env`, `app.sqlite`, `data/dataset.parquet`)!
        fs::write(sb_sym.join("prod.env"), b"PROD_SECRET=123\n").unwrap();
        fs::write(sb_sym.join("app.sqlite"), b"SQLite format 3\0user-rows").unwrap();
        fs::create_dir_all(sb_sym.join("data")).unwrap();
        fs::write(sb_sym.join("data/dataset.parquet"), b"PAR1-precious-bytes").unwrap();

        let sym_close = env.run_ok(&["close", "sym-typechange", "--delete-branch", "--json"]);
        let sym_attic = extract_json_str(&sym_close, "attic_id");
        let sym_rest = env.run_ok(&["restore", &sym_attic, "--json"]);
        let sym_path = PathBuf::from(extract_json_str(&sym_rest, "path"));
        assert!(
            fs::symlink_metadata(sym_path.join("sub")).unwrap().file_type().is_symlink(),
            "sub MUST restore as a symlink, never colliding with HEAD's sub/file.txt!"
        );
        assert_eq!(
            fs::read_to_string(sym_path.join("tracked_file/inner.txt")).unwrap(),
            "inside-replaced-dir\n"
        );
        assert_eq!(fs::read_to_string(sym_path.join("prod.env")).unwrap(), "PROD_SECRET=123\n");
        assert_eq!(fs::read(sym_path.join("app.sqlite")).unwrap(), b"SQLite format 3\0user-rows");
        assert_eq!(
            fs::read(sym_path.join("data/dataset.parquet")).unwrap(),
            b"PAR1-precious-bytes"
        );
    }

    // 3. Unignored `target/new.txt` & `vendor/lost.txt` (no `CACHEDIR.TAG`) MUST report `idle-dirty`!
    let sb_unig = PathBuf::from(env.run_ok(&["new", "unig-target-vendor", "--no-warm"]).trim());
    let _ = env.run_ok(&["list", "--json"]); // prime `status-clean.bin`!
    fs::create_dir_all(sb_unig.join("target")).unwrap();
    fs::write(sb_unig.join("target/new.txt"), b"unignored-target-source\n").unwrap();
    let ls_dirty = env.run_ok(&["list", "--json"]);
    assert!(
        ls_dirty.contains("\"name\":\"unig-target-vendor\"") && ls_dirty.contains("dirty"),
        "unignored target/new.txt without CACHEDIR.TAG must report dirty in ztree list: {ls_dirty}"
    );
    let unig_close = env.run_ok(&["close", "unig-target-vendor", "--delete-branch", "--json"]);
    assert!(
        !unig_close.contains("\"attic_id\":null"),
        "unignored target/new.txt must archive to Attic!"
    );

    // 4. Two-stage `harvest --apply` (`MM` + `AD` + `git rm --cached` + `.gitignore` + hidden `chmod +x`)
    //    + diverged hidden-flag target refusal + empty-dir `--cherry-pick`!
    let app_target = PathBuf::from(env.run_ok(&["new", "apply-target", "--no-warm"]).trim());
    let app_src = PathBuf::from(env.run_ok(&["new", "apply-src", "--no-warm"]).trim());

    // `MM` on `both.txt` + `AD` on `temp_staged.txt` + `git rm --cached keep_local.db` + `.gitignore`!
    fs::write(app_src.join("both.txt"), b"staged-v1\n").unwrap();
    env.git(&app_src, &["add", "both.txt"]);
    fs::write(app_src.join("both.txt"), b"unstaged-v2\n").unwrap();

    fs::write(app_src.join("temp_staged.txt"), b"staged-then-rm\n").unwrap();
    env.git(&app_src, &["add", "temp_staged.txt"]);
    fs::remove_file(app_src.join("temp_staged.txt")).unwrap();

    assert!(env.git(&app_src, &["rm", "--cached", "-q", "keep_local.db"]).status.success());
    fs::write(app_src.join("keep_local.db"), b"updated-untracked-db\n").unwrap();
    fs::write(
        app_src.join(".gitignore"),
        b".venv/\nnode_modules/\n.pytest_cache/\n*.env\n*.sqlite\ndata/\n/keep_local.db\n",
    )
    .unwrap();
    env.git(&app_src, &["add", ".gitignore"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        env.git(&app_src, &["update-index", "--assume-unchanged", "tool.sh"]);
        fs::set_permissions(app_src.join("tool.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    env.run_ok(&["harvest", "apply-src", "--apply", "--into", app_target.to_str().unwrap()]);
    let tgt_por = String::from_utf8_lossy(&env.git(&app_target, &["status", "--porcelain"]).stdout)
        .into_owned();
    assert!(tgt_por.contains("MM both.txt"), "two-stage MM missing in target: {tgt_por}");
    assert!(tgt_por.contains("AD temp_staged.txt"), "two-stage AD missing in target: {tgt_por}");
    assert!(tgt_por.contains("D  keep_local.db"), "git rm --cached missing in target: {tgt_por}");
    assert_eq!(
        fs::read_to_string(app_target.join("keep_local.db")).unwrap(),
        "updated-untracked-db\n",
        "git rm --cached + .gitignore local file MUST survive harvest --apply!"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmode = fs::metadata(app_target.join("tool.sh")).unwrap().permissions().mode() & 0o111;
        assert_ne!(tmode, 0, "assume-unchanged chmod +x must propagate during harvest --apply!");
    }

    // Diverged hidden-flag target MUST be refused without overwriting target's committed change!
    let div_target = PathBuf::from(env.run_ok(&["new", "div-target", "--no-warm"]).trim());
    fs::write(div_target.join("tool.sh"), b"#!/bin/sh\necho target-diverged-commit\n").unwrap();
    env.git(&div_target, &["add", "tool.sh"]);
    env.git(&div_target, &["commit", "-q", "-m", "diverge tool.sh in target"]);

    let div_src =
        PathBuf::from(env.run_ok(&["new", "div-src", "--base", "HEAD", "--no-warm"]).trim());
    env.git(&div_src, &["update-index", "--assume-unchanged", "tool.sh"]);
    fs::write(div_src.join("tool.sh"), b"#!/bin/sh\necho sandbox-hidden-edit\n").unwrap();
    let _ = env.run_err(&["harvest", "div-src", "--apply", "--into", div_target.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(div_target.join("tool.sh")).unwrap(),
        "#!/bin/sh\necho target-diverged-commit\n",
        "diverged target file MUST NOT be overwritten by sandbox assume-unchanged file!"
    );

    // Leftover empty directory MUST NOT block `harvest --cherry-pick`!
    let cp_empty = PathBuf::from(env.run_ok(&["new", "cp-empty-dir", "--no-warm"]).trim());
    fs::create_dir_all(cp_empty.join("leftover_empty_dir")).unwrap();
    fs::write(cp_empty.join("committed_ok.txt"), b"ok\n").unwrap();
    env.git(&cp_empty, &["add", "committed_ok.txt"]);
    env.git(&cp_empty, &["commit", "-q", "-m", "commit alongside empty dir"]);
    let cp_tgt = PathBuf::from(env.run_ok(&["new", "cp-empty-tgt", "--no-warm"]).trim());
    env.run_ok(&["harvest", "cp-empty-dir", "--cherry-pick", "--into", cp_tgt.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(cp_tgt.join("committed_ok.txt")).unwrap(), "ok\n");
}

#[test]
fn round11_split_index_unmerged_uu_repeated_restore_branch_safety_and_same_tick_clean_cache() {
    let extract_json_str = |js: &str, key: &str| -> Option<String> {
        let pat = format!("\"{key}\":\"");
        js.split(&pat).nth(1).and_then(|s| s.split('"').next()).map(|s| s.to_string())
    };
    let env = common::TestEnv::new("round11-attic");

    // 1. Split-index (`git update-index --split-index`) + unmerged `UU` + staged `AD` surviving `sharedindex` deletion & `gc --prune=now`:
    fs::write(env.repo_dir.join("keep_in_shared.txt"), b"lives-only-in-sharedindex\n").unwrap();
    fs::write(env.repo_dir.join("conflict_split.txt"), b"base-line\n").unwrap();
    env.git(&env.repo_dir, &["add", "keep_in_shared.txt", "conflict_split.txt"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "seed conflict_split"]);

    let sp_sb =
        PathBuf::from(env.run_ok(&["new", "split-uu", "--owner-pid", "0", "--no-warm"]).trim());
    // Force `keep_in_shared.txt` into `sharedindex.<sha>` (`--index-version 2` avoids upstream Git 2.56's v4+splitIndex bug), then record `AD` + `UU` in delta index!
    env.git(&sp_sb, &["update-index", "--index-version", "2", "--split-index"]);
    fs::write(sp_sb.join("staged_split_ad.txt"), b"split-ad-precious-blob\n").unwrap();
    env.git(&sp_sb, &["add", "staged_split_ad.txt"]);
    fs::remove_file(sp_sb.join("staged_split_ad.txt")).unwrap();

    let mk_blob = |content: &[u8]| -> String {
        let mut child = std::process::Command::new("git")
            .current_dir(&sp_sb)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), content).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let sb1 = mk_blob(b"split-base\n");
    let sb2 = mk_blob(b"split-ours\n");
    let sb3 = mk_blob(b"split-theirs\n");
    let mut ui = std::process::Command::new("git")
        .current_dir(&sp_sb)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        let sin = ui.stdin.as_mut().unwrap();
        writeln!(sin, "0 0000000000000000000000000000000000000000 0\tconflict_split.txt").unwrap();
        writeln!(sin, "100644 {sb1} 1\tconflict_split.txt").unwrap();
        writeln!(sin, "100644 {sb2} 2\tconflict_split.txt").unwrap();
        writeln!(sin, "100644 {sb3} 3\tconflict_split.txt").unwrap();
    }
    assert!(ui.wait().unwrap().success());
    fs::write(
        sp_sb.join("conflict_split.txt"),
        b"<<<<<<< ours\nsplit-ours\n=======\nsplit-theirs\n>>>>>>>\n",
    )
    .unwrap();

    let sp_close = env.run_ok(&["close", "split-uu", "--delete-branch", "--json"]);
    let sp_aid = extract_json_str(&sp_close, "attic_id").expect("split-uu attic_id");
    // Delete any `sharedindex.*` files in `.git` AND `.git/worktrees/*` AND run `git gc --prune=now`!
    for dir in [env.repo_dir.join(".git"), env.repo_dir.join(".git/worktrees")] {
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if ent.file_name().to_string_lossy().starts_with("sharedindex.") {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
    }
    env.git(&env.repo_dir, &["gc", "--prune=now", "--quiet"]);

    let sp_rest = env.scratch.path().join("restored-split-uu");
    env.run_ok(&["restore", &sp_aid, "--into", sp_rest.to_str().unwrap()]);
    let stg = String::from_utf8_lossy(&env.git(&sp_rest, &["ls-files", "-u"]).stdout).into_owned();
    assert!(
        stg.contains(" 1\tconflict_split.txt")
            && stg.contains(" 2\tconflict_split.txt")
            && stg.contains(" 3\tconflict_split.txt"),
        "standalone unsplit index.raw.zst must restore UU stages 1/2/3 without sharedindex: {stg}"
    );
    assert_eq!(
        String::from_utf8_lossy(&env.git(&sp_rest, &["show", ":0:keep_in_shared.txt"]).stdout),
        "lives-only-in-sharedindex\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&env.git(&sp_rest, &["show", ":0:staged_split_ad.txt"]).stdout),
        "split-ad-precious-blob\n"
    );

    // 2. Repeated `restore --into` MUST NOT clobber commits made on the first `-attic-<id>` fallback branch!
    let fb_sb =
        PathBuf::from(env.run_ok(&["new", "fb-repeat", "--owner-pid", "0", "--no-warm"]).trim());
    fs::write(fb_sb.join("fb_tip.txt"), b"tip-commit\n").unwrap();
    env.git(&fb_sb, &["add", "fb_tip.txt"]);
    env.git(&fb_sb, &["commit", "-q", "-m", "branch tip commit"]);
    let orig_tip =
        String::from_utf8_lossy(&env.git(&fb_sb, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    env.git(&fb_sb, &["checkout", "--detach", "-q", "HEAD~1"]);
    fs::write(fb_sb.join("fb.txt"), b"dirty-fb\n").unwrap();
    let fb_close = env.run_ok(&["close", "fb-repeat", "--delete-branch", "--json"]);
    let fb_aid = extract_json_str(&fb_close, "attic_id").expect("fb_aid");
    // Occupy `ztree/fb-repeat` at `main` so `restore` allocates `ztree/fb-repeat-attic-<id>`!
    env.git(&env.repo_dir, &["branch", "ztree/fb-repeat", "HEAD"]);

    let r1 = env.scratch.path().join("fb-rest-1");
    env.run_ok(&["restore", &fb_aid, "--into", r1.to_str().unwrap()]);
    let br1 = format!("ztree/fb-repeat-attic-{}", &fb_aid[fb_aid.len() - 8..]);
    assert_eq!(
        String::from_utf8_lossy(&env.git(&env.repo_dir, &["rev-parse", &br1]).stdout).trim(),
        orig_tip
    );
    env.git(&r1, &["checkout", "-q", &br1]);
    fs::write(r1.join("precious_after_restore.txt"), b"must-not-lose-this-commit\n").unwrap();
    env.git(&r1, &["add", "precious_after_restore.txt"]);
    env.git(&r1, &["commit", "-q", "-m", "commit on fallback branch"]);
    let br1_tip =
        String::from_utf8_lossy(&env.git(&r1, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    env.git(&r1, &["checkout", "--detach", "-q"]);

    let r2 = env.scratch.path().join("fb-rest-2");
    env.run_ok(&["restore", &fb_aid, "--into", r2.to_str().unwrap()]);
    let br1_after = String::from_utf8_lossy(&env.git(&env.repo_dir, &["rev-parse", &br1]).stdout)
        .trim()
        .to_string();
    assert_eq!(
        br1_after, br1_tip,
        "second restore MUST create numbered fallback branch instead of resetting {br1}!"
    );
    let br2 = format!("{br1}-1");
    assert_eq!(
        String::from_utf8_lossy(&env.git(&env.repo_dir, &["rev-parse", &br2]).stdout).trim(),
        orig_tip
    );

    // 3. Same-tick `status-clean.bin` invalidation when untracked file is added & dir mtime restored:
    let st_sb =
        PathBuf::from(env.run_ok(&["new", "same-tick-sb", "--owner-pid", "0", "--no-warm"]).trim());
    fs::create_dir_all(st_sb.join("src")).unwrap();
    let _ = env.run_ok(&["status", "same-tick-sb"]);
    let ref_dir = env.scratch.path().join("mtime_ref");
    fs::create_dir_all(&ref_dir).unwrap();
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("touch")
            .args(["-r", st_sb.join("src").to_str().unwrap(), ref_dir.to_str().unwrap()])
            .status();
    }
    fs::write(st_sb.join("src/new_same_tick.rs"), b"pub fn sneaky() {}\n").unwrap();
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("touch")
            .args(["-r", ref_dir.to_str().unwrap(), st_sb.join("src").to_str().unwrap()])
            .status();
    }
    let st_close = env.run_ok(&["close", "same-tick-sb", "--json"]);
    let st_aid = extract_json_str(&st_close, "attic_id")
        .expect("same-tick untracked file MUST invalidate status-clean.bin and archive to Attic!");
    let st_rest = env.scratch.path().join("same-tick-rest");
    env.run_ok(&["restore", &st_aid, "--into", st_rest.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(st_rest.join("src/new_same_tick.rs")).unwrap(),
        "pub fn sneaky() {}\n"
    );
}

#[test]
fn round12_symlink_del_guard_ignored_out_nested_git_sparse_restore_and_dir_to_file_apply() {
    let extract_json_str = |js: &str, key: &str| -> Option<String> {
        let pat = format!("\"{key}\":\"");
        js.split(&pat).nth(1).and_then(|s| s.split('"').next()).map(|s| s.to_string())
    };
    let env = common::TestEnv::new("round12-edges");

    // 1. Tracked symlink `data -> <outside>` + `AD data/a` MUST NEVER unlink `<outside>/a` on `restore`!
    #[cfg(unix)]
    {
        let outside_shared = env.scratch.path().join("outside-shared-data");
        fs::create_dir_all(&outside_shared).unwrap();
        fs::write(outside_shared.join("a"), b"PRECIOUS_EXTERNAL_FILE\n").unwrap();
        std::os::unix::fs::symlink(&outside_shared, env.repo_dir.join("data")).unwrap();
        env.git(&env.repo_dir, &["add", "data"]);
        env.git(&env.repo_dir, &["commit", "-q", "-m", "track symlink data"]);

        let sym_sb = PathBuf::from(
            env.run_ok(&["new", "sym-del-sb", "--owner-pid", "0", "--no-warm"]).trim(),
        );
        fs::remove_file(sym_sb.join("data")).unwrap();
        fs::create_dir_all(sym_sb.join("data")).unwrap();
        fs::write(sym_sb.join("data/a"), b"staged-inside-dir\n").unwrap();
        env.git(&sym_sb, &["add", "-A"]);
        fs::remove_dir_all(sym_sb.join("data")).unwrap();
        std::os::unix::fs::symlink(&outside_shared, sym_sb.join("data")).unwrap();

        let sym_close = env.run_ok(&["close", "sym-del-sb", "--delete-branch", "--json"]);
        let sym_aid = extract_json_str(&sym_close, "attic_id").expect("sym_aid");
        let sym_rest = env.scratch.path().join("sym-del-rest");
        env.run_ok(&["restore", &sym_aid, "--into", sym_rest.to_str().unwrap()]);
        assert_eq!(
            fs::read_to_string(outside_shared.join("a")).unwrap(),
            "PRECIOUS_EXTERNAL_FILE\n",
            "restore MUST NOT follow symlink ancestor `data -> outside_shared` when replaying deleted_tracked_paths!"
        );
    }

    // 2. Ignored regular file named `out` + ignored nested Git repo `ext/.git` with local commit:
    fs::write(env.repo_dir.join(".gitignore"), b".venv/\nout\next/\n").unwrap();
    fs::create_dir_all(env.repo_dir.join("dir_swap")).unwrap();
    fs::write(env.repo_dir.join("dir_swap/old.txt"), b"old-tracked\n").unwrap();
    fs::write(env.repo_dir.join("A.txt"), b"plain-A\n").unwrap();
    fs::write(env.repo_dir.join("[A].txt"), b"bracket-v0\n").unwrap();
    env.git(&env.repo_dir, &["add", ".gitignore", "dir_swap/old.txt", "A.txt", "[A].txt"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "seed round12"]);

    let ig_sb =
        PathBuf::from(env.run_ok(&["new", "ig-out-ext", "--owner-pid", "0", "--no-warm"]).trim());
    fs::write(ig_sb.join("out"), b"job-stdout-capture\n").unwrap();
    fs::create_dir_all(ig_sb.join("ext")).unwrap();
    env.git(&ig_sb.join("ext"), &["init", "-q", "-b", "main"]);
    env.git(&ig_sb.join("ext"), &["config", "user.email", "test@zentree.local"]);
    env.git(&ig_sb.join("ext"), &["config", "user.name", "ZenTree Test"]);
    fs::write(ig_sb.join("ext/sub.rs"), b"pub const EXT: u8 = 7;\n").unwrap();
    env.git(&ig_sb.join("ext"), &["add", "sub.rs"]);
    env.git(&ig_sb.join("ext"), &["commit", "-q", "-m", "local nested commit"]);
    let ext_oid =
        String::from_utf8_lossy(&env.git(&ig_sb.join("ext"), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

    let ig_close = env.run_ok(&["close", "ig-out-ext", "--delete-branch", "--json"]);
    let ig_aid = extract_json_str(&ig_close, "attic_id").expect("ig_aid");
    let ig_rest = env.scratch.path().join("ig-out-ext-rest");
    env.run_ok(&["restore", &ig_aid, "--into", ig_rest.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(ig_rest.join("out")).unwrap(), "job-stdout-capture\n");
    assert_eq!(
        String::from_utf8_lossy(&env.git(&ig_rest.join("ext"), &["rev-parse", "HEAD"]).stdout)
            .trim(),
        ext_oid,
        "ignored nested Git repo commit history MUST survive close + restore!"
    );

    // 3. Unstaged `dir -> file` swap in `harvest --apply` + `--literal-pathspecs` `[A].txt` check:
    let df_sb = PathBuf::from(env.run_ok(&["new", "df-apply-sb", "--no-warm"]).trim());
    fs::remove_dir_all(df_sb.join("dir_swap")).unwrap();
    fs::write(df_sb.join("dir_swap"), b"now-a-regular-file\n").unwrap();
    let df_tgt = PathBuf::from(env.run_ok(&["new", "df-apply-tgt", "--no-warm"]).trim());
    env.run_ok(&["harvest", "df-apply-sb", "--apply", "--into", df_tgt.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(df_tgt.join("dir_swap")).unwrap(), "now-a-regular-file\n");

    let brk_tgt = PathBuf::from(env.run_ok(&["new", "brk-tgt", "--no-warm"]).trim());
    fs::write(brk_tgt.join("[A].txt"), b"target-diverged-bracket\n").unwrap();
    env.git(&brk_tgt, &["--literal-pathspecs", "add", "--", "[A].txt"]);
    env.git(&brk_tgt, &["commit", "-q", "-m", "diverge [A].txt in target"]);

    let brk_sb = PathBuf::from(env.run_ok(&["new", "brk-sb", "--no-warm"]).trim());
    env.git(&brk_sb, &["--literal-pathspecs", "update-index", "--skip-worktree", "[A].txt"]);
    fs::write(brk_sb.join("[A].txt"), b"sandbox-hidden-bracket\n").unwrap();
    let _ = env.run_err(&["harvest", "brk-sb", "--apply", "--into", brk_tgt.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(brk_tgt.join("[A].txt")).unwrap(),
        "target-diverged-bracket\n",
        "--literal-pathspecs must detect diverged [A].txt instead of globbing A.txt!"
    );

    // 4. Round 13: `ztree gc` MUST NEVER delete completed Attic snapshots even when `ztree.key` is
    //    unreadable (`0000`) or missing (nor mint a replacement key while snapshots exist), AND
    //    `v1/locks/` MUST NOT leak `warm-cancel-*.flag` files across `close`/`compact`/`gc`:
    let gc_sb = PathBuf::from(env.run_ok(&["new", "gc-safe-sb", "--no-warm"]).trim());
    fs::write(gc_sb.join("handwritten.txt"), b"never-delete-my-attic-snapshot\n").unwrap();
    let gc_close = env.run_ok(&["close", "gc-safe-sb", "--delete-branch", "--json"]);
    let gc_aid = extract_json_str(&gc_close, "attic_id").expect("gc_aid");
    let snap_dir = env.cache_dir.join("attic").join(&gc_aid);
    assert!(snap_dir.join("meta.sig").is_file());
    // Backdate snapshot directory mtime past 24h (`> DEFAULT_TTL_SECS`) to trigger any GC age check:
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let cs = CString::new(snap_dir.as_os_str().as_bytes()).unwrap();
        let old_ts = [
            libc::timespec { tv_sec: 946_684_800, tv_nsec: 0 },
            libc::timespec { tv_sec: 946_684_800, tv_nsec: 0 },
        ];
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                cs.as_ptr(),
                old_ts.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            );
        }
        let key_path = env.cache_dir.join("v1").join("ztree.key");
        let saved_key = fs::read(&key_path).unwrap();

        // Case A: unreadable `ztree.key` (`0000`) -> `gc` must leave `snap_dir` 100% untouched:
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o000)).unwrap();
        let _ = env.ztree_cmd().arg("gc").output().unwrap();
        assert!(
            snap_dir.join("dirty.tar.zst").is_file() && snap_dir.join("meta.sig").is_file(),
            "gc MUST NOT delete completed Attic snapshot when ztree.key is unreadable!"
        );

        // Case B: missing `ztree.key` while Attic snapshots exist -> must NOT mint a new key or delete snapshot:
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&key_path).unwrap();
        let _ = env.ztree_cmd().arg("gc").output().unwrap();
        assert!(
            !key_path.exists(),
            "load_or_init_secret MUST NOT mint a replacement key when existing Attic snapshots exist!"
        );
        assert!(
            snap_dir.join("dirty.tar.zst").is_file() && snap_dir.join("meta.sig").is_file(),
            "gc MUST NOT delete completed Attic snapshot when ztree.key is missing!"
        );

        // Restore original key -> snapshot restores byte-for-byte!
        fs::write(&key_path, &saved_key).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let gc_rest = env.scratch.path().join("gc-safe-restored");
        env.run_ok(&["restore", &gc_aid, "--into", gc_rest.to_str().unwrap()]);
        assert_eq!(
            fs::read_to_string(gc_rest.join("handwritten.txt")).unwrap(),
            "never-delete-my-attic-snapshot\n"
        );
    }

    // Verify zero `warm-cancel-*.flag` files remain in `v1/locks/`:
    let locks_dir = env.cache_dir.join("v1").join("locks");
    if let Ok(rd) = fs::read_dir(&locks_dir) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("warm-cancel-"),
                "leaked warm-cancel flag file in v1/locks/: {name}"
            );
        }
    }

    // 5. Round 14: Uninitialized submodule folder with user files (`vendorlib/notes.txt`,
    //    `vendorlib/src/new.c`) + `submodule.recurse=true` + `refs/worktree/*` + non-UTF8/\n repo:
    let sub_src = env.scratch.path().join("vendorlib-origin");
    fs::create_dir_all(&sub_src).unwrap();
    env.git(&sub_src, &["init", "-q"]);
    env.git(&sub_src, &["config", "user.email", "sub@zentree.test"]);
    env.git(&sub_src, &["config", "user.name", "ZenTree Sub"]);
    fs::write(sub_src.join("lib.c"), b"int vendor(void) { return 1; }\n").unwrap();
    env.git(&sub_src, &["add", "lib.c"]);
    env.git(&sub_src, &["commit", "-q", "-m", "init vendorlib"]);

    env.git(
        &env.repo_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.to_str().unwrap(),
            "vendorlib",
        ],
    );
    env.git(&env.repo_dir, &["commit", "-q", "-m", "add vendorlib submodule"]);
    env.git(&env.repo_dir, &["config", "submodule.recurse", "true"]);

    // `ztree new` MUST succeed even when `submodule.recurse=true` is configured!
    let sm_sb = PathBuf::from(env.run_ok(&["new", "uninit-sub-sb", "--no-warm"]).trim());
    assert!(!sm_sb.join("vendorlib/.git").exists());
    fs::create_dir_all(sm_sb.join("vendorlib/src")).unwrap();
    fs::write(sm_sb.join("vendorlib/notes.txt"), b"precious-sub-notes\n").unwrap();
    fs::write(sm_sb.join("vendorlib/src/new.c"), b"int extra(void) { return 2; }\n").unwrap();

    // `harvest --apply` MUST copy files placed inside the uninitialized submodule folder:
    let sm_tgt = PathBuf::from(env.run_ok(&["new", "uninit-sub-tgt", "--no-warm"]).trim());
    env.run_ok(&["harvest", "uninit-sub-sb", "--apply", "--into", sm_tgt.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(sm_tgt.join("vendorlib/notes.txt")).unwrap(),
        "precious-sub-notes\n"
    );
    assert_eq!(
        fs::read_to_string(sm_tgt.join("vendorlib/src/new.c")).unwrap(),
        "int extra(void) { return 2; }\n"
    );

    // `close` MUST snapshot `vendorlib/*` to Attic (never silently delete!) and `restore` recovers:
    let sm_close = env.run_ok(&["close", "uninit-sub-sb", "--delete-branch", "--json"]);
    let sm_aid = extract_json_str(&sm_close, "attic_id")
        .expect("uninitialized submodule with user files MUST create Attic snapshot!");
    let sm_rest = env.scratch.path().join("uninit-sub-restored");
    env.run_ok(&["restore", &sm_aid, "--into", sm_rest.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(sm_rest.join("vendorlib/notes.txt")).unwrap(),
        "precious-sub-notes\n"
    );
    assert_eq!(
        fs::read_to_string(sm_rest.join("vendorlib/src/new.c")).unwrap(),
        "int extra(void) { return 2; }\n"
    );

    // Per-worktree ref (`refs/worktree/saved`) MUST block `close` so worktree-only refs aren't lost:
    let wtref_sb = PathBuf::from(env.run_ok(&["new", "wtref-sb", "--no-warm"]).trim());
    env.git(&wtref_sb, &["update-ref", "refs/worktree/saved", "HEAD"]);
    let _ = env.run_err(&["close", "wtref-sb"]);
    env.git(&wtref_sb, &["update-ref", "-d", "refs/worktree/saved"]);
    env.run_ok(&["close", "wtref-sb", "--delete-branch"]);

    // Non-UTF8 (`0xE9` on Linux; multi-byte UTF-8 on APFS/BSD) + embedded `\n` repository path:
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        #[cfg(target_os = "linux")]
        let weird_bytes: &[u8] = b"repo_\xe9\nline2";
        #[cfg(not(target_os = "linux"))]
        let weird_bytes: &[u8] = b"repo_caf\xc3\xa9\nline2";
        let weird_repo = env.scratch.path().join(OsStr::from_bytes(weird_bytes));
        fs::create_dir_all(&weird_repo).unwrap();
        env.git(&weird_repo, &["init", "-q"]);
        env.git(&weird_repo, &["config", "user.email", "w@zentree.test"]);
        env.git(&weird_repo, &["config", "user.name", "Weird"]);
        fs::write(weird_repo.join("a.txt"), b"ok\n").unwrap();
        env.git(&weird_repo, &["add", "a.txt"]);
        env.git(&weird_repo, &["commit", "-q", "-m", "init"]);

        let mut new_cmd = env.ztree_cmd();
        new_cmd.current_dir(&weird_repo).args(["new", "weird-sb", "--no-warm"]);
        let out = new_cmd.output().unwrap();
        assert!(out.status.success(), "ztree new in non-UTF8/newline repo failed");

        let mut close_cmd = env.ztree_cmd();
        close_cmd.current_dir(&weird_repo).args(["close", "weird-sb", "--delete-branch"]);
        let cout = close_cmd.output().unwrap();
        assert!(
            cout.status.success(),
            "ztree close in non-UTF8/newline repo failed: {}",
            String::from_utf8_lossy(&cout.stderr)
        );
    }
}

#[test]
fn round15_unmarked_ignored_dirs_compact_nested_git_autostash_and_hooks_regression() {
    let env = common::TestEnv::new("round15-guardrails");
    let extract_json_str = |s: &str, key: &str| -> Option<String> {
        let pat = format!("\"{key}\":\"");
        let rest = &s[s.find(&pat)? + pat.len()..];
        Some(rest[..rest.find('"')?].to_string())
    };

    // 1. Gitignored `vendor/patch.diff` and `out/results.csv` WITHOUT cache markers MUST be
    //    preserved in Attic on `close`, while `target/` WITH a valid `CACHEDIR.TAG` is skipped!
    fs::write(env.repo_dir.join(".gitignore"), "vendor/\nout/\ntarget/\n").unwrap();
    env.git(&env.repo_dir, &["add", ".gitignore"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "ignore vendor out target"]);

    let ign_sb = PathBuf::from(env.run_ok(&["new", "ign-sb", "--no-warm"]).trim());
    fs::create_dir_all(ign_sb.join("vendor")).unwrap();
    fs::write(ign_sb.join("vendor/patch.diff"), b"precious-vendor-patch\n").unwrap();
    fs::create_dir_all(ign_sb.join("out")).unwrap();
    fs::write(ign_sb.join("out/results.csv"), b"acc,0.99\n").unwrap();
    fs::create_dir_all(ign_sb.join("target/debug")).unwrap();
    fs::write(
        ign_sb.join("target/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n# cargo\n",
    )
    .unwrap();
    fs::write(ign_sb.join("target/debug/blob.bin"), vec![0xABu8; 4096]).unwrap();

    let close_json = env.run_ok(&["close", "ign-sb", "--delete-branch", "--json"]);
    let aid = extract_json_str(&close_json, "attic_id")
        .expect("unmarked gitignored vendor/ and out/ MUST trigger Attic snapshot");
    let rest_dir = env.scratch.path().join("ign-restored");
    env.run_ok(&["restore", &aid, "--into", rest_dir.to_str().unwrap()]);
    assert_eq!(
        fs::read_to_string(rest_dir.join("vendor/patch.diff")).unwrap(),
        "precious-vendor-patch\n"
    );
    assert_eq!(fs::read_to_string(rest_dir.join("out/results.csv")).unwrap(), "acc,0.99\n");
    assert!(
        !rest_dir.join("target/debug/blob.bin").exists(),
        "verified CACHEDIR.TAG target/ should not bloat Attic"
    );

    // 2. `ztree compact` MUST preserve `target/ext/.git` nested repos without touching them:
    let cmp_sb = PathBuf::from(env.run_ok(&["new", "cmp-nested", "--no-warm"]).trim());
    fs::create_dir_all(cmp_sb.join("target/ext/.git")).unwrap();
    fs::write(cmp_sb.join("target/ext/keep.rs"), b"pub fn nested() {}\n").unwrap();
    env.run_ok(&["compact", "cmp-nested"]);
    assert!(
        cmp_sb.join("target/ext/keep.rs").exists(),
        "ztree compact must NEVER delete a target/ directory containing a nested .git!"
    );
    fs::remove_dir_all(cmp_sb.join("target")).unwrap();
    env.run_ok(&["close", "cmp-nested", "--delete-branch"]);

    // 3. `MERGE_AUTOSTASH` (left by conflicted `git merge --squash --autostash`) MUST block
    //    both `harvest` and `close`:
    env.git(&env.repo_dir, &["checkout", "-q", "-b", "conflict-side"]);
    fs::write(env.repo_dir.join("README.md"), b"# conflicting side\n").unwrap();
    env.git(&env.repo_dir, &["add", "README.md"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "conflict side"]);
    env.git(&env.repo_dir, &["checkout", "-q", "main"]);

    let st_sb = PathBuf::from(env.run_ok(&["new", "autostash-sb", "--no-warm"]).trim());
    fs::write(st_sb.join("README.md"), b"# sandbox head diverge\n").unwrap();
    env.git(&st_sb, &["add", "README.md"]);
    env.git(&st_sb, &["commit", "-q", "-m", "diverge readme"]);
    // Dirty another tracked/staged file or README so `--autostash` creates `MERGE_AUTOSTASH`:
    fs::write(st_sb.join(".gitignore"), "vendor/\nout/\ntarget/\nextra_autostash\n").unwrap();
    let _ = std::process::Command::new("git")
        .current_dir(&st_sb)
        .args(["merge", "--squash", "--autostash", "conflict-side"])
        .output()
        .unwrap();
    let close_as_out = env.run_err(&["close", "autostash-sb"]);
    let close_as = String::from_utf8_lossy(&close_as_out.stderr);
    assert!(
        close_as.contains("in-progress")
            || close_as.contains("sequencer")
            || close_as.contains("MERGE"),
        "expected autostash/conflict refusal, got: {close_as}"
    );
    let harv_as_out = env.run_err(&["harvest", "autostash-sb", "--apply"]);
    let harv_as = String::from_utf8_lossy(&harv_as_out.stderr);
    assert!(
        harv_as.contains("unresolved")
            || harv_as.contains("sequencer")
            || harv_as.contains("MERGE_AUTOSTASH")
            || harv_as.contains("in-progress"),
        "expected harvest refusal on conflicted MERGE_AUTOSTASH sandbox, got: {harv_as}"
    );
    // Also verify `--into <target>` refuses applying into a target with `MERGE_AUTOSTASH` even if clean index:
    let clean_src = PathBuf::from(env.run_ok(&["new", "clean-src-sb", "--no-warm"]).trim());
    fs::write(clean_src.join("extra_clean.txt"), b"ok\n").unwrap();
    let into_as_out =
        env.run_err(&["harvest", "clean-src-sb", "--apply", "--into", st_sb.to_str().unwrap()]);
    let into_as = String::from_utf8_lossy(&into_as_out.stderr);
    assert!(
        into_as.contains("MERGE_AUTOSTASH")
            || into_as.contains("AUTO_MERGE")
            || into_as.contains("dirty")
            || into_as.contains("active Git"),
        "expected --into target MERGE_AUTOSTASH refusal, got: {into_as}"
    );
    env.run_ok(&["close", "clean-src-sb", "--delete-branch"]);
    // Abort conflicted merge + autostash in `st_sb`, then close cleanly:
    env.git(&st_sb, &["reset", "--merge"]);
    let st_gd_raw = fs::read_to_string(st_sb.join(".git")).unwrap();
    let st_gd = PathBuf::from(st_gd_raw.trim().strip_prefix("gitdir: ").unwrap());
    let _ = fs::remove_file(st_gd.join("MERGE_AUTOSTASH"));
    env.run_ok(&["close", "autostash-sb", "--delete-branch"]);

    // 4. `--bundle` MUST reject `/tmp/...` and dangling symlinks targeting `/tmp/...`, while writing
    //    valid bundles atomically:
    let bnd_sb = PathBuf::from(env.run_ok(&["new", "bnd-sb", "--no-warm"]).trim());
    fs::write(bnd_sb.join("feat.txt"), b"bundle-ok\n").unwrap();
    env.git(&bnd_sb, &["add", "feat.txt"]);
    env.git(&bnd_sb, &["commit", "-q", "-m", "bundle commit"]);
    #[cfg(unix)]
    {
        let bad_tmp_out =
            env.run_err(&["harvest", "bnd-sb", "--bundle", "/tmp/ztree-forbid.bundle"]);
        let bad_tmp = String::from_utf8_lossy(&bad_tmp_out.stderr);
        assert!(bad_tmp.contains("unsafe"), "expected /tmp bundle refusal: {bad_tmp}");
        let dang = env.scratch.path().join("dangling_to_tmp");
        std::os::unix::fs::symlink("/tmp/ztree-forbid-dir", &dang).unwrap();
        let via_dang = dang.join("escape.bundle");
        let bad_dang_out =
            env.run_err(&["harvest", "bnd-sb", "--bundle", via_dang.to_str().unwrap()]);
        let bad_dang = String::from_utf8_lossy(&bad_dang_out.stderr);
        assert!(
            bad_dang.contains("unsafe"),
            "expected dangling symlink -> /tmp refusal: {bad_dang}"
        );
    }
    let ok_bundle = env.scratch.path().join("safe.bundle");
    env.run_ok(&["harvest", "bnd-sb", "--bundle", ok_bundle.to_str().unwrap()]);
    assert!(ok_bundle.metadata().unwrap().len() > 32);
    env.run_ok(&["close", "bnd-sb", "--delete-branch"]);

    // 5. `core.hooksPath` `post-checkout` hook MUST receive `$1 = 0000...` on `ztree new` AND
    //    MUST NOT fire or abort during `ztree restore`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hooks_dir = env.scratch.path().join("custom-hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook_log = env.scratch.path().join("hook-invocations.log");
        let hook_script = format!(
            "#!/bin/sh\necho \"$1|$2|$3\" >> \"{}\"\nif [ \"$ZWT_FAIL_HOOK\" = \"1\" ]; then exit 99; fi\n",
            hook_log.display()
        );
        let hook_file = hooks_dir.join("post-checkout");
        fs::write(&hook_file, hook_script.as_bytes()).unwrap();
        fs::set_permissions(&hook_file, fs::Permissions::from_mode(0o755)).unwrap();
        env.git(&env.repo_dir, &["config", "core.hooksPath", hooks_dir.to_str().unwrap()]);

        let hk_sb = PathBuf::from(env.run_ok(&["new", "hk-sb", "--no-warm"]).trim());
        let logged = fs::read_to_string(&hook_log).unwrap_or_default();
        assert!(
            logged.starts_with("0000000000000000000000000000000000000000|"),
            "post-checkout via core.hooksPath MUST receive null old-HEAD ($1=0000...), got: {logged:?}"
        );
        fs::write(hk_sb.join("hook_dirty.txt"), b"restore-without-hooks\n").unwrap();
        let hk_close = env.run_ok(&["close", "hk-sb", "--delete-branch", "--json"]);
        let hk_aid = extract_json_str(&hk_close, "attic_id").unwrap();

        // Even with `ZWT_FAIL_HOOK=1` (failing `post-checkout`), `ztree restore` MUST succeed cleanly!
        let hk_rest = env.scratch.path().join("hk-restored");
        let mut rcmd = env.ztree_cmd();
        rcmd.env("ZWT_FAIL_HOOK", "1").args([
            "restore",
            &hk_aid,
            "--into",
            hk_rest.to_str().unwrap(),
        ]);
        let rout = rcmd.output().unwrap();
        assert!(
            rout.status.success(),
            "ztree restore must suppress post-checkout hooks: {}",
            String::from_utf8_lossy(&rout.stderr)
        );
        assert_eq!(
            fs::read_to_string(hk_rest.join("hook_dirty.txt")).unwrap(),
            "restore-without-hooks\n"
        );
    }
}
