mod common;

use std::{fs, path::PathBuf, process::Command};
use zentree::{
    auth::{keyed_fast_hash64, keyed_mac128},
    confinement::TestScratchDir,
    state::{
        AtticVerification, CandidateCacheDirFacts, CloseStage1Plan, SandboxFacts,
        authorize_build_compaction, authorize_sandbox_unlink, plan_close_or_gc,
    },
};

fn find_z3_bin() -> PathBuf {
    for cand in ["/home/pedro/.local/bin/z3", "/usr/bin/z3"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("z3")
}

#[test]
fn z3_formal_proofs_for_attic_before_unlink_and_descriptor_compaction() {
    let scratch = TestScratchDir::create("z3-proof").expect("scratch");
    let smt_path = scratch.path().join("zentree_invariants.smt2");

    let smt2 = r#"
(set-logic QF_LIA)

; --- Universe of Sandbox & Attic Facts ---
(declare-const managed Bool)
(declare-const inside_registry_root Bool)
(declare-const path_unprotected Bool)
(declare-const root_identity_matches_lease Bool)
(declare-const owner_alive Bool)
(declare-const open_proc_refs Int)
(assert (>= open_proc_refs 0))

(declare-const has_dirty_tracked Bool)
(declare-const has_staged Bool)
(declare-const has_untracked Bool)
(declare-const has_unmerged_commits Bool)
(declare-const has_git_state_or_stash Bool)
(declare-const ttl_expired Bool)
(declare-const is_auto_gc Bool)

(declare-const attic_present Bool)
(declare-const bundle_synced_and_verified Bool)
(declare-const tar_synced_and_verified Bool)
(declare-const metadata_mac_and_dir_synced Bool)

(define-fun has_precious_work () Bool
  (or has_dirty_tracked has_staged has_untracked has_unmerged_commits has_git_state_or_stash))

(define-fun common_gates () Bool
  (and managed
       (=> is_auto_gc inside_registry_root)
       path_unprotected
       root_identity_matches_lease
       (not owner_alive)
       (= open_proc_refs 0)
       (not has_git_state_or_stash)
       (=> is_auto_gc ttl_expired)))

(define-fun attic_satisfies () Bool
  (or (not has_precious_work)
      (and attic_present
           (=> (or has_unmerged_commits has_git_state_or_stash) bundle_synced_and_verified)
           (=> (or has_dirty_tracked has_staged has_untracked has_git_state_or_stash) tar_synced_and_verified)
           metadata_mac_and_dir_synced)))

(define-fun authorize_sandbox_unlink () Bool
  (and common_gates attic_satisfies))

; --- Candidate Build Cache Facts (Invariant 2) ---
(declare-const only_registry_root Bool)
(declare-const verified_regenerable_marker Bool)
(declare-const same_dev_and_owner Bool)
(declare-const zero_tracked_git_files Bool)

(define-fun authorize_build_compaction () Bool
  (and managed
       (=> only_registry_root inside_registry_root)
       path_unprotected
       root_identity_matches_lease
       (not owner_alive)
       (= open_proc_refs 0)
       (not has_git_state_or_stash)
       same_dev_and_owner
       zero_tracked_git_files
       verified_regenerable_marker))

; Theorem 1A (Confinement, Liveness, & Sequencer Gate): Unlink is NEVER permitted if unmanaged,
; protected, root-inode-swapped, owner-alive, open_proc_refs > 0, in-progress Git sequencer state,
; or non-expired/outside-registry on auto-GC.
(push 1)
(assert authorize_sandbox_unlink)
(assert (or (not managed)
            (and is_auto_gc (not inside_registry_root))
            (not path_unprotected)
            (not root_identity_matches_lease)
            owner_alive
            (> open_proc_refs 0)
            has_git_state_or_stash
            (and is_auto_gc (not ttl_expired))))
(check-sat) ; MUST BE unsat
(pop 1)

; Theorem 1B (Zero Work Loss / Attic-Before-Unlink): Unlink is NEVER permitted when ANY dirty,
; staged, untracked, unmerged, or sequencer state exists without a MAC-signed, synced Attic archive
; covering every required artifact class.
(push 1)
(assert authorize_sandbox_unlink)
(assert (or (and (or has_dirty_tracked has_staged has_untracked has_git_state_or_stash)
                 (not (and attic_present tar_synced_and_verified metadata_mac_and_dir_synced)))
            (and (or has_unmerged_commits has_git_state_or_stash)
                 (not (and attic_present bundle_synced_and_verified metadata_mac_and_dir_synced)))))
(check-sat) ; MUST BE unsat
(pop 1)

; Theorem 2 (Compaction Safety): Build compaction NEVER touches external worktrees, tracked Git
; files, cross-device mounts, unverified directories, live owners, open file descriptors, or
; sandboxes with active Git sequencer state.
(push 1)
(assert authorize_build_compaction)
(assert (or (not managed)
            (and only_registry_root (not inside_registry_root))
            (not path_unprotected)
            (not root_identity_matches_lease)
            owner_alive
            (> open_proc_refs 0)
            has_git_state_or_stash
            (not same_dev_and_owner)
            (not zero_tracked_git_files)
            (not verified_regenerable_marker)))
(check-sat) ; MUST BE unsat
(pop 1)

; Vacuity Guard A: Clean expired sandbox CAN unlink without Attic.
(push 1)
(assert (and authorize_sandbox_unlink is_auto_gc (not has_precious_work) (not attic_present)))
(check-sat) ; MUST BE sat
(pop 1)

; Vacuity Guard B: Dirty + unmerged sandbox CAN unlink ONLY with verified Attic tar + bundle + MAC.
(push 1)
(assert (and authorize_sandbox_unlink has_dirty_tracked has_untracked has_unmerged_commits))
(check-sat) ; MUST BE sat
(pop 1)

; Vacuity Guard C: Valid regenerable cache inside quiescent managed sandbox CAN compact.
(push 1)
(assert (and authorize_build_compaction only_registry_root))
(check-sat) ; MUST BE sat
(pop 1)
"#;

    fs::write(&smt_path, smt2).expect("write smt2");
    let z3 = find_z3_bin();
    let out = match Command::new(&z3).arg(&smt_path).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "z3 solver binary not installed on this runner; skipping external SMT check (pure-Rust 196,608-state bijection test still runs)"
            );
            return;
        }
        Err(e) => panic!("invoke z3 failed: {e}"),
    };
    assert!(out.status.success(), "z3 failed: {}", String::from_utf8_lossy(&out.stderr));
    let results: Vec<&str> = std::str::from_utf8(&out.stdout)
        .expect("utf8")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(
        results,
        vec!["unsat", "unsat", "unsat", "sat", "sat", "sat"],
        "unexpected Z3 proof verdicts: {results:?}"
    );
}

#[test]
fn exhaustive_model_to_rust_state_bijection_and_mac_tamper_matrix() {
    // 1. Exhaustively test ALL 2^16 = 65,536 combinations of state flags across open_proc_refs in [0, 1, 5]
    // to prove 100% mathematical equivalence between `zentree::state` and our Z3 formulas!
    for bits in 0u32..(1 << 16) {
        let b = |idx: u32| ((bits >> idx) & 1) != 0;
        let managed = b(0);
        let inside_registry_root = b(1);
        let root_identity_matches_lease = b(2);
        let path_unprotected = b(3);
        let owner_alive = b(4);
        let has_dirty_tracked = b(5);
        let has_staged = b(6);
        let has_untracked = b(7);
        let has_unmerged_commits = b(8);
        let has_git_state_or_stash = b(9);
        let ttl_expired = b(10);
        let is_auto_gc = b(11);
        let attic_present = b(12);
        let bundle_ok = b(13);
        let tar_ok = b(14);
        let mac_ok = b(15);

        for open_proc_refs in [0u32, 1, 5] {
            let facts = SandboxFacts {
                managed,
                inside_registry_root,
                root_identity_matches_lease,
                path_unprotected,
                owner_alive,
                open_proc_refs,
                has_dirty_tracked,
                has_staged,
                has_untracked,
                has_unmerged_commits,
                has_git_state_or_stash,
                ttl_expired,
            };
            let attic = attic_present.then_some(AtticVerification {
                bundle_synced_and_verified: bundle_ok,
                tar_synced_and_verified: tar_ok,
                metadata_mac_and_dir_synced: mac_ok,
            });

            let common_ok = managed
                && (!is_auto_gc || inside_registry_root)
                && path_unprotected
                && root_identity_matches_lease
                && !owner_alive
                && open_proc_refs == 0
                && !has_git_state_or_stash
                && (!is_auto_gc || ttl_expired);

            let precious = has_dirty_tracked
                || has_staged
                || has_untracked
                || has_unmerged_commits
                || has_git_state_or_stash;

            let expected_stage1 = if !common_ok {
                None
            } else if precious {
                Some(CloseStage1Plan::RequiresAtticSnapshotFirst)
            } else {
                Some(CloseStage1Plan::ReadyToUnlinkClean)
            };
            assert_eq!(plan_close_or_gc(&facts, is_auto_gc).ok(), expected_stage1);

            let attic_ok = !precious
                || (attic_present
                    && (!(has_unmerged_commits || has_git_state_or_stash) || bundle_ok)
                    && (!(has_dirty_tracked
                        || has_staged
                        || has_untracked
                        || has_git_state_or_stash)
                        || tar_ok)
                    && mac_ok);
            let expected_unlink = common_ok && attic_ok;
            assert_eq!(
                authorize_sandbox_unlink(&facts, is_auto_gc, attic.as_ref()).is_ok(),
                expected_unlink
            );

            // Exhaustively check all 16 combinations of CandidateCacheDirFacts across ALL 2^11
            // SandboxFacts bit combinations (`bits < 2048`)!
            if bits < (1 << 11) {
                for cbits in 0u8..16 {
                    let only_reg = (cbits & 1) != 0;
                    let dir = CandidateCacheDirFacts {
                        verified_regenerable_marker: (cbits & 2) != 0,
                        same_dev_and_owner: (cbits & 4) != 0,
                        zero_tracked_git_files: (cbits & 8) != 0,
                    };
                    let exp_compact = managed
                        && (!only_reg || inside_registry_root)
                        && path_unprotected
                        && root_identity_matches_lease
                        && !owner_alive
                        && open_proc_refs == 0
                        && !has_git_state_or_stash
                        && dir.same_dev_and_owner
                        && dir.zero_tracked_git_files
                        && dir.verified_regenerable_marker;
                    assert_eq!(
                        authorize_build_compaction(&facts, only_reg, &dir).is_ok(),
                        exp_compact
                    );
                }
            }
        }
    }

    // 2. Cryptographic NH-SipHash MAC & lease tamper-rejection matrix:
    let key = [0x42u8; 32];
    let msg = vec![0xa5u8; 1024];
    let tag_a = keyed_mac128(&key, b"domain-a", &msg);
    let mut mutated = msg.clone();
    mutated[511] ^= 0x01;
    assert_ne!(tag_a, keyed_mac128(&key, b"domain-a", &mutated));
    assert_ne!(keyed_fast_hash64(&key, &msg), keyed_fast_hash64(&key, &mutated));
    assert_ne!(keyed_mac128(&key, b"domain-a", &msg), keyed_mac128(&key, b"domain-b", &msg));

    // Verify signed `.lease` file rejects every single byte flip!
    let env = common::TestEnv::new("mac-tamper");
    let lease_dir = env.cache_dir.join("v1/leases");
    fs::create_dir_all(&lease_dir).unwrap();
    // Run inside a subprocess via TestEnv or test `save_lease`/`load_lease` via ztree new:
    env.run_ok(&["new", "tamper-sb", "--owner-pid", "0", "--no-warm"]);
    let lease_files: Vec<PathBuf> = fs::read_dir(&lease_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "lease"))
        .collect();
    assert_eq!(lease_files.len(), 1);
    let orig_bytes = fs::read(&lease_files[0]).unwrap();
    for pos in 0..orig_bytes.len() {
        let mut bad = orig_bytes.clone();
        bad[pos] ^= 0x80;
        fs::write(&lease_files[0], &bad).unwrap();
        let js = env.run_ok(&["list", "--all", "--json"]);
        assert!(
            js.contains("\"count\":0"),
            "forged lease at byte {pos} was accepted! output: {js}"
        );
    }
    fs::write(&lease_files[0], &orig_bytes).unwrap();
    let js_ok = env.run_ok(&["list", "--all", "--json"]);
    assert!(js_ok.contains("\"count\":1"));
}
