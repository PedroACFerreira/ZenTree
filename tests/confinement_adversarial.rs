mod common;

use std::path::Path;
#[cfg(unix)]
use std::{fs, path::PathBuf};
#[cfg(unix)]
use zentree::confinement::CACHEDIR_TAG_SIGNATURE;
use zentree::sys::is_protected_path;

#[cfg(unix)]
#[test]
fn hostile_symlinks_root_swap_readonly_dirs_and_cachedir_confinement() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let env = common::TestEnv::new("confinement-adv");
    let canary_dir = env.scratch.path().join("OUTSIDE_2TB_CANARY");
    fs::create_dir_all(&canary_dir).unwrap();
    let canary_file = canary_dir.join("precious_weights.safetensors");
    fs::write(&canary_file, b"PRECIOUS_MODEL_WEIGHTS_DO_NOT_UNLINK").unwrap();

    // 1. Create sandbox with dead owner (`--owner-pid 0`) so compaction & close are permitted.
    let sb_path =
        PathBuf::from(env.run_ok(&["new", "adv-sb", "--owner-pid", "0", "--no-warm"]).trim());
    assert!(sb_path.is_dir());

    // 2. Plant hostile symlinks inside `target/` AND a `0555` read-only nested directory (Go/Bazel/Cargo style).
    let target_debug = sb_path.join("target/debug/deps");
    fs::create_dir_all(&target_debug).unwrap();
    fs::write(sb_path.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(target_debug.join("libfoo.rlib"), vec![0xabu8; 16_384]).unwrap();
    symlink(&canary_dir, sb_path.join("target/escape_dir_link")).unwrap();
    symlink(&canary_file, target_debug.join("escape_file_link")).unwrap();

    let ro_nested = sb_path.join("target/ro_pkg_cache/sub");
    fs::create_dir_all(&ro_nested).unwrap();
    fs::write(ro_nested.join("readonly.bin"), b"readonly-artifact").unwrap();
    fs::set_permissions(ro_nested.join("readonly.bin"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_nested, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(sb_path.join("target/ro_pkg_cache"), fs::Permissions::from_mode(0o555))
        .unwrap();

    // 3. Also create two custom build directories:
    //    - `unsigned_build/` WITHOUT CACHEDIR.TAG -> MUST NOT be compacted!
    //    - `signed_build/` WITH valid CACHEDIR.TAG -> MUST be compacted!
    fs::create_dir_all(sb_path.join("unsigned_build")).unwrap();
    fs::write(sb_path.join("unsigned_build/keep.o"), b"keep-me").unwrap();
    fs::create_dir_all(sb_path.join("signed_build")).unwrap();
    fs::write(sb_path.join("signed_build/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(sb_path.join("signed_build/drop.o"), b"reclaim-me").unwrap();

    env.run_ok(&["compact", "adv-sb"]);
    assert!(!sb_path.join("target").exists(), "target/ should be reclaimed");
    assert!(!sb_path.join("signed_build").exists(), "signed_build/ should be reclaimed");
    assert!(
        sb_path.join("unsigned_build/keep.o").exists(),
        "unsigned_build/ without CACHEDIR.TAG must NOT be touched"
    );
    assert_eq!(
        fs::read(&canary_file).unwrap(),
        b"PRECIOUS_MODEL_WEIGHTS_DO_NOT_UNLINK",
        "outside canary must remain 100% untouched"
    );
    fs::remove_dir_all(sb_path.join("unsigned_build")).unwrap();

    // 4. Symlinked `target` root (`ln -s <canary_dir> <sandbox>/target`) -> MUST NOT traverse into canary!
    symlink(&canary_dir, sb_path.join("target")).unwrap();
    let _ = env.ztree_cmd().args(["compact", "adv-sb"]).output().unwrap();
    assert_eq!(
        fs::read(&canary_file).unwrap(),
        b"PRECIOUS_MODEL_WEIGHTS_DO_NOT_UNLINK",
        "symlinked target root must never traverse into canary!"
    );
    fs::remove_file(sb_path.join("target")).unwrap();

    // 5. Tracked Git file inside `target/` -> `compact` MUST refuse to delete `target/`!
    fs::create_dir_all(sb_path.join("target")).unwrap();
    fs::write(sb_path.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(sb_path.join("target/tracked_asset.bin"), b"committed-under-target").unwrap();
    env.git(&sb_path, &["add", "-f", "target/tracked_asset.bin"]);
    env.git(&sb_path, &["commit", "-q", "-m", "track file under target"]);
    env.run_ok(&["compact", "adv-sb"]);
    assert!(
        sb_path.join("target/tracked_asset.bin").exists(),
        "target/ containing a tracked Git file must NEVER be compacted!"
    );

    // 6. Root `(st_dev, st_ino)` swap attack:
    //     Case A: Replace `<sb_path>` with a symlink to `<canary_dir>` -> refused!
    let aside = env.scratch.path().join("sb-moved-aside");
    fs::rename(&sb_path, &aside).unwrap();
    symlink(&canary_dir, &sb_path).unwrap();
    env.run_err(&["compact", "adv-sb"]);
    env.run_err(&["close", "adv-sb"]);
    assert_eq!(fs::read(&canary_file).unwrap(), b"PRECIOUS_MODEL_WEIGHTS_DO_NOT_UNLINK");

    //     Case B: Replace `<sb_path>` with a brand-new real directory (different `st_ino`!) -> refused!
    fs::remove_file(&sb_path).unwrap();
    fs::create_dir_all(sb_path.join("target")).unwrap();
    fs::write(sb_path.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(sb_path.join("target/impostor.bin"), b"different-root-inode").unwrap();
    env.run_err(&["compact", "adv-sb"]);
    env.run_err(&["close", "adv-sb"]);
    assert!(sb_path.join("target/impostor.bin").exists());

    // Restore original sandbox root `(st_dev, st_ino)` -> verify `close --dry-run --json` reports `"closed":false,"would_close":true`!
    fs::remove_dir_all(&sb_path).unwrap();
    fs::rename(&aside, &sb_path).unwrap();
    let dry_json = env.run_ok(&["close", "adv-sb", "--dry-run", "--json"]);
    assert!(
        dry_json.contains("\"closed\":false") && dry_json.contains("\"would_close\":true"),
        "dry_json: {dry_json}"
    );
    assert!(sb_path.exists());

    // Unreadable `0000` non-ignored directory inside sandbox MUST fail closed on `close`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let secret_dir = sb_path.join("hidden_unreadable_dir");
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(secret_dir.join("work.txt"), b"cannot-stat-me").unwrap();
        fs::set_permissions(&secret_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let err_0000 = env.run_err(&["close", "adv-sb"]);
        assert!(sb_path.exists(), "0000 dir must block close: {:?}", err_0000);
        fs::set_permissions(&secret_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&secret_dir).unwrap();
    }

    let close_json = env.run_ok(&["close", "adv-sb", "--json"]);
    assert!(close_json.contains("\"closed\":true"), "close_json: {close_json}");
    assert!(!sb_path.exists());

    // Severed `.git` replaced by standalone `git init` MUST fail closed on `close`!
    let sev_sb =
        PathBuf::from(env.run_ok(&["new", "severed-git", "--owner-pid", "0", "--no-warm"]).trim());
    fs::remove_file(sev_sb.join(".git")).unwrap();
    env.git(&sev_sb, &["init", "-q"]);
    fs::write(sev_sb.join("standalone.txt"), b"important-work").unwrap();
    env.git(&sev_sb, &["add", "standalone.txt"]);
    env.git(&sev_sb, &["commit", "-q", "-m", "standalone commit"]);
    env.run_err(&["close", "severed-git"]);
    assert!(
        sev_sb.join("standalone.txt").exists(),
        "severed standalone git repo must never be deleted!"
    );
}

#[test]
fn protected_and_tmp_paths_rejected_unconditionally() {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .expect("HOME or USERPROFILE");
    assert!(is_protected_path(Path::new(&home)), "expected '{home}' to be protected!");

    #[cfg(unix)]
    {
        let kache = format!("{home}/.cache/kache");
        let kache_sub = format!("{home}/.cache/kache/sub");
        let canvas_app = format!("{home}/Desktop/Personal_Projects/Canvas/app");
        let canvas_ws = format!("{home}/Desktop/Personal_Projects/Canvas/workspace");
        for bad in [
            "/",
            "/etc",
            "/usr",
            "/tmp",
            "/tmp/ztree-forbidden",
            "/dev/shm/ztree-forbidden",
            "/run/user/1000/ztree-forbidden",
            kache.as_str(),
            kache_sub.as_str(),
            canvas_app.as_str(),
            canvas_ws.as_str(),
        ] {
            assert!(
                is_protected_path(Path::new(bad)),
                "expected '{bad}' to be classified as protected!"
            );
        }
    }
    #[cfg(windows)]
    for bad in ["C:\\", "C:\\Windows", "C:\\Program Files"] {
        assert!(
            is_protected_path(Path::new(bad)),
            "expected '{bad}' to be classified as protected!"
        );
    }

    let env = common::TestEnv::new("tmp-reject");
    #[cfg(unix)]
    {
        let out = env.run_err(&["new", "bad-tmp", "--path", "/tmp/never-create-here"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("/tmp") || stderr.contains("unsafe"));
        assert!(!Path::new("/tmp/never-create-here").exists());
    }
    #[cfg(windows)]
    {
        env.run_err(&["new", "bad-win", "--path", "C:\\Windows"]);
    }

    // Symlinked-parent escape check (`<scratch>/sym_parent/new_child` where `sym_parent -> /tmp`):
    #[cfg(unix)]
    {
        let sym_parent = env.scratch.path().join("sym_to_tmp");
        std::os::unix::fs::symlink("/tmp", &sym_parent).unwrap();
        let escaped_child = sym_parent.join("never-via-symlink");
        assert!(
            is_protected_path(&escaped_child),
            "symlinked parent pointing to /tmp MUST be rejected even when child does not exist yet!"
        );
        env.run_err(&["new", "bad-sym-tmp", "--path", escaped_child.to_str().unwrap()]);

        // Dangling symlink pointing into `/tmp` MUST also be rejected by `scripts/install.sh`!
        let dangling_tmp = env.scratch.path().join("dangling_to_tmp");
        std::os::unix::fs::symlink("/tmp/ztree-never-mkdir-dangling-target", &dangling_tmp)
            .unwrap();
        let install_sh = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install.sh");
        let sh_out = std::process::Command::new("sh")
            .arg(&install_sh)
            .env("ZTREE_INSTALL_DIR", dangling_tmp.join("bin"))
            .env("XDG_CACHE_HOME", env.scratch.path().join("ok_cache"))
            .output()
            .unwrap();
        assert!(
            !sh_out.status.success(),
            "scripts/install.sh MUST refuse dangling symlink pointing into /tmp!"
        );
        assert!(!Path::new("/tmp/ztree-never-mkdir-dangling-target").exists());
    }
}
