mod common;

#[cfg(unix)]
use std::process::Command;
use std::{fs, path::PathBuf};

#[test]
fn round16_nested_git_in_venv_idempotent_symlink_harvest_hook_bg_and_offline_self_update() {
    let env = common::TestEnv::new("r16-and-self-update");

    // 1. Editable git clone inside `.venv/src/editable_lib/.git` MUST be preserved in Attic on `close`!
    let sb1 =
        PathBuf::from(env.run_ok(&["new", "sb-venv-git", "--owner-pid", "0", "--no-warm"]).trim());
    fs::create_dir_all(sb1.join(".venv/bin")).unwrap();
    fs::write(sb1.join(".venv/pyvenv.cfg"), b"home = /usr/bin\n").unwrap();
    let nested_repo = sb1.join(".venv/src/deps/editable_lib");
    fs::create_dir_all(&nested_repo).unwrap();
    env.git(&nested_repo, &["init", "-q", "-b", "main"]);
    env.git(&nested_repo, &["config", "user.email", "t@z.local"]);
    env.git(&nested_repo, &["config", "user.name", "T"]);
    fs::write(nested_repo.join("editable.py"), b"VALUE = 777\n").unwrap();
    env.git(&nested_repo, &["add", "editable.py"]);
    env.git(&nested_repo, &["commit", "-q", "-m", "editable commit"]);
    fs::write(nested_repo.join("uncommitted.py"), b"WIP = True\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Mode `0400` (`+r, -x`) on `deps` tests BOTH `deps/` folder traversal AND `+r,-x` search-bit repair!
        fs::set_permissions(sb1.join(".venv/src/deps"), fs::Permissions::from_mode(0o400)).unwrap();
    }

    let close_json = env.run_ok(&["close", "sb-venv-git", "--json"]);
    assert!(
        close_json.contains("\"attic_id\":\""),
        "sandbox with .venv/src/deps/editable_lib/.git must snapshot to Attic: {close_json}"
    );
    let attic_id = close_json
        .split("\"attic_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("extract attic_id");
    let restored_dir = env.scratch.path().join("restored-venv-git");
    env.run_ok(&["restore", attic_id, "--into", restored_dir.to_str().unwrap()]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(restored_dir.join(".venv/src/deps"), fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    assert_eq!(
        fs::read(restored_dir.join(".venv/src/deps/editable_lib/uncommitted.py")).unwrap(),
        b"WIP = True\n"
    );
    assert!(restored_dir.join(".venv/src/deps/editable_lib/.git").exists());

    // 2. Idempotent `harvest --apply` with intra-tree directory symlink!
    #[cfg(unix)]
    {
        let sb2 =
            PathBuf::from(env.run_ok(&["new", "sb-sym", "--owner-pid", "0", "--no-warm"]).trim());
        fs::create_dir_all(sb2.join("pkg/real_dir")).unwrap();
        fs::write(sb2.join("pkg/real_dir/mod.txt"), b"hello-sym\n").unwrap();
        std::os::unix::fs::symlink(sb2.join("pkg/real_dir"), sb2.join("pkg/link_dir")).unwrap();

        env.run_ok(&["harvest", "sb-sym", "--apply"]);
        // Self-harvest (`--into` pointing at `sb-sym` itself) MUST fail closed and leave `sb-sym` intact!
        let self_harv =
            env.run_err(&["harvest", "sb-sym", "--into", sb2.to_str().unwrap(), "--close"]);
        assert!(
            String::from_utf8_lossy(&self_harv.stderr).contains("into itself"),
            "expected self-harvest refusal: {}",
            String::from_utf8_lossy(&self_harv.stderr)
        );
        assert!(sb2.exists(), "self-harvest refusal must leave sandbox intact!");
        // Re-running `harvest --apply` MUST succeed idempotently after rebasing intra-tree link target!
        env.run_ok(&["harvest", "sb-sym", "--apply", "--close"]);
        assert_eq!(
            fs::read_link(env.repo_dir.join("pkg/link_dir")).unwrap(),
            env.repo_dir.join("pkg/real_dir")
        );
    }

    // 3. Git hook spawning a background process that inherits stdout/stderr MUST NOT hang `ztree`,
    //    AND recursive `ztree` invocation inside a Git hook MUST refuse deadlock immediately!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hooks_dir = env.repo_dir.join(".git/hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let ztree_bin = env!("CARGO_BIN_EXE_ztree");
        let hook_log = env.scratch.path().join("hook-recurse.err");
        let post_co = hooks_dir.join("post-checkout");
        let script = format!(
            "#!/bin/sh\n\"{ztree_bin}\" new recursive-inside-hook 2>\"{}\" || true\n(cd / && sleep 2 >/dev/null) &\nexit 0\n",
            hook_log.display()
        );
        fs::write(&post_co, script).unwrap();
        fs::set_permissions(&post_co, fs::Permissions::from_mode(0o755)).unwrap();

        let t0 = std::time::Instant::now();
        let sb3 = PathBuf::from(
            env.run_ok(&["new", "sb-hook-bg", "--owner-pid", "0", "--no-warm"]).trim(),
        );
        assert!(t0.elapsed().as_secs() < 5, "run_git_rw hung waiting on background grandchild fd!");
        let err_txt = fs::read_to_string(&hook_log).unwrap_or_default();
        assert!(
            err_txt.contains("recursive ztree"),
            "expected recursive hook refusal message, got: {err_txt}"
        );
        let _ = fs::remove_file(&post_co);
        env.run_ok(&["close", "sb-hook-bg"]);
        assert!(!sb3.exists());
    }

    // 4. Offline `file://` GitHub Releases self-update + SHA-256 tamper & symlink-tarball rejection + `--auto-update`:
    #[cfg(unix)]
    {
        let bin_src = PathBuf::from(env!("CARGO_BIN_EXE_ztree"));
        let install_dir = env.scratch.path().join("local-bin");
        let cfg_dir = env.scratch.path().join("ztree-cfg");
        let rel_dir = env.scratch.path().join("mock-releases");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&rel_dir).unwrap();

        // Install initial `ztree` + copied `zwt` binary into `install_dir`
        let inst_ztree = install_dir.join("ztree");
        let inst_zwt = install_dir.join("zwt");
        fs::copy(&bin_src, &inst_ztree).unwrap();
        fs::copy(&bin_src, &inst_zwt).unwrap();

        // Toggle `--auto-update off -> status -> on`
        let st_off = Command::new(&inst_ztree)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .env("ZTREE_CONFIG_DIR", &cfg_dir)
            .args(["--auto-update", "off"])
            .output()
            .unwrap();
        assert!(st_off.status.success());
        assert_eq!(fs::read_to_string(cfg_dir.join("autoupdate")).unwrap(), "off\n");

        let st_on = Command::new(&inst_ztree)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .env("ZTREE_CONFIG_DIR", &cfg_dir)
            .args(["--auto-update", "on"])
            .output()
            .unwrap();
        assert!(st_on.status.success());
        assert_eq!(fs::read_to_string(cfg_dir.join("autoupdate")).unwrap(), "on\n");

        let target = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
        let ver = "99.0.0";
        let stem = format!("zentree-{ver}-{target}");
        let stage = rel_dir.join(&stem);
        fs::create_dir_all(&stage).unwrap();
        fs::copy(&bin_src, stage.join("ztree")).unwrap();

        let archive_name = format!("{stem}.tar.gz");
        let archive_path = rel_dir.join(&archive_name);
        let tar_st = Command::new("tar")
            .current_dir(&rel_dir)
            .args(["-czf", &archive_name, &stem])
            .status()
            .unwrap();
        assert!(tar_st.success());
        let real_sha = zentree::self_update::sha256_file_hex(&archive_path).unwrap();

        // 4a. Bad SHA-256 in `SHA256SUMS` MUST fail closed without touching `inst_ztree`!
        let bad_sha = "0".repeat(64);
        fs::write(rel_dir.join("SHA256SUMS"), format!("{bad_sha}  {archive_name}\n")).unwrap();
        let base_url = format!("file://{}", rel_dir.display());
        let bad_res = Command::new(&inst_ztree)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .env("ZTREE_CONFIG_DIR", &cfg_dir)
            .env("ZTREE_UPDATE_INSTALL_DIR", &install_dir)
            .env("ZTREE_UPDATE_TARGET", &target)
            .env("ZTREE_UPDATE_LATEST_TAG", format!("v{ver}"))
            .env("ZTREE_UPDATE_BASE_URL", &base_url)
            .args(["--update"])
            .output()
            .unwrap();
        assert!(!bad_res.status.success(), "tampered SHA-256 must fail closed!");
        assert!(String::from_utf8_lossy(&bad_res.stderr).contains("SHA-256 mismatch"));

        // 4b. Archive containing a symlink MUST be refused before unpack!
        let evil_stage = rel_dir.join(format!("evil-{stem}"));
        fs::create_dir_all(&evil_stage).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", evil_stage.join("ztree")).unwrap();
        let evil_tar = rel_dir.join("evil.tar.gz");
        assert!(
            Command::new("tar")
                .current_dir(&rel_dir)
                .args(["-czf", "evil.tar.gz", &format!("evil-{stem}")])
                .status()
                .unwrap()
                .success()
        );
        fs::copy(&evil_tar, &archive_path).unwrap();
        let evil_sha = zentree::self_update::sha256_file_hex(&archive_path).unwrap();
        fs::write(rel_dir.join("SHA256SUMS"), format!("{evil_sha}  {archive_name}\n")).unwrap();
        let sym_res = Command::new(&inst_ztree)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .env("ZTREE_CONFIG_DIR", &cfg_dir)
            .env("ZTREE_UPDATE_INSTALL_DIR", &install_dir)
            .env("ZTREE_UPDATE_TARGET", &target)
            .env("ZTREE_UPDATE_LATEST_TAG", format!("v{ver}"))
            .env("ZTREE_UPDATE_BASE_URL", &base_url)
            .args(["--update"])
            .output()
            .unwrap();
        assert!(!sym_res.status.success(), "symlinked tarball must fail closed!");

        // 4c. Valid archive + matching `SHA256SUMS` atomically updates BOTH `ztree` AND copied `zwt`!
        assert!(
            Command::new("tar")
                .current_dir(&rel_dir)
                .args(["-czf", &archive_name, &stem])
                .status()
                .unwrap()
                .success()
        );
        let real_sha = zentree::self_update::sha256_file_hex(&archive_path).unwrap();
        fs::write(rel_dir.join("SHA256SUMS"), format!("{real_sha}  {archive_name}\n")).unwrap();
        let ok_res = Command::new(&inst_ztree)
            .env("ZTREE_CACHE_DIR", &env.cache_dir)
            .env("ZTREE_CONFIG_DIR", &cfg_dir)
            .env("ZTREE_UPDATE_INSTALL_DIR", &install_dir)
            .env("ZTREE_UPDATE_TARGET", &target)
            .env("ZTREE_UPDATE_LATEST_TAG", format!("v{ver}"))
            .env("ZTREE_UPDATE_BASE_URL", &base_url)
            .args(["--update"])
            .output()
            .unwrap();
        let ok_stdout = String::from_utf8_lossy(&ok_res.stdout);
        assert!(
            ok_res.status.success(),
            "valid offline self-update failed: {}",
            String::from_utf8_lossy(&ok_res.stderr)
        );
        assert!(ok_stdout.contains("ztree + zwt, SHA-256 verified"), "stdout: {ok_stdout}");
    }
}
