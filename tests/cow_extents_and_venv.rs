mod common;

use std::{fs, path::PathBuf};

#[test]
fn cow_cloning_preserves_zero_exclusive_venv_extents_skips_target_and_injects_path() {
    let env = common::TestEnv::new("cow-venv");

    // 1. Populate donor `.venv`, `node_modules`, and `target/` (which MUST be skipped!).
    let venv_bin = env.repo_dir.join(".venv/bin");
    let site_pkg = env.repo_dir.join(".venv/lib/python3.13/site-packages/heavy_ml");
    let nm_bin = env.repo_dir.join("node_modules/.bin");
    let donor_target = env.repo_dir.join("target/debug");
    fs::create_dir_all(&venv_bin).unwrap();
    fs::create_dir_all(&site_pkg).unwrap();
    fs::create_dir_all(&nm_bin).unwrap();
    fs::create_dir_all(&donor_target).unwrap();

    // 16 MiB across 16 native `.so` wheels in `.venv`
    let wheel_bytes = vec![0x3cu8; 1024 * 1024];
    for i in 0..16 {
        fs::write(site_pkg.join(format!("cuda_kernel_{i}.so")), &wheel_bytes).unwrap();
    }

    // `.venv/bin/activate` referencing donor root (must be rewritten to sandbox root!)
    let activate_body =
        format!("VIRTUAL_ENV=\"{}/.venv\"\nexport VIRTUAL_ENV\n", env.repo_dir.display());
    fs::write(venv_bin.join("activate"), activate_body.as_bytes()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tool_sh = venv_bin.join("venv-probe");
        fs::write(&tool_sh, b"#!/usr/bin/env bash\necho \"VENV_ENV=$VIRTUAL_ENV\"\n").unwrap();
        fs::set_permissions(&tool_sh, fs::Permissions::from_mode(0o755)).unwrap();

        let js_sh = nm_bin.join("nm-probe");
        fs::write(&js_sh, b"#!/usr/bin/env bash\necho \"NM_OK=1\"\n").unwrap();
        fs::set_permissions(&js_sh, fs::Permissions::from_mode(0o755)).unwrap();

        // Intra-donor absolute symlink inside `.venv` -> must be rewritten to point inside sandbox!
        let abs_target = site_pkg.join("cuda_kernel_0.so");
        symlink(&abs_target, venv_bin.join("linked_kernel.so")).unwrap();

        // Console-script launcher (`pip`) with hardcoded `#!<donor>/.venv/bin/python3` shebang:
        let pip_script = venv_bin.join("pip-launcher");
        fs::write(
            &pip_script,
            format!("#!{}/.venv/bin/python3\nimport sys\n", env.repo_dir.display()),
        )
        .unwrap();
        fs::set_permissions(&pip_script, fs::Permissions::from_mode(0o755)).unwrap();

        // 2-line POSIX `/bin/sh` + `'''exec'` launcher (used by `pip`/`setuptools` when path has spaces):
        let exec_script = venv_bin.join("pytest-exec");
        fs::write(
            &exec_script,
            format!(
                "#!/bin/sh\n'''exec' \"{}/.venv/bin/python3\" \"$0\" \"$@\"\n' '''\nimport sys\n",
                env.repo_dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&exec_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Editable install `.pth` & `.venv/.gitignore` inside `.venv`:
    fs::write(env.repo_dir.join(".venv/.gitignore"), b"*\n").unwrap();
    let pth_file = env.repo_dir.join(".venv/lib/python3.13/site-packages/_editable_proj.pth");
    fs::write(&pth_file, format!("{}/src\n", env.repo_dir.display())).unwrap();

    // Donor `target/` artifact -> MUST NOT be cloned into sandbox!
    fs::write(donor_target.join("huge_donor_binary"), vec![0xeeu8; 2 * 1024 * 1024]).unwrap();

    // 2. Spin up `ztree new` sandbox (WITHOUT `--owner-pid`, testing default interactive-session mode!)
    let new_json = env.run_ok(&["new", "ml-worker", "--no-warm", "--json"]);
    assert!(new_json.contains("\"name\":\"ml-worker\""), "json: {new_json}");

    let sb_path = PathBuf::from(env.run_ok(&["path", "ml-worker"]).trim());
    assert!(sb_path.is_dir());
    assert!(
        !sb_path.join("target").exists(),
        "donor target/ build artifacts must NEVER be cloned into new sandboxes!"
    );

    // Verify `.venv/bin/activate` was rewritten to point to the new sandbox `.venv`!
    let rewritten_act = fs::read_to_string(sb_path.join(".venv/bin/activate")).unwrap();
    assert!(
        rewritten_act.contains(&format!("{}/.venv", sb_path.display())),
        "expected VIRTUAL_ENV rewritten to sandbox, got: {rewritten_act}"
    );

    #[cfg(unix)]
    {
        let link_dest = fs::read_link(sb_path.join(".venv/bin/linked_kernel.so")).unwrap();
        assert!(
            link_dest.starts_with(&sb_path),
            "intra-donor absolute symlink should be rewritten into sandbox, got: {}",
            link_dest.display()
        );
        // Verify `.venv/bin/pip-launcher` shebang was rewritten to `<sandbox>/.venv/bin/python3`
        // WITHOUT mutating the donor's `.venv/bin/pip-launcher`!
        let sb_pip = fs::read_to_string(sb_path.join(".venv/bin/pip-launcher")).unwrap();
        assert!(
            sb_pip.starts_with(&format!("#!{}/.venv/bin/python3\n", sb_path.display())),
            "expected pip shebang rewritten to sandbox, got: {sb_pip}"
        );
        let donor_pip = fs::read_to_string(env.repo_dir.join(".venv/bin/pip-launcher")).unwrap();
        assert!(
            donor_pip.starts_with(&format!("#!{}/.venv/bin/python3\n", env.repo_dir.display())),
            "donor pip shebang must remain untouched, got: {donor_pip}"
        );

        // Verify 2-line `#!/bin/sh\n'''exec'` launcher AND editable `.pth` were BOTH rewritten!
        let sb_exec = fs::read_to_string(sb_path.join(".venv/bin/pytest-exec")).unwrap();
        assert!(
            sb_exec.contains(&format!("{}/.venv/bin/python3", sb_path.display())),
            "2-line exec launcher must be rewritten to sandbox: {sb_exec}"
        );
        let sb_pth = fs::read_to_string(
            sb_path.join(".venv/lib/python3.13/site-packages/_editable_proj.pth"),
        )
        .unwrap();
        assert_eq!(sb_pth.trim(), format!("{}/src", sb_path.display()));
        let donor_pth = fs::read_to_string(
            env.repo_dir.join(".venv/lib/python3.13/site-packages/_editable_proj.pth"),
        )
        .unwrap();
        assert_eq!(donor_pth.trim(), format!("{}/src", env.repo_dir.display()));
    }

    // Verify `ZTREE_TEST_FORCE_FALLBACK=1` (`isolated-copy`) materializes real isolated files
    // (never symlinking `.venv/.gitignore` and never mutating the donor `.venv`!):
    let fb_out = env
        .ztree_cmd()
        .env("ZTREE_TEST_FORCE_FALLBACK", "1")
        .args(["new", "fb-worker", "--no-warm", "--json"])
        .output()
        .unwrap();
    assert!(fb_out.status.success());
    let fb_json = String::from_utf8_lossy(&fb_out.stdout);
    assert!(fb_json.contains("\"cow_strategy\":\"isolated-copy\""), "fb_json: {fb_json}");
    let fb_list = env.run_ok(&["list", "--json"]);
    assert!(
        fb_list.contains("\"name\":\"fb-worker\"") && fb_list.contains("\"shared_cow_bytes\":0,"),
        "isolated-copy fallback must report 0 shared_cow_bytes in list --json: {fb_list}"
    );
    let fb_path = PathBuf::from(env.run_ok(&["path", "fb-worker"]).trim());
    let fb_gi = fs::symlink_metadata(fb_path.join(".venv/.gitignore")).unwrap();
    assert!(fb_gi.file_type().is_file() && !fb_gi.file_type().is_symlink());
    fs::write(
        fb_path.join(".venv/lib/python3.13/site-packages/_editable_proj.pth"),
        b"MUTATED_IN_SANDBOX\n",
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(
            env.repo_dir.join(".venv/lib/python3.13/site-packages/_editable_proj.pth")
        )
        .unwrap()
        .trim(),
        format!("{}/src", env.repo_dir.display()),
        "mutating fallback sandbox .venv must NEVER mutate donor .venv!"
    );
    env.run_ok(&["close", "fb-worker", "--delete-branch"]);

    // On Linux Btrfs/XFS, verify `FS_IOC_FIEMAP` reports 100% shared CoW bytes & 0 exclusive bytes on cloned wheels!
    #[cfg(target_os = "linux")]
    if new_json.contains("\"cow_strategy\":\"ficlone-cow\"") {
        let cloned_wheel =
            sb_path.join(".venv/lib/python3.13/site-packages/heavy_ml/cuda_kernel_0.so");
        let (shared, excl) =
            zentree::cow::linux_file_shared_exclusive_bytes(&cloned_wheel, 1024 * 1024)
                .expect("FS_IOC_FIEMAP on Btrfs");
        assert_eq!(
            shared,
            1024 * 1024,
            "100% of cloned wheel extents must be FIEMAP_EXTENT_SHARED"
        );
        assert_eq!(excl, 0, "cloned wheel must consume 0 exclusive disk bytes!");
    }

    // Verify `status` & `list` immediately detect an in-place tracked edit (`src/lib.rs`) without
    // returning a stale `status-clean.bin` hit, AND `close` works in the same session!
    let clean_list = env.run_ok(&["list", "--json"]);
    assert!(clean_list.contains("\"state\":\"idle-clean\""), "clean_list: {clean_list}");
    fs::write(sb_path.join("src/lib.rs"), b"pub fn edited_in_place() -> i32 { 77 }\n").unwrap();
    let dirty_list = env.run_ok(&["list", "--json"]);
    assert!(
        dirty_list.contains("\"state\":\"idle-dirty\"") && dirty_list.contains("\"dirty_files\":1"),
        "list --json must detect in-place tracked edit: {dirty_list}"
    );
    // `git worktree lock` must block `ztree close` cleanly!
    env.git(&env.repo_dir, &["worktree", "lock", sb_path.to_str().unwrap()]);
    env.run_err(&["close", "ml-worker"]);
    assert!(sb_path.exists());
    env.git(&env.repo_dir, &["worktree", "unlock", sb_path.to_str().unwrap()]);
    // Same-session `close` (no `--owner-pid 0` needed!) succeeds cleanly:
    env.run_ok(&["close", "ml-worker", "--delete-branch"]);
    assert!(!sb_path.exists());

    // 3. Verify `ztree run --rm` automatically prepends `<sandbox>/.venv/bin` and `<sandbox>/node_modules/.bin`!
    #[cfg(unix)]
    {
        let run_out = env.run_ok(&[
            "run",
            "--name",
            "ephemeral-runner",
            "--rm",
            "--json",
            "--",
            "bash",
            "-c",
            "venv-probe && nm-probe",
        ]);
        assert!(run_out.contains("\"exit_code\":0"), "run_out: {run_out}");
        assert!(run_out.contains("VENV_ENV="), "run_out: {run_out}");
        assert!(run_out.contains("NM_OK=1"), "run_out: {run_out}");

        // Because the command made zero edits and `--rm` was passed, sandbox was auto-removed cleanly!
        let list_after = env.run_ok(&["list", "--json"]);
        assert!(!list_after.contains("ephemeral-runner"));
    }

    // 4. PEP 441 binary zipapp (`#!<donor>/.venv/bin/python\nPK\x03\x04\x00...`) AND sibling path
    //    boundary safety (`<donor>-sibling/extra` in `.pth` must NEVER be rewritten!):
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let zipapp_src = env.repo_dir.join(".venv/bin/zipapp-tool");
        let mut zipapp_bytes =
            format!("#!{}/.venv/bin/python\n", env.repo_dir.display()).into_bytes();
        let binary_zip_tail: &[u8] = b"PK\x03\x04\x00\x00\xff\x00ZIPAPP_PAYLOAD_INTACT\x00\xfe";
        zipapp_bytes.extend_from_slice(binary_zip_tail);
        fs::write(&zipapp_src, &zipapp_bytes).unwrap();
        fs::set_permissions(&zipapp_src, fs::Permissions::from_mode(0o755)).unwrap();

        let sibling_line = format!(
            "{}-sibling/shared_pkg\n/opt{}/keep_prefix\n{}/src\n",
            env.repo_dir.display(),
            env.repo_dir.display(),
            env.repo_dir.display()
        );
        fs::write(
            env.repo_dir.join(".venv/lib/python3.13/site-packages/_boundary.pth"),
            &sibling_line,
        )
        .unwrap();

        let zp_sb = PathBuf::from(env.run_ok(&["new", "zipapp-sb", "--no-warm"]).trim());
        let patched_zipapp = fs::read(zp_sb.join(".venv/bin/zipapp-tool")).unwrap();
        let want_shebang = format!("#!{}/.venv/bin/python\n", zp_sb.display()).into_bytes();
        assert!(
            patched_zipapp.starts_with(&want_shebang),
            "PEP 441 binary zipapp shebang must be rewritten to sandbox .venv!"
        );
        assert_eq!(
            &patched_zipapp[want_shebang.len()..],
            binary_zip_tail,
            "PEP 441 binary zipapp trailer with NUL bytes must remain 100% byte-identical!"
        );
        let patched_boundary =
            fs::read_to_string(zp_sb.join(".venv/lib/python3.13/site-packages/_boundary.pth"))
                .unwrap();
        assert_eq!(
            patched_boundary,
            format!(
                "{}-sibling/shared_pkg\n/opt{}/keep_prefix\n{}/src\n",
                env.repo_dir.display(),
                env.repo_dir.display(),
                zp_sb.display()
            ),
            "neither right sibling `<donor>-sibling` nor left prefix `/opt<donor>` may be corrupted!"
        );
        env.run_ok(&["close", "zipapp-sb", "--delete-branch"]);

        // 5. Linux < 5.1 (`BINPRM_BUF_SIZE = 128`) long `#!` trampoline + `ztree run` `GIT_DIR` scrub:
        let lk_out = env
            .ztree_cmd()
            .env("ZTREE_TEST_LEGACY_KERNEL", "1")
            .args(["new", "legacy-kern", "--no-warm"])
            .output()
            .unwrap();
        assert!(lk_out.status.success());
        let lk_sb = PathBuf::from(String::from_utf8_lossy(&lk_out.stdout).trim());
        let lk_pip = fs::read_to_string(lk_sb.join(".venv/bin/pip-launcher")).unwrap();
        assert!(
            lk_pip.starts_with("#!/bin/sh\n'''exec' '")
                && lk_pip.contains(&format!("{}/.venv/bin/python3", lk_sb.display())),
            "Linux < 5.1 long Python shebang must upgrade to single-quoted /bin/sh polyglot: {lk_pip}"
        );
        env.run_ok(&["close", "legacy-kern", "--delete-branch"]);

        // 6. Custom `--path` containing spaces + `$` + single quote upgrades `#!` to shell-safe
        //    single-quoted polyglot (`'\''`) without whitespace truncation or `$VAR` expansion!
        let weird_parent = env.scratch.path().join("space $dollar 'quote");
        fs::create_dir_all(&weird_parent).unwrap();
        let weird_dest = weird_parent.join("sb");
        let w_out =
            env.run_ok(&["new", "weird-path", "--path", weird_dest.to_str().unwrap(), "--no-warm"]);
        let w_sb = PathBuf::from(w_out.trim());
        let w_pip = fs::read_to_string(w_sb.join(".venv/bin/pip-launcher")).unwrap();
        assert!(
            w_pip.starts_with("#!/bin/sh\n'''exec' '") && w_pip.contains("'\\''quote"),
            "spaces/$var/'quote in sandbox path must produce single-quoted polyglot: {w_pip}"
        );
        env.run_ok(&["close", "weird-path", "--delete-branch"]);

        // `ztree run` scrubs ambient `GIT_DIR` / `GIT_WORK_TREE` from parent git hooks:
        let bogus_git_dir = env.scratch.path().join("bogus-nonexistent-gitdir");
        let scrub_out = env
            .ztree_cmd()
            .env("GIT_DIR", &bogus_git_dir)
            .env("GIT_WORK_TREE", &bogus_git_dir)
            .args([
                "run",
                "--name",
                "hook-scrub",
                "--rm",
                "--json",
                "--",
                "git",
                "rev-parse",
                "--is-inside-work-tree",
            ])
            .output()
            .unwrap();
        assert!(scrub_out.status.success(), "scrub_out: {:?}", scrub_out);
        let scrub_js = String::from_utf8_lossy(&scrub_out.stdout);
        assert!(scrub_js.contains("\"exit_code\":0") && scrub_js.contains("true"), "{scrub_js}");
    }
}

#[test]
fn self_ignoring_venv_gitignore_star_clones_without_root_gitignore_entry() {
    let env = common::TestEnv::new("cow-self-ignoring-venv");
    // Remove `.venv/` from root `.gitignore` so ONLY `.venv/.gitignore` (`*` written by `uv venv`
    // and Python 3.13+ `venv`) marks `.venv` as gitignored!
    fs::write(env.repo_dir.join(".gitignore"), b"target/\n").unwrap();
    env.git(&env.repo_dir, &["add", ".gitignore"]);
    env.git(&env.repo_dir, &["commit", "-q", "-m", "drop .venv from root gitignore"]);

    fs::create_dir_all(env.repo_dir.join(".venv/bin")).unwrap();
    fs::write(env.repo_dir.join(".venv/.gitignore"), b"# Created by uv\n*\n").unwrap();
    fs::write(env.repo_dir.join(".venv/pyvenv.cfg"), b"home = /usr/bin\n").unwrap();
    fs::write(env.repo_dir.join(".venv/bin/tool"), b"#!/bin/sh\necho uv-self-ignored\n").unwrap();

    let sb = PathBuf::from(env.run_ok(&["new", "self-ig-venv", "--no-warm"]).trim());
    assert!(
        sb.join(".venv/pyvenv.cfg").is_file() && sb.join(".venv/bin/tool").is_file(),
        "self-ignoring .venv/.gitignore (*) MUST be CoW-cloned into sandbox!"
    );
    // And closing the untouched sandbox MUST see zero untracked dirt!
    let closed = env.run_ok(&["close", "self-ig-venv", "--delete-branch", "--json"]);
    assert!(closed.contains("\"attic_id\":null"), "closed: {closed}");
}
