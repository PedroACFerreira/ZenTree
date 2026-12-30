mod common;

#[cfg(unix)]
use std::process::{Command, Stdio};
use std::{fs, path::PathBuf};
use zentree::{
    confinement::CACHEDIR_TAG_SIGNATURE,
    lease::{LeaseRecord, is_lease_owner_alive, query_process_identity},
};

#[test]
fn pid_reuse_spoofing_and_live_open_fd_guard_block_compact_close_and_gc() {
    let env = common::TestEnv::new("pid-proc-guard");

    // 1. Verify PID-reuse spoofing resistance directly on the current live process PID!
    let my_pid = std::process::id();
    let (boot_hash, real_ticks) =
        query_process_identity(my_pid).expect("query current process identity");

    let authentic_lease = LeaseRecord {
        owner_pid: my_pid,
        boot_id_hash: boot_hash,
        proc_start_ticks: real_ticks,
        ..LeaseRecord::default()
    };
    assert!(
        is_lease_owner_alive(&authentic_lease),
        "matching (boot_id, pid, start_ticks) is alive"
    );

    let reused_pid_lease = LeaseRecord {
        owner_pid: my_pid,
        boot_id_hash: boot_hash,
        proc_start_ticks: real_ticks.wrapping_add(1),
        ..LeaseRecord::default()
    };
    assert!(
        !is_lease_owner_alive(&reused_pid_lease),
        "mismatched proc_start_ticks on live PID MUST be treated as PID reuse (dead original owner)!"
    );

    let rebooted_lease = LeaseRecord {
        owner_pid: my_pid,
        boot_id_hash: boot_hash ^ 0xffff,
        proc_start_ticks: real_ticks,
        ..LeaseRecord::default()
    };
    assert!(!is_lease_owner_alive(&rebooted_lease), "mismatched boot_id_hash must be dead");

    // 2. Live owner (`--owner-pid <my_pid>`) MUST block `compact`, `close`, and `gc`!
    let live_sb = PathBuf::from(
        env.run_ok(&[
            "new",
            "live-owner-sb",
            "--owner-pid",
            &my_pid.to_string(),
            "--ttl",
            "1",
            "--no-warm",
        ])
        .trim(),
    );
    fs::create_dir_all(live_sb.join("target")).unwrap();
    fs::write(live_sb.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(live_sb.join("target/live.rlib"), b"active-build").unwrap();

    env.run_err(&["compact", "live-owner-sb"]);
    env.run_err(&["close", "live-owner-sb"]);
    #[cfg(target_os = "linux")]
    {
        let gc_live = env.run_ok(&["gc", "--json"]);
        assert!(
            gc_live.contains("\"reaped\":0"),
            "gc must never sweep live-owner sandbox: {gc_live}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let gc_out = env.run_err(&["gc", "--json"]);
        assert!(String::from_utf8_lossy(&gc_out.stdout).contains("skipped_reason"));
    }
    assert!(live_sb.join("target/live.rlib").exists());

    // 3. Crashed owner (`--owner-pid 0`) WHILE a background child process holds `cwd` and an open
    //    file descriptor inside `<orphan_sb>/target/held.bin`!
    let orphan_sb = PathBuf::from(
        env.run_ok(&["new", "orphan-busy-sb", "--owner-pid", "0", "--ttl", "0", "--no-warm"])
            .trim(),
    );
    fs::create_dir_all(orphan_sb.join("target")).unwrap();
    fs::write(orphan_sb.join("target/CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    let held_file = orphan_sb.join("target/held.bin");
    fs::write(&held_file, b"compiler-still-writing").unwrap();

    // Spawn a bounded child holding both `cwd` inside `orphan_sb` and fd 3 open on `target/held.bin`,
    // printing `READY\n` once open and exiting as soon as stdin closes!
    #[cfg(unix)]
    {
        let mut holder = Command::new("bash")
            .current_dir(&orphan_sb)
            .arg("-c")
            .arg("exec 3< target/held.bin; echo READY; IFS= read -r _ || true")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fd holder");

        {
            use std::io::{BufRead, BufReader};
            let stdout = holder.stdout.as_mut().unwrap();
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY");
        }

        // On Linux `/proc` open-FD scanner must report `busy` and refuse `compact`, `close`, and `gc`!
        #[cfg(target_os = "linux")]
        {
            let st_json = env.run_ok(&["status", "orphan-busy-sb", "--json"]);
            assert!(
                st_json.contains("\"state\":\"busy\""),
                "expected state=busy while child holds fd inside sandbox, got: {st_json}"
            );
            env.run_err(&["compact", "orphan-busy-sb"]);
            env.run_err(&["close", "orphan-busy-sb"]);
            let gc_busy = env.run_ok(&["gc", "--json"]);
            assert!(gc_busy.contains("\"reaped\":0"), "gc must not sweep busy sandbox: {gc_busy}");
            assert!(held_file.exists());
        }

        // Close holder's stdin so it exits cleanly and wait for exit — zero orphan processes!
        drop(holder.stdin.take());
        let _ = holder.wait();
    }

    // Now `open_proc_refs == 0`: `compact` and `close` succeed immediately!
    env.run_ok(&["compact", "orphan-busy-sb"]);
    assert!(!orphan_sb.join("target").exists());
    env.run_ok(&["close", "orphan-busy-sb"]);
    assert!(!orphan_sb.exists());
}
