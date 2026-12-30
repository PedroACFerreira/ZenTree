//! `ztree` (`zwt`) CLI entrypoint & optional loop-safe `git` companion dispatcher.

use std::{
    env,
    ffi::{OsStr, OsString},
    hint::black_box,
    path::{Path, PathBuf},
    process::{Command, exit},
    time::Instant,
};

use zentree::{
    companions::run_internal_warm,
    git_ops::HarvestStrategy,
    lease::DEFAULT_TTL_SECS,
    ops::{
        HarvestOpts, NewSandboxOpts, RunSandboxOpts, cmd_attic, cmd_close, cmd_compact, cmd_diff,
        cmd_gc, cmd_harvest, cmd_list_or_status, cmd_new, cmd_path, cmd_restore, cmd_run,
    },
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    stats::{TelemetryCmd, record_invocation, run_telemetry_cmd},
    sys::{ZTREE_SELF_MARKER, resolve_git_binary},
    tools::{VERSION, run_audit, run_bench, run_doctor, run_self_verify, run_uninstall},
};

fn print_help() {
    println!(
        "\
ztree {VERSION} (alias: zwt) - Instant Copy-on-Write Git worktree sandboxes for parallel agents

USAGE:
  ztree new [name] [--base <rev>] [--in <repo>] [--detach] [--local] [--path <dir>] [--ttl <secs>] [--json]
  ztree run [--name <name>] [--base <rev>] [--in <repo>] [--rm] [--json] -- <command...>
  ztree list [--in <repo> | --all] [--json]
  ztree status [name] [--in <repo>] [--all] [--json]
  ztree path <name> [--in <repo>]
  ztree diff <name> [--in <repo>] [--check-disjoint <peer...>] [--json]
  ztree harvest <name> [--into <dir>] [--cherry-pick | --merge | --apply] [--bundle <file>] [--close] [--json]
  ztree compact [name | --all] [--in <repo>] [--dry-run] [--json]
  ztree close <name> [--in <repo>] [--delete-branch] [--dry-run] [--json]
  ztree gc [--dry-run] [--json]
  ztree attic [list | show <id> | drop <id>] [--json]
  ztree restore <attic-id> [--into <dir>] [--json]

DIAGNOSTICS & LIFECYCLE:
  ztree --doctor                     Check Git, Btrfs/APFS/ReFS CoW, Attic, and Zen companions
  ztree --verify                     Run isolated self-verification (CoW + symlink guard + Attic restore)
  ztree --bench [--json] [repo]      Benchmark CoW sandbox spin-up & exclusive bytes vs full copy
  ztree --telemetry <on|off|status|reset>
  ztree --stats [--enable|--disable|--reset|--json]
  ztree --audit-agents [--fix]       Wire ztree/zwt & skills (Claude Code, Codex, Cursor, Grok Build, OpenCode, Aider, Raptor)
  ztree --update [--check] [--force] Check or install latest SHA-256-verified GitHub Release
  ztree --auto-update [on|off|status] Configure 24h background GitHub Releases auto-update
  ztree --uninstall [--dry-run]      Remove ztree/zwt shims cleanly

ENVIRONMENT:
  ZTREE_BYPASS=1                     Bypass ztree interception (delegates straight to stock git)
  ZTREE_CACHE_DIR=<dir>              Override ~/.cache/ztree state/workspace root (never /tmp)
  ZTREE_NO_AUTO_UPDATE=1             Disable 24h background GitHub Releases auto-update"
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Argv0Mode {
    Ztree,
    GitShim,
    GitSubcommand,
}

fn detect_argv0_mode() -> Argv0Mode {
    let Some(stem) =
        env::args_os().next().and_then(|a| Path::new(&a).file_stem().map(|s| s.to_os_string()))
    else {
        return Argv0Mode::Ztree;
    };
    if stem.eq_ignore_ascii_case("git") {
        Argv0Mode::GitShim
    } else if stem.eq_ignore_ascii_case("git-ztree")
        || stem.eq_ignore_ascii_case("git_ztree")
        || stem.eq_ignore_ascii_case("git-zwt")
    {
        Argv0Mode::GitSubcommand
    } else {
        Argv0Mode::Ztree
    }
}

fn exec_stock_git(git_bin: &Path, args: &[OsString]) -> ! {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(git_bin).args(args).exec();
        eprintln!("ztree: failed to exec {}: {err}", git_bin.display());
        exit(127);
    }
    #[cfg(not(unix))]
    {
        match Command::new(git_bin).args(args).status() {
            Ok(s) => exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("ztree: failed to spawn {}: {e}", git_bin.display());
                exit(127);
            }
        }
    }
}

fn should_check_autoupdate(args: &[OsString]) -> bool {
    !args.first().is_some_and(|a| {
        matches!(
            a.to_string_lossy().as_ref(),
            "--update"
                | "update"
                | "--auto-update"
                | "auto-update"
                | "--uninstall"
                | "uninstall"
                | "--ztree-version"
                | "--version"
                | "-V"
                | "version"
        )
    })
}

fn main() {
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.to_string();
        if msg.contains("Broken pipe") || msg.contains("os error 32") {
            std::process::exit(0);
        }
        prev_hook(info);
    }));
    black_box(&ZTREE_SELF_MARKER);
    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();

    if raw_args.len() == 2 && raw_args[0] == "--internal-warm" {
        exit(run_internal_warm(Path::new(&raw_args[1])));
    }

    let bypass = zentree::sys::env_flag_enabled("ZTREE_BYPASS");
    let mode = detect_argv0_mode();

    if mode == Argv0Mode::GitShim {
        let Some(git_bin) = resolve_git_binary() else {
            eprintln!("ztree: cannot locate stock git binary on PATH");
            exit(127);
        };
        if bypass || raw_args.first().is_none_or(|a| a != "ztree" && a != "zwt") {
            exec_stock_git(&git_bin, &raw_args);
        }
        let sub = &raw_args[1..];
        let t0 = Instant::now();
        let code = dispatch(sub);
        record_invocation(None, t0.elapsed().as_micros() as u64);
        if should_check_autoupdate(sub) {
            maybe_spawn_background_autoupdate();
        }
        exit(code);
    }

    if bypass {
        eprintln!(
            "ztree: ZTREE_BYPASS=1 is set; refusing ztree execution (unset ZTREE_BYPASS to run ztree)"
        );
        exit(2);
    }

    let effective_args: &[OsString] = if mode == Argv0Mode::GitSubcommand
        && raw_args.first().is_some_and(|a| a == "ztree" || a == "zwt")
    {
        &raw_args[1..]
    } else {
        &raw_args
    };

    let t0 = Instant::now();
    let code = dispatch(effective_args);
    record_invocation(None, t0.elapsed().as_micros() as u64);
    if should_check_autoupdate(effective_args) {
        maybe_spawn_background_autoupdate();
    }
    exit(code);
}

fn is_flag(arg: &OsStr) -> bool {
    arg.to_string_lossy().starts_with('-')
}

fn take_path_value(
    subcmd: &str,
    opt: &str,
    args: &[OsString],
    i: &mut usize,
) -> Result<PathBuf, i32> {
    let Some(val) = args.get(*i + 1) else {
        eprintln!("ztree {subcmd}: {opt} requires a path argument");
        return Err(2);
    };
    if val.is_empty() || is_flag(val) {
        eprintln!(
            "ztree {subcmd}: {opt} requires a path argument, got '{}'",
            val.to_string_lossy()
        );
        return Err(2);
    }
    *i += 2;
    Ok(PathBuf::from(val))
}

fn strip_eq_prefix(arg: &OsStr, prefix: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes()
            .strip_prefix(prefix.as_bytes())
            .filter(|rest| !rest.is_empty())
            .map(|rest| PathBuf::from(OsStr::from_bytes(rest)))
    }
    #[cfg(not(unix))]
    {
        let s = arg.to_string_lossy();
        s.strip_prefix(prefix).filter(|r| !r.is_empty()).map(PathBuf::from)
    }
}

/// Shared `--in <repo>` / `-C <repo>` / `--in=<repo>` consumer.
fn try_take_in_repo(
    subcmd: &str,
    args: &[OsString],
    i: &mut usize,
    dst: &mut Option<PathBuf>,
) -> Result<bool, i32> {
    let s = args[*i].to_string_lossy();
    if s == "--in" || s == "-C" {
        *dst = Some(take_path_value(subcmd, &s, args, i)?);
        Ok(true)
    } else if let Some(p) = strip_eq_prefix(&args[*i], "--in=") {
        *dst = Some(p);
        *i += 1;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn take_str_opt(
    subcmd: &str,
    opt: &str,
    eq: &str,
    args: &[OsString],
    i: &mut usize,
) -> Option<Result<String, i32>> {
    let s = args[*i].to_string_lossy();
    if s == opt {
        let Some(v) = args.get(*i + 1).filter(|v| !is_flag(v)) else {
            eprintln!("ztree {subcmd}: {opt} requires a value");
            return Some(Err(2));
        };
        *i += 2;
        Some(Ok(v.to_string_lossy().into_owned()))
    } else if let Some(v) = s.strip_prefix(eq) {
        if v.is_empty() {
            eprintln!("ztree {subcmd}: {opt} requires a value");
            return Some(Err(2));
        }
        *i += 1;
        Some(Ok(v.to_string()))
    } else {
        None
    }
}

fn parse_telemetry_or_stats(subcmd: &str, rest: &[OsString]) -> i32 {
    let mut json = false;
    let mut mode_opt: Option<&str> = None;
    for a in rest {
        match a.to_string_lossy().as_ref() {
            "--json" => json = true,
            "on" | "enable" | "--enable" => mode_opt = Some("on"),
            "off" | "disable" | "--disable" => mode_opt = Some("off"),
            "reset" | "--reset" => mode_opt = Some("reset"),
            "status" | "--status" => mode_opt = Some("status"),
            other => {
                eprintln!(
                    "ztree {subcmd}: unknown option '{other}' (expected on, off, status, or reset)"
                );
                return 2;
            }
        }
    }
    let act = match mode_opt.unwrap_or("status") {
        "on" => TelemetryCmd::Enable { json },
        "off" => TelemetryCmd::Disable { json },
        "reset" => TelemetryCmd::Reset { json },
        _ => TelemetryCmd::Status { json },
    };
    run_telemetry_cmd(act)
}

fn dispatch(args: &[OsString]) -> i32 {
    let Some(first_os) = args.first() else {
        print_help();
        return 0;
    };
    let first = first_os.to_string_lossy();
    let rest = &args[1..];

    match first.as_ref() {
        "-h" | "--help" | "help" => {
            print_help();
            return 0;
        }
        "-V" | "--version" | "--ztree-version" | "version" => {
            println!("ztree {VERSION}");
            return 0;
        }
        "--uninstall" | "uninstall" => {
            let mut dry = false;
            for a in rest {
                match a.to_string_lossy().as_ref() {
                    "--dry-run" | "-n" => dry = true,
                    other => {
                        eprintln!("ztree uninstall: unknown option '{other}'");
                        return 2;
                    }
                }
            }
            return run_uninstall(dry);
        }
        "--update" | "update" | "self-update" => return run_update_cli(rest),
        "--auto-update" | "auto-update" => return run_autoupdate_cli(rest),
        "--audit-agents" | "audit-agents" => {
            let mut fix = false;
            for a in rest {
                match a.to_string_lossy().as_ref() {
                    "--fix" => fix = true,
                    other => {
                        eprintln!("ztree audit-agents: unknown option '{other}'");
                        return 2;
                    }
                }
            }
            return run_audit(fix);
        }
        "--telemetry" | "telemetry" => return parse_telemetry_or_stats("telemetry", rest),
        "--stats" | "stats" => return parse_telemetry_or_stats("stats", rest),
        "attic" => {
            if rest.first().is_some_and(|a| a == "restore") {
                let Some(git_bin) = resolve_git_binary() else {
                    eprintln!("ztree: git executable not found on PATH");
                    return 127;
                };
                return parse_and_run_restore(&git_bin, &rest[1..]);
            }
            let mut json = false;
            let mut pos: Vec<String> = Vec::new();
            for a in rest {
                let s = a.to_string_lossy();
                if s == "--json" {
                    json = true;
                } else if s.starts_with('-') {
                    eprintln!("ztree attic: unknown option '{s}'");
                    return 2;
                } else {
                    pos.push(s.into_owned());
                }
            }
            if pos.len() > 2 {
                eprintln!(
                    "usage: ztree attic [list | show <id> | restore <id> [--into <dir>] | drop <id>] [--json]"
                );
                return 2;
            }
            return cmd_attic(
                pos.first().map(String::as_str),
                pos.get(1).map(String::as_str),
                json,
            );
        }
        _ => {}
    }

    let Some(git_bin) = resolve_git_binary() else {
        eprintln!("ztree: git executable not found on PATH");
        return 127;
    };

    match first.as_ref() {
        "--doctor" | "doctor" => {
            let mut repo = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match try_take_in_repo("doctor", rest, &mut i, &mut repo) {
                    Ok(true) => continue,
                    Err(c) => return c,
                    Ok(false) => {}
                }
                let s = rest[i].to_string_lossy();
                if s == "--json" {
                    json = true;
                    i += 1;
                } else {
                    eprintln!("ztree doctor: unknown option '{s}'");
                    return 2;
                }
            }
            run_doctor(&git_bin, repo.as_deref(), json)
        }
        "--verify" | "verify" => {
            let mut json = false;
            for extra in rest {
                let s = extra.to_string_lossy();
                if s == "--json" {
                    json = true;
                } else {
                    eprintln!("ztree verify: unexpected option '{s}'");
                    return 2;
                }
            }
            run_self_verify(&git_bin, json)
        }
        "--bench" | "bench" => {
            let mut json = false;
            let mut repo = None;
            let mut i = 0usize;
            while i < rest.len() {
                match try_take_in_repo("bench", rest, &mut i, &mut repo) {
                    Ok(true) => continue,
                    Err(c) => return c,
                    Ok(false) => {}
                }
                let s = rest[i].to_string_lossy();
                if s == "--json" {
                    json = true;
                    i += 1;
                } else if s.starts_with('-') {
                    eprintln!("ztree bench: unknown option '{s}'");
                    return 2;
                } else if repo.is_none() {
                    repo = Some(PathBuf::from(&rest[i]));
                    i += 1;
                } else {
                    eprintln!("ztree bench: unexpected positional argument '{s}'");
                    return 2;
                }
            }
            run_bench(&git_bin, repo.as_deref(), json)
        }
        "new" | "create" | "add" => parse_and_run_new(&git_bin, rest),
        "run" => parse_and_run_exec(&git_bin, rest),
        "list" | "ls" => parse_and_run_list_or_status(&git_bin, rest, false),
        "status" | "st" => parse_and_run_list_or_status(&git_bin, rest, true),
        "path" => {
            let mut repo = None;
            let mut name = None;
            let mut i = 0usize;
            while i < rest.len() {
                match try_take_in_repo("path", rest, &mut i, &mut repo) {
                    Ok(true) => continue,
                    Err(c) => return c,
                    Ok(false) => {}
                }
                let s = rest[i].to_string_lossy();
                if s.starts_with('-') {
                    eprintln!("ztree path: unknown option '{s}'");
                    return 2;
                } else if name.is_none() {
                    name = Some(s.into_owned());
                    i += 1;
                } else {
                    eprintln!("ztree path: unexpected argument '{s}'");
                    return 2;
                }
            }
            let Some(n) = name else {
                eprintln!("usage: ztree path <name> [--in <repo>]");
                return 2;
            };
            cmd_path(&git_bin, &n, repo.as_deref())
        }
        "diff" => parse_and_run_diff(&git_bin, rest),
        "harvest" => parse_and_run_harvest(&git_bin, rest),
        "compact" => {
            let (mut json, mut all, mut dry, mut repo, mut name, mut i) =
                (false, false, false, None, None, 0usize);
            while i < rest.len() {
                match try_take_in_repo("compact", rest, &mut i, &mut repo) {
                    Ok(true) => continue,
                    Err(c) => return c,
                    Ok(false) => {}
                }
                let s = rest[i].to_string_lossy();
                match s.as_ref() {
                    "--json" => json = true,
                    "--all" | "-a" => all = true,
                    "--dry-run" | "-n" => dry = true,
                    _ if s.starts_with('-') => {
                        eprintln!("ztree compact: unknown option '{s}'");
                        return 2;
                    }
                    _ if name.is_none() => name = Some(s.into_owned()),
                    _ => {
                        eprintln!("ztree compact: unexpected argument '{s}'");
                        return 2;
                    }
                }
                i += 1;
            }
            if all && (name.is_some() || repo.is_some()) {
                eprintln!("ztree compact: --all cannot be combined with <name> or --in <repo>");
                return 2;
            }
            cmd_compact(&git_bin, name.as_deref(), all, repo.as_deref(), dry, json)
        }
        "close" | "rm" | "remove" => {
            let (mut json, mut dry, mut del_br, mut repo, mut name, mut i) =
                (false, false, false, None, None, 0usize);
            while i < rest.len() {
                match try_take_in_repo("close", rest, &mut i, &mut repo) {
                    Ok(true) => continue,
                    Err(c) => return c,
                    Ok(false) => {}
                }
                let s = rest[i].to_string_lossy();
                match s.as_ref() {
                    "--json" => json = true,
                    "--dry-run" | "-n" => dry = true,
                    "--delete-branch" | "-D" => del_br = true,
                    _ if s.starts_with('-') => {
                        eprintln!("ztree close: unknown option '{s}'");
                        return 2;
                    }
                    _ if name.is_none() => name = Some(s.into_owned()),
                    _ => {
                        eprintln!("ztree close: unexpected argument '{s}'");
                        return 2;
                    }
                }
                i += 1;
            }
            let Some(n) = name else {
                eprintln!("usage: ztree close <name> [--in <repo>] [--dry-run]");
                return 2;
            };
            cmd_close(&git_bin, &n, repo.as_deref(), del_br, dry, json)
        }
        "gc" | "prune" => {
            let (mut json, mut dry) = (false, false);
            for a in rest {
                match a.to_string_lossy().as_ref() {
                    "--json" => json = true,
                    "--dry-run" | "-n" => dry = true,
                    other => {
                        eprintln!("ztree gc: unknown option '{other}'");
                        return 2;
                    }
                }
            }
            cmd_gc(&git_bin, dry, json)
        }
        "restore" => parse_and_run_restore(&git_bin, rest),
        other => {
            eprintln!("ztree: unknown command '{other}' (run `ztree --help` for usage)");
            2
        }
    }
}

fn parse_and_run_restore(git_bin: &Path, rest: &[OsString]) -> i32 {
    let (mut json, mut into_dir, mut id_opt, mut i) = (false, None, None, 0usize);
    while i < rest.len() {
        let s = rest[i].to_string_lossy();
        if s == "--into" {
            match take_path_value("restore", "--into", rest, &mut i) {
                Ok(p) => into_dir = Some(p),
                Err(c) => return c,
            }
        } else if let Some(p) = strip_eq_prefix(&rest[i], "--into=") {
            into_dir = Some(p);
            i += 1;
        } else if s == "--json" {
            json = true;
            i += 1;
        } else if s.starts_with('-') {
            eprintln!("ztree restore: unknown option '{s}'");
            return 2;
        } else if id_opt.is_none() {
            id_opt = Some(s.into_owned());
            i += 1;
        } else {
            eprintln!("ztree restore: unexpected argument '{s}'");
            return 2;
        }
    }
    let Some(id) = id_opt else {
        eprintln!("usage: ztree restore <attic-id> [--into <dir>] [--json]");
        return 2;
    };
    cmd_restore(git_bin, &id, into_dir.as_deref(), json)
}

fn parse_and_run_list_or_status(git_bin: &Path, rest: &[OsString], is_status: bool) -> i32 {
    let sub = if is_status { "status" } else { "list" };
    let (mut json, mut all, mut repo, mut name, mut i) = (false, false, None, None, 0usize);
    while i < rest.len() {
        match try_take_in_repo(sub, rest, &mut i, &mut repo) {
            Ok(true) => continue,
            Err(c) => return c,
            Ok(false) => {}
        }
        let s = rest[i].to_string_lossy();
        match s.as_ref() {
            "--json" => json = true,
            "--all" | "-a" => all = true,
            _ if s.starts_with('-') => {
                eprintln!("ztree {sub}: unknown option '{s}'");
                return 2;
            }
            _ if is_status && name.is_none() => name = Some(s.into_owned()),
            _ => {
                eprintln!("ztree {sub}: unexpected argument '{s}'");
                return 2;
            }
        }
        i += 1;
    }
    if all && repo.is_some() {
        eprintln!("ztree {sub}: --all cannot be combined with --in <repo>");
        return 2;
    }
    cmd_list_or_status(git_bin, name.as_deref(), repo.as_deref(), all, is_status, json)
}

fn default_new_opts() -> NewSandboxOpts {
    NewSandboxOpts {
        name: None,
        base_rev: None,
        repo_dir: None,
        detach: false,
        local_layout: false,
        custom_path: None,
        ttl_secs: DEFAULT_TTL_SECS,
        owner_pid: None,
        no_cow: false,
        no_warm: false,
        json: false,
    }
}

/// Shared flag parser between `ztree new` and `ztree run`.
fn try_parse_shared_new_flag(
    subcmd: &str,
    rest: &[OsString],
    i: &mut usize,
    opts: &mut NewSandboxOpts,
) -> Result<bool, i32> {
    if try_take_in_repo(subcmd, rest, i, &mut opts.repo_dir)? {
        return Ok(true);
    }
    let s = rest[*i].to_string_lossy();
    if s == "-b" {
        let Some(v) = rest.get(*i + 1).filter(|v| !is_flag(v)) else {
            eprintln!("ztree {subcmd}: --base requires a revision");
            return Err(2);
        };
        opts.base_rev = Some(v.to_string_lossy().into_owned());
        *i += 2;
        return Ok(true);
    }
    if let Some(res) = take_str_opt(subcmd, "--base", "--base=", rest, i) {
        opts.base_rev = Some(res?);
        return Ok(true);
    }
    if s == "--path" || (subcmd == "new" && s == "--dir") {
        opts.custom_path = Some(take_path_value(subcmd, &s, rest, i)?);
        return Ok(true);
    }
    if let Some(p) = strip_eq_prefix(&rest[*i], "--path=")
        .or_else(|| (subcmd == "new").then(|| strip_eq_prefix(&rest[*i], "--dir=")).flatten())
    {
        opts.custom_path = Some(p);
        *i += 1;
        return Ok(true);
    }
    if let Some(res) = take_str_opt(subcmd, "--ttl", "--ttl=", rest, i) {
        let Ok(v) = res?.parse::<u64>() else {
            eprintln!("ztree {subcmd}: --ttl requires integer seconds");
            return Err(2);
        };
        opts.ttl_secs = v;
        return Ok(true);
    }
    if subcmd == "new"
        && let Some(res) = take_str_opt(subcmd, "--owner-pid", "--owner-pid=", rest, i)
    {
        let Ok(v) = res?.parse::<u32>() else {
            eprintln!("ztree new: --owner-pid requires a numeric PID");
            return Err(2);
        };
        opts.owner_pid = Some(v);
        return Ok(true);
    }
    match s.as_ref() {
        "--detach" => opts.detach = true,
        "-d" if subcmd == "new" => opts.detach = true,
        "--local" => opts.local_layout = true,
        "--no-cow" => opts.no_cow = true,
        "--no-warm" => opts.no_warm = true,
        "--json" => opts.json = true,
        _ => return Ok(false),
    }
    *i += 1;
    Ok(true)
}

fn parse_and_run_new(git_bin: &Path, rest: &[OsString]) -> i32 {
    let mut opts = default_new_opts();
    let mut i = 0usize;
    while i < rest.len() {
        match try_parse_shared_new_flag("new", rest, &mut i, &mut opts) {
            Ok(true) => continue,
            Err(c) => return c,
            Ok(false) => {}
        }
        let s = rest[i].to_string_lossy();
        if s.starts_with('-') {
            eprintln!("ztree new: unknown option '{s}'");
            return 2;
        } else if opts.name.is_none() {
            opts.name = Some(s.into_owned());
            i += 1;
        } else {
            eprintln!("ztree new: unexpected positional argument '{s}'");
            return 2;
        }
    }
    if opts.local_layout && opts.custom_path.is_some() {
        eprintln!("ztree new: --local cannot be combined with --path");
        return 2;
    }
    cmd_new(git_bin, opts)
}

fn parse_and_run_exec(git_bin: &Path, rest: &[OsString]) -> i32 {
    let mut new_opts = default_new_opts();
    let mut remove_after = false;
    let mut i = 0usize;
    let cmd_slice: Vec<OsString>;

    loop {
        if i >= rest.len() {
            cmd_slice = Vec::new();
            break;
        }
        let s = rest[i].to_string_lossy();
        if s == "--" {
            cmd_slice = rest[i + 1..].to_vec();
            break;
        }
        if !s.starts_with('-') {
            cmd_slice = rest[i..].to_vec();
            break;
        }
        if s == "-n" {
            let Some(v) = rest.get(i + 1).filter(|v| !is_flag(v)) else {
                eprintln!("ztree run: --name requires a value");
                return 2;
            };
            new_opts.name = Some(v.to_string_lossy().into_owned());
            i += 2;
            continue;
        }
        if let Some(res) = take_str_opt("run", "--name", "--name=", rest, &mut i) {
            match res {
                Ok(v) => new_opts.name = Some(v),
                Err(c) => return c,
            }
            continue;
        }
        match s.as_ref() {
            "--rm" | "--ephemeral" => {
                remove_after = true;
                i += 1;
                continue;
            }
            "--keep" => {
                remove_after = false;
                i += 1;
                continue;
            }
            _ => {}
        }
        match try_parse_shared_new_flag("run", rest, &mut i, &mut new_opts) {
            Ok(true) => continue,
            Err(c) => return c,
            Ok(false) => {
                eprintln!("ztree run: unknown option '{s}'");
                return 2;
            }
        }
    }
    if new_opts.local_layout && new_opts.custom_path.is_some() {
        eprintln!("ztree run: --local cannot be combined with --path");
        return 2;
    }
    cmd_run(git_bin, RunSandboxOpts { new_opts, remove_after, command: cmd_slice })
}

fn push_split_peers(dst: &mut Vec<String>, token: &str) {
    for part in token.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        dst.push(part.to_string());
    }
}

fn try_take_disjoint_peers(
    rest: &[OsString],
    i: &mut usize,
    flag_set: &mut bool,
    peers: &mut Vec<String>,
    can_pop_trailing_target: &mut bool,
) -> bool {
    let s = rest[*i].to_string_lossy();
    if s == "--check-disjoint" {
        *flag_set = true;
        *i += 1;
        let mut raw_cnt = 0usize;
        let mut last_had_comma = false;
        while *i < rest.len() && !is_flag(&rest[*i]) {
            let tok = rest[*i].to_string_lossy();
            last_had_comma = tok.contains(',');
            push_split_peers(peers, &tok);
            raw_cnt += 1;
            *i += 1;
        }
        if raw_cnt >= 2 && !last_had_comma {
            *can_pop_trailing_target = true;
        }
        true
    } else if let Some(val) = s.strip_prefix("--check-disjoint=") {
        *flag_set = true;
        *can_pop_trailing_target = false;
        push_split_peers(peers, val);
        *i += 1;
        true
    } else {
        false
    }
}

fn parse_and_run_diff(git_bin: &Path, rest: &[OsString]) -> i32 {
    let (mut name, mut repo, mut json, mut check_disjoint_flag) = (None, None, false, false);
    let (mut peers, mut can_pop, mut i) = (Vec::new(), false, 0usize);
    while i < rest.len() {
        match try_take_in_repo("diff", rest, &mut i, &mut repo) {
            Ok(true) => continue,
            Err(c) => return c,
            Ok(false) => {}
        }
        if try_take_disjoint_peers(rest, &mut i, &mut check_disjoint_flag, &mut peers, &mut can_pop)
        {
            continue;
        }
        let s = rest[i].to_string_lossy();
        if s == "--json" {
            json = true;
        } else if s.starts_with('-') {
            eprintln!("ztree diff: unknown option '{s}'");
            return 2;
        } else if name.is_none() {
            name = Some(s.into_owned());
        } else if check_disjoint_flag {
            push_split_peers(&mut peers, &s);
        } else {
            eprintln!(
                "ztree diff: unexpected argument '{s}' (did you mean `--check-disjoint {s}`?)"
            );
            return 2;
        }
        i += 1;
    }
    if name.is_none() && can_pop && peers.len() >= 2 {
        name = peers.pop();
    }
    let Some(n) = name else {
        eprintln!("usage: ztree diff <name> [--check-disjoint <other...>] [--json]");
        return 2;
    };
    cmd_diff(git_bin, &n, repo.as_deref(), check_disjoint_flag, &peers, json)
}

fn parse_and_run_harvest(git_bin: &Path, rest: &[OsString]) -> i32 {
    let mut opts = HarvestOpts {
        name: String::new(),
        repo_dir: None,
        into_target: None,
        strategy: HarvestStrategy::CherryPick,
        bundle_out: None,
        check_disjoint_flag: false,
        peer_names: Vec::new(),
        close_after: false,
        json: false,
    };
    let (mut strategy_set, mut can_pop, mut i) = (None::<&str>, false, 0usize);
    while i < rest.len() {
        match try_take_in_repo("harvest", rest, &mut i, &mut opts.repo_dir) {
            Ok(true) => continue,
            Err(c) => return c,
            Ok(false) => {}
        }
        if try_take_disjoint_peers(
            rest,
            &mut i,
            &mut opts.check_disjoint_flag,
            &mut opts.peer_names,
            &mut can_pop,
        ) {
            continue;
        }
        let s = rest[i].to_string_lossy();
        if s == "--into" {
            match take_path_value("harvest", "--into", rest, &mut i) {
                Ok(p) => opts.into_target = Some(p),
                Err(c) => return c,
            }
            continue;
        }
        if let Some(p) = strip_eq_prefix(&rest[i], "--into=") {
            opts.into_target = Some(p);
            i += 1;
            continue;
        }
        if s == "--bundle" {
            match take_path_value("harvest", "--bundle", rest, &mut i) {
                Ok(p) => opts.bundle_out = Some(p),
                Err(c) => return c,
            }
            continue;
        }
        if let Some(p) = strip_eq_prefix(&rest[i], "--bundle=") {
            opts.bundle_out = Some(p);
            i += 1;
            continue;
        }
        let strat_hit = match s.as_ref() {
            "--cherry-pick" => Some(("--cherry-pick", HarvestStrategy::CherryPick)),
            "--merge" => Some(("--merge", HarvestStrategy::Merge)),
            "--apply" => Some(("--apply", HarvestStrategy::ApplyWorkingDiff)),
            _ => None,
        };
        if let Some((flag_name, strat)) = strat_hit {
            if let Some(prev) = strategy_set.filter(|&p| p != flag_name) {
                eprintln!("ztree harvest: cannot combine {prev} with {flag_name}");
                return 2;
            }
            strategy_set = Some(flag_name);
            opts.strategy = strat;
            i += 1;
            continue;
        }
        match s.as_ref() {
            "--close" => opts.close_after = true,
            "--json" => opts.json = true,
            _ if s.starts_with('-') => {
                eprintln!("ztree harvest: unknown option '{s}'");
                return 2;
            }
            _ if opts.name.is_empty() => opts.name = s.into_owned(),
            _ => {
                eprintln!("ztree harvest: unexpected argument '{s}'");
                return 2;
            }
        }
        i += 1;
    }
    if opts.name.is_empty() && can_pop && opts.peer_names.len() >= 2 {
        opts.name = opts.peer_names.pop().unwrap_or_default();
    }
    if opts.name.is_empty() {
        eprintln!(
            "usage: ztree harvest <name> [--into <dir>] [--cherry-pick|--merge|--apply] [--close] [--json]"
        );
        return 2;
    }
    cmd_harvest(git_bin, opts)
}
