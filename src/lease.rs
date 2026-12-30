//! NH-SipHash-authenticated sandbox lease sidecars (`~/.cache/ztree/v1/leases/<id>.lease`),
//! PID-wraparound-immune process liveness (`(boot_id, pid, start_ticks)`), and single-pass
//! `/proc` open-reference scanning (strictly `File::open` + `read_link`, never `mmap`).

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fs::File;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
use std::sync::OnceLock;
use std::{
    env, fs,
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use crate::auth::xxh64;
use crate::{
    auth::{constant_time_eq16, fnv1a_128, keyed_mac128, load_or_init_secret},
    sys::{
        atomic_write_private, create_private_dir_all, hex_lower, leases_dir, open_private_ro,
        os_bytes_from_path, path_from_os_bytes, state_v1_dir,
    },
};

const LEASE_MAGIC: &[u8; 8] = b"ZTRLSE01";
const LEASE_DOMAIN: &[u8] = b"ztree-lease-v1";
pub const DEFAULT_TTL_SECS: u64 = 24 * 3600;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseRecord {
    pub workspace_id: String,
    pub repo_id: String,
    pub name: String,
    pub worktree_path: PathBuf,
    pub repo_common_dir: PathBuf,
    pub donor_worktree: PathBuf,
    pub branch: String,
    pub base_oid: String,
    pub sandbox_dev: u64,
    pub sandbox_ino: u64,
    pub owner_pid: u32,
    pub boot_id_hash: u64,
    pub proc_start_ticks: u64,
    pub agent_session_id: String,
    pub created_at: u64,
    pub ttl_secs: u64,
    pub cow_strategy: String,
    pub cow_files: u64,
    pub cow_logical_bytes: u64,
}

impl LeaseRecord {
    pub fn is_ttl_expired(&self, now_secs: u64) -> bool {
        self.ttl_secs > 0 && now_secs >= self.created_at.saturating_add(self.ttl_secs)
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        let put_u32 = |v: u32, out: &mut Vec<u8>| out.extend_from_slice(&v.to_le_bytes());
        let put_u64 = |v: u64, out: &mut Vec<u8>| out.extend_from_slice(&v.to_le_bytes());
        let put_bytes = |s: &[u8], out: &mut Vec<u8>| {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s);
        };
        put_bytes(self.workspace_id.as_bytes(), &mut b);
        put_bytes(self.repo_id.as_bytes(), &mut b);
        put_bytes(self.name.as_bytes(), &mut b);
        put_bytes(os_bytes_from_path(&self.worktree_path), &mut b);
        put_bytes(os_bytes_from_path(&self.repo_common_dir), &mut b);
        put_bytes(os_bytes_from_path(&self.donor_worktree), &mut b);
        put_bytes(self.branch.as_bytes(), &mut b);
        put_bytes(self.base_oid.as_bytes(), &mut b);
        put_u64(self.sandbox_dev, &mut b);
        put_u64(self.sandbox_ino, &mut b);
        put_u32(self.owner_pid, &mut b);
        put_u64(self.boot_id_hash, &mut b);
        put_u64(self.proc_start_ticks, &mut b);
        put_bytes(self.agent_session_id.as_bytes(), &mut b);
        put_u64(self.created_at, &mut b);
        put_u64(self.ttl_secs, &mut b);
        put_bytes(self.cow_strategy.as_bytes(), &mut b);
        put_u64(self.cow_files, &mut b);
        put_u64(self.cow_logical_bytes, &mut b);
        b
    }

    fn decode_body(mut raw: &[u8]) -> Option<Self> {
        let take_u32 = |r: &mut &[u8]| -> Option<u32> {
            let s = r.get(..4)?;
            *r = &r[4..];
            Some(u32::from_le_bytes(s.try_into().ok()?))
        };
        let take_u64 = |r: &mut &[u8]| -> Option<u64> {
            let s = r.get(..8)?;
            *r = &r[8..];
            Some(u64::from_le_bytes(s.try_into().ok()?))
        };
        let take_bytes = |r: &mut &[u8]| -> Option<Vec<u8>> {
            let n = take_u32(r)? as usize;
            if n > 65_536 {
                return None;
            }
            let s = r.get(..n)?;
            *r = &r[n..];
            Some(s.to_vec())
        };
        let take_str = |r: &mut &[u8]| -> Option<String> { String::from_utf8(take_bytes(r)?).ok() };
        let take_path = |r: &mut &[u8]| -> Option<PathBuf> { path_from_os_bytes(&take_bytes(r)?) };

        let out = Self {
            workspace_id: take_str(&mut raw)?,
            repo_id: take_str(&mut raw)?,
            name: take_str(&mut raw)?,
            worktree_path: take_path(&mut raw)?,
            repo_common_dir: take_path(&mut raw)?,
            donor_worktree: take_path(&mut raw)?,
            branch: take_str(&mut raw)?,
            base_oid: take_str(&mut raw)?,
            sandbox_dev: take_u64(&mut raw)?,
            sandbox_ino: take_u64(&mut raw)?,
            owner_pid: take_u32(&mut raw)?,
            boot_id_hash: take_u64(&mut raw)?,
            proc_start_ticks: take_u64(&mut raw)?,
            agent_session_id: take_str(&mut raw)?,
            created_at: take_u64(&mut raw)?,
            ttl_secs: take_u64(&mut raw)?,
            cow_strategy: take_str(&mut raw)?,
            cow_files: take_u64(&mut raw)?,
            cow_logical_bytes: take_u64(&mut raw)?,
        };
        raw.is_empty().then_some(out)
    }
}

pub fn compute_repo_id(common_git_dir: &Path) -> String {
    let canon = crate::sys::canonicalize_portable(common_git_dir)
        .unwrap_or_else(|_| common_git_dir.to_path_buf());
    let slug_src = if canon.file_name().is_some_and(|n| n == ".git") {
        canon.parent().and_then(|p| p.file_name()).or_else(|| canon.file_name())
    } else {
        canon.file_name()
    };
    let mut slug: String = slug_src
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repo".to_string())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(28)
        .collect();
    if slug.is_empty() {
        slug.push_str("repo");
    }
    let h = fnv1a_128(os_bytes_from_path(&canon));
    format!("{slug}-{:012x}", (h as u64) & 0xffff_ffff_ffff)
}

pub fn make_workspace_id(repo_id: &str, name: &str) -> String {
    let mut combined = Vec::with_capacity(repo_id.len() + 1 + name.len());
    combined.extend_from_slice(repo_id.as_bytes());
    combined.push(b'/');
    combined.extend_from_slice(name.as_bytes());
    let h = fnv1a_128(&combined);
    hex_lower(&h.to_le_bytes()[..12])
}

pub fn lease_file_path(workspace_id: &str) -> Option<PathBuf> {
    Some(leases_dir()?.join(format!("{workspace_id}.lease")))
}

pub fn save_lease(record: &LeaseRecord) -> io::Result<PathBuf> {
    save_lease_inner(record, true)
}

pub fn save_lease_provisional(record: &LeaseRecord) -> io::Result<PathBuf> {
    save_lease_inner(record, false)
}

fn save_lease_inner(record: &LeaseRecord, durable_sync: bool) -> io::Result<PathBuf> {
    let v1 = state_v1_dir()
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "cannot resolve ztree state dir"))?;
    let ldir = leases_dir()
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "cannot resolve ztree leases dir"))?;
    create_private_dir_all(&ldir)?;
    let secret = load_or_init_secret(&v1)
        .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "failed to load ztree.key"))?;
    let body = record.encode_body();
    let mac = keyed_mac128(&secret, LEASE_DOMAIN, &body);
    let mut wire = Vec::with_capacity(8 + 16 + body.len());
    wire.extend_from_slice(LEASE_MAGIC);
    wire.extend_from_slice(&mac);
    wire.extend_from_slice(&body);
    let path = ldir.join(format!("{}.lease", record.workspace_id));
    atomic_write_private(&path, "lease", &wire, durable_sync)?;
    Ok(path)
}

pub fn load_lease(workspace_id: &str) -> Option<LeaseRecord> {
    load_lease_file(&lease_file_path(workspace_id)?)
}

pub fn load_lease_file(path: &Path) -> Option<LeaseRecord> {
    let v1 = state_v1_dir()?;
    let secret = load_or_init_secret(&v1)?;
    let mut f = open_private_ro(path)?;
    let len = f.metadata().ok()?.len();
    if !(24..=262_144).contains(&len) {
        return None;
    }
    let mut wire = Vec::with_capacity(len as usize);
    f.read_to_end(&mut wire).ok()?;
    if wire.len() < 24 || &wire[..8] != LEASE_MAGIC {
        return None;
    }
    let mut got_mac = [0u8; 16];
    got_mac.copy_from_slice(&wire[8..24]);
    let body = &wire[24..];
    let want_mac = keyed_mac128(&secret, LEASE_DOMAIN, body);
    if !constant_time_eq16(&got_mac, &want_mac) {
        return None;
    }
    LeaseRecord::decode_body(body)
}

pub fn load_all_leases() -> Vec<LeaseRecord> {
    let Some(ldir) = leases_dir() else { return Vec::new() };
    let Ok(rd) = fs::read_dir(&ldir) else { return Vec::new() };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("lease")
            && let Some(rec) = load_lease_file(&p)
        {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| a.repo_id.cmp(&b.repo_id).then_with(|| a.name.cmp(&b.name)));
    out
}

pub fn find_lease_for_path(worktree_path: &Path) -> Option<LeaseRecord> {
    let canon = crate::sys::canonicalize_portable(worktree_path)
        .unwrap_or_else(|_| worktree_path.to_path_buf());
    let path_matches = |r: &LeaseRecord| -> bool {
        r.worktree_path == worktree_path
            || r.worktree_path == canon
            || crate::sys::canonicalize_portable(&r.worktree_path).is_ok_and(|c| c == canon)
    };
    // O(1) direct registry lookup whenever `worktree_path` is a standard `<workspaces>/<repo_id>/<name>` slot
    // AND the loaded lease actually owns `worktree_path` (guarding against `--path /elsewhere/<name>`)!
    if let Some(ws_root) = crate::sys::workspaces_dir() {
        for cand in [worktree_path, canon.as_path()] {
            if let Ok(rel) = cand.strip_prefix(&ws_root) {
                let mut comps = rel.components();
                if let (
                    Some(std::path::Component::Normal(rid)),
                    Some(std::path::Component::Normal(nm)),
                    None,
                ) = (comps.next(), comps.next(), comps.next())
                    && let (Some(rs), Some(ns)) = (rid.to_str(), nm.to_str())
                    && let Some(rec) = load_lease(&make_workspace_id(rs, ns))
                    && path_matches(&rec)
                {
                    return Some(rec);
                }
            }
        }
    }
    load_all_leases().into_iter().find(path_matches)
}

pub fn remove_lease(workspace_id: &str) {
    if let Some(p) = lease_file_path(workspace_id) {
        let _ = fs::remove_file(p);
    }
}

pub fn detect_agent_session_id() -> String {
    for key in [
        "ZTREE_AGENT_ID",
        "CANVAS_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "CODEX_THREAD_ID",
        "CURSOR_TRACE_ID",
    ] {
        if let Some(val) = env::var_os(key).and_then(|v| v.into_string().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(64).collect();
            }
        }
    }
    String::new()
}

pub const HAS_FULL_OPEN_REF_VISIBILITY: bool =
    cfg!(any(target_os = "linux", target_os = "android", target_os = "macos"));
const UNKNOWN_ALIVE_TICKS_SENTINEL: u64 = u64::MAX;

/// Default `owner_pid` when `--owner-pid` is omitted is `0` (unpinned session), so interactive
/// shells and persistent agents can create, compact, harvest, and close sandboxes in the same
/// session without self-blocking on their own `ppid`. Pass `--owner-pid <pid>` (or use `ztree run`)
/// to pin a sandbox strictly to a supervisor process's `(boot_id, pid, start_ticks)` lifetime.
pub fn default_owner_pid() -> u32 {
    0
}

pub fn current_boot_id_hash() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        static BOOT_HASH: OnceLock<u64> = OnceLock::new();
        *BOOT_HASH.get_or_init(|| {
            let mut buf = [0u8; 128];
            File::open("/proc/sys/kernel/random/boot_id")
                .ok()
                .and_then(|mut f| {
                    f.read(&mut buf).ok().map(|n| xxh64(buf[..n].trim_ascii(), 0) | 1)
                })
                .unwrap_or(1)
        })
    }
    #[cfg(target_os = "macos")]
    {
        static BOOT_HASH: OnceLock<u64> = OnceLock::new();
        *BOOT_HASH.get_or_init(|| {
            // On macOS, prefer `kern.bootsessionuuid` (immutable across NTP wall-clock shifts!).
            let mut uuid_buf = [0u8; 64];
            let mut usz = uuid_buf.len();
            let urc = unsafe {
                libc::sysctlbyname(
                    c"kern.bootsessionuuid".as_ptr(),
                    uuid_buf.as_mut_ptr().cast(),
                    &mut usz,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if urc == 0 && usz > 1 {
                let slice = &uuid_buf[..usz.min(uuid_buf.len())];
                let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
                if !trimmed.is_empty() {
                    return xxh64(trimmed, 0) | 1;
                }
            }
            1
        })
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        static BOOT_HASH: OnceLock<u64> = OnceLock::new();
        *BOOT_HASH.get_or_init(|| {
            // Never hash `kern.boottime` microseconds on BSD: `settimeofday` / NTP clock steps
            // adjust `boottimebin` so `now - boottime == uptime`, which would falsely invalidate
            // live owner leases! Instead, hash `/var/run/dmesg.boot` `(st_dev, st_ino, mtime)`
            // (written once at boot by `/etc/rc.d/dmesg` and untouched by NTP clock steps),
            // falling back to a fixed non-zero constant in minimal jails (where `ps -o lstart=`
            // already pins the owner's full calendar fork timestamp).
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = fs::symlink_metadata("/var/run/dmesg.boot")
                && m.file_type().is_file()
                && !m.file_type().is_symlink()
                && m.uid() == 0
            {
                let mut raw = [0u8; 32];
                raw[0..8].copy_from_slice(&m.dev().to_le_bytes());
                raw[8..16].copy_from_slice(&m.ino().to_le_bytes());
                raw[16..24].copy_from_slice(&m.mtime().to_le_bytes());
                raw[24..32].copy_from_slice(&m.mtime_nsec().to_le_bytes());
                return xxh64(&raw, 0) | 1;
            }
            0xB5D0_B007_0000_0001
        })
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

/// Captures `(boot_id_hash, proc_start_ticks)` for `pid` without `mmap` or heap allocation.
pub fn query_process_identity(pid: u32) -> Option<(u64, u64)> {
    if pid == 0 {
        return None;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let boot_hash = current_boot_id_hash();
        // Format `/proc/<pid>/stat` onto a 32-byte stack buffer (zero heap allocations).
        let mut path_buf = [0u8; 32];
        path_buf[..6].copy_from_slice(b"/proc/");
        let mut tmp = pid;
        let mut digits = [0u8; 10];
        let mut dlen = 0usize;
        while tmp > 0 {
            digits[dlen] = b'0' + (tmp % 10) as u8;
            tmp /= 10;
            dlen += 1;
        }
        for i in 0..dlen {
            path_buf[6 + i] = digits[dlen - 1 - i];
        }
        path_buf[6 + dlen..6 + dlen + 5].copy_from_slice(b"/stat");
        let stat_path = std::str::from_utf8(&path_buf[..11 + dlen]).ok()?;
        let mut stat_buf = [0u8; 1024];
        let n = File::open(stat_path).ok()?.read(&mut stat_buf).ok()?;
        let stat_bytes = &stat_buf[..n];
        let rp = stat_bytes.iter().rposition(|&b| b == b')')?;
        let after_comm = std::str::from_utf8(stat_bytes.get(rp + 2..)?).ok()?;
        let mut fields = after_comm.split_ascii_whitespace();
        let state_ch = fields.next()?;
        if state_ch == "Z" || state_ch == "X" {
            return None;
        }
        // Field 3 is state (idx 0 here); field 22 `starttime` is idx 19 after `)`.
        let start_ticks: u64 = fields.nth(18)?.parse().ok()?;
        (start_ticks > 0).then_some((boot_hash, start_ticks))
    }
    #[cfg(target_os = "macos")]
    {
        use libc::{c_int, c_void};
        #[repr(C)]
        struct ProcBsdInfo {
            pbi_flags: u32,
            pbi_status: u32,
            pbi_xstatus: u32,
            pbi_pid: u32,
            pbi_ppid: u32,
            pbi_uid: u32,
            pbi_gid: u32,
            pbi_ruid: u32,
            pbi_rgid: u32,
            pbi_svuid: u32,
            pbi_svgid: u32,
            rfu_1: u32,
            pbi_comm: [u8; 16],
            pbi_name: [u8; 32],
            pbi_nfiles: u32,
            pbi_pgid: u32,
            pbi_pjobc: u32,
            e_tdev: u32,
            e_tpgid: u32,
            pbi_nice: i32,
            pbi_start_tvsec: u64,
            pbi_start_tvusec: u64,
        }
        unsafe extern "C" {
            fn proc_pidinfo(p: c_int, flv: c_int, arg: u64, b: *mut c_void, sz: c_int) -> c_int;
        }
        let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
        let need = std::mem::size_of::<ProcBsdInfo>() as c_int;
        let got = unsafe {
            proc_pidinfo(pid as c_int, 3, 0, std::ptr::from_mut(&mut info).cast::<c_void>(), need)
        };
        if got < need || info.pbi_status == 5 {
            return None;
        }
        let ticks =
            info.pbi_start_tvsec.wrapping_mul(1_000_000).wrapping_add(info.pbi_start_tvusec);
        (ticks > 0).then_some((current_boot_id_hash(), ticks))
    }
    #[cfg(windows)]
    {
        type Handle = *mut core::ffi::c_void;
        #[repr(C)]
        #[derive(Default, Copy, Clone)]
        struct FileTime {
            lo: u32,
            hi: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            fn GetProcessTimes(
                h: Handle,
                create: *mut FileTime,
                exit: *mut FileTime,
                kern: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
            fn CloseHandle(h: Handle) -> i32;
        }
        let h = unsafe { OpenProcess(0x1000, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut code = 0u32;
        let (mut ct, mut et, mut kt, mut ut) =
            (FileTime::default(), FileTime::default(), FileTime::default(), FileTime::default());
        let alive = unsafe { GetExitCodeProcess(h, &mut code) != 0 && code == 259 };
        let ok_t = unsafe { GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) != 0 };
        unsafe {
            let _ = CloseHandle(h);
        }
        if !alive || !ok_t || et.lo != 0 || et.hi != 0 {
            return None;
        }
        let ticks = ((ct.hi as u64) << 32) | (ct.lo as u64);
        (ticks > 0).then_some((current_boot_id_hash(), ticks))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", windows)))]
    {
        #[cfg(unix)]
        {
            let Ok(kpid) = libc::pid_t::try_from(pid)
                .map_err(|_| ())
                .and_then(|p| if p > 0 { Ok(p) } else { Err(()) })
            else {
                return None;
            };
            let rc = unsafe { libc::kill(kpid, 0) };
            let alive =
                rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            if !alive {
                return None;
            }
            #[cfg(target_os = "illumos")]
            {
                // On illumos, `/proc/<pid>/psinfo` (`psinfo_t`, LP64) exposes `pr_nlwp` (`i32` at
                // offset 4, `0` iff zombie), `pr_pid` (`i32` at offset 8), and immutable `pr_start`
                // (`timestruc_t` at offset 88..104) with zero subprocesses!
                if let Ok(mut f) = fs::File::open(format!("/proc/{kpid}/psinfo")) {
                    use std::io::Read as _;
                    let mut psbuf = [0u8; 104];
                    if f.read_exact(&mut psbuf).is_ok() {
                        let nlwp = i32::from_ne_bytes(psbuf[4..8].try_into().unwrap());
                        let pr_pid = i32::from_ne_bytes(psbuf[8..12].try_into().unwrap());
                        if pr_pid == kpid {
                            if nlwp == 0 {
                                return None;
                            }
                            let mut ticks = xxh64(&psbuf[88..104], 0) | 1;
                            if ticks == UNKNOWN_ALIVE_TICKS_SENTINEL {
                                ticks -= 2;
                            }
                            return Some((current_boot_id_hash(), ticks));
                        }
                    }
                }
            }
            // Pass separate `-o state= -o lstart=` flags (FreeBSD/NetBSD/OpenBSD treat `=` in a
            // single comma list as header text!) so zombies (`Z*`) are rejected and `lstart`
            // differentiates PID reuse across the same boot. If `ps` is unavailable while `kill`
            // proved `kpid` exists, return `UNKNOWN_ALIVE_TICKS_SENTINEL` so `is_lease_owner_alive`
            // fails closed (conservatively treats owner as alive)!
            if let Ok(out) = std::process::Command::new("ps")
                .env("LC_ALL", "C")
                .env("TZ", "UTC")
                .args(["-o", "state=", "-o", "lstart=", "-p", &kpid.to_string()])
                .output()
                && out.status.success()
            {
                let line = String::from_utf8_lossy(&out.stdout);
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('Z') {
                    return None;
                }
                if let Some((_state, lstart)) = trimmed.split_once(char::is_whitespace) {
                    let mut ticks = xxh64(lstart.trim().as_bytes(), 0) | 1;
                    if ticks == UNKNOWN_ALIVE_TICKS_SENTINEL {
                        ticks -= 2;
                    }
                    return Some((current_boot_id_hash(), ticks));
                }
            }
            Some((current_boot_id_hash(), UNKNOWN_ALIVE_TICKS_SENTINEL))
        }
        #[cfg(not(unix))]
        None
    }
}

/// True ONLY when `lease.owner_pid` is currently running AND its `(boot_id_hash, proc_start_ticks)`
/// match the recorded values — defeating OS PID wraparound / reuse spoofing while failing closed
/// if BSD `ps` could not inspect `lstart`.
pub fn is_lease_owner_alive(lease: &LeaseRecord) -> bool {
    if lease.owner_pid == 0 || lease.proc_start_ticks == 0 {
        return false;
    }
    let Some((cur_boot, cur_ticks)) = query_process_identity(lease.owner_pid) else {
        return false;
    };
    cur_boot == lease.boot_id_hash
        && (cur_ticks == UNKNOWN_ALIVE_TICKS_SENTINEL || cur_ticks == lease.proc_start_ticks)
}

/// Snapshot of active open paths across all current-UID processes (`cwd` and `fd/*`), collected in
/// one ~1.5 ms pass over `/proc` using `read_dir` + `read_link` (never `mmap`).
pub struct ProcRefSnapshot {
    held_paths: Vec<PathBuf>,
    scan_incomplete: bool,
}

impl ProcRefSnapshot {
    pub fn empty() -> Self {
        Self { held_paths: Vec::new(), scan_incomplete: false }
    }

    pub fn capture() -> Self {
        Self::capture_filtered(None)
    }

    pub fn capture_for_roots(roots: &[PathBuf]) -> Self {
        if roots.is_empty() {
            return Self::empty();
        }
        let mut prefixes: Vec<PathBuf> = Vec::with_capacity(roots.len() * 2);
        for r in roots {
            if !r.as_os_str().is_empty() {
                prefixes.push(r.clone());
                #[cfg(any(target_os = "linux", target_os = "android"))]
                prefixes.extend(expand_linux_host_bind_aliases(r));
                if let Ok(c) = crate::sys::canonicalize_portable(r)
                    && c != *r
                {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    prefixes.extend(expand_linux_host_bind_aliases(&c));
                    prefixes.push(c);
                }
            }
        }
        Self::capture_filtered(Some(&prefixes))
    }

    fn capture_filtered(filter_roots: Option<&[PathBuf]>) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::{ffi::CStr, os::unix::ffi::OsStrExt};
            struct FdGuard(libc::c_int);
            impl Drop for FdGuard {
                fn drop(&mut self) {
                    if self.0 >= 0 {
                        unsafe {
                            let _ = libc::close(self.0);
                        }
                    }
                }
            }
            struct DirGuard(*mut libc::DIR);
            impl Drop for DirGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe {
                            let _ = libc::closedir(self.0);
                        }
                    }
                }
            }

            let my_uid = crate::sys::euid();
            let my_pid = std::process::id();
            // Build a sorted, prefix-free O(log N) lookup table (`exact_roots` + `slash_roots`
            // ending in `b'/'`) so 500-sandbox `/proc` fd scans take ~9 binary-search steps per
            // descriptor instead of O(fds * 4 * sandboxes) linear scans!
            let mut exact_roots: Vec<Vec<u8>> = Vec::new();
            let mut slash_roots: Vec<Vec<u8>> = Vec::new();
            if let Some(rs) = filter_roots {
                let mut raw_clean: Vec<Vec<u8>> = rs
                    .iter()
                    .filter_map(|r| {
                        let b = r.as_os_str().as_bytes();
                        let t = b.strip_suffix(b"/").unwrap_or(b);
                        (!t.is_empty()).then(|| t.to_vec())
                    })
                    .collect();
                raw_clean.sort();
                raw_clean.dedup();
                if raw_clean.is_empty() {
                    return Self { held_paths: Vec::new(), scan_incomplete: false };
                }
                exact_roots = raw_clean.clone();
                let mut with_slash: Vec<Vec<u8>> = raw_clean
                    .into_iter()
                    .map(|mut v| {
                        v.push(b'/');
                        v
                    })
                    .collect();
                with_slash.sort();
                for cand in with_slash {
                    if slash_roots.last().is_some_and(|prev| cand.starts_with(prev)) {
                        continue;
                    }
                    slash_roots.push(cand);
                }
            }
            let matches_raw_bytes = |raw: &[u8]| -> bool {
                if raw.first() != Some(&b'/')
                    || raw.starts_with(b"/dev/")
                    || raw.starts_with(b"/proc/")
                    || raw.starts_with(b"/sys/")
                {
                    return false;
                }
                if filter_roots.is_none() {
                    return true;
                }
                if exact_roots.binary_search_by(|probe| probe.as_slice().cmp(raw)).is_ok() {
                    return true;
                }
                let idx = slash_roots.partition_point(|probe| probe.as_slice() <= raw);
                idx > 0 && raw.starts_with(&slash_roots[idx - 1])
            };

            let proc_dirp = unsafe { libc::opendir(c"/proc".as_ptr()) };
            if proc_dirp.is_null() {
                return Self { held_paths: Vec::new(), scan_incomplete: true };
            }
            let proc_guard = DirGuard(proc_dirp);
            let proc_fd = unsafe { libc::dirfd(proc_guard.0) };
            let mut self_mnt_ns = [0u8; 64];
            let self_mnt_ns_len = {
                let n = unsafe {
                    libc::readlinkat(
                        proc_fd,
                        c"self/ns/mnt".as_ptr(),
                        self_mnt_ns.as_mut_ptr().cast(),
                        self_mnt_ns.len(),
                    )
                };
                if n > 0 { n as usize } else { 0 }
            };
            let get_host_mounts = || -> &'static [LinuxMountEntry] { cached_linux_host_mounts() };

            let mut my_pids: Vec<u32> = Vec::with_capacity(512);
            loop {
                let dent = unsafe { libc::readdir(proc_guard.0) };
                if dent.is_null() {
                    break;
                }
                let name_c = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
                let nb = name_c.to_bytes();
                if nb.is_empty() || !nb.iter().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(s) = std::str::from_utf8(nb) else { continue };
                let Ok(pid) = s.parse::<u32>() else { continue };
                if pid == my_pid {
                    continue;
                }
                let mut pst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(proc_fd, name_c.as_ptr(), &mut pst, libc::AT_SYMLINK_NOFOLLOW)
                } == 0
                    && pst.st_uid == my_uid
                {
                    my_pids.push(pid);
                }
            }

            let scan_pid_slice = |slice: &[u32]| -> (Vec<PathBuf>, bool) {
                let mut local_held = Vec::new();
                let mut local_incomplete = false;
                let mut link_buf = [0u8; 4096];
                let mut pid_c_buf = [0u8; 16];
                for &pid in slice {
                    // Format `<pid>\0` onto stack (`0` heap allocs):
                    let mut tmp = pid;
                    let mut rev = [0u8; 10];
                    let mut dlen = 0usize;
                    while tmp > 0 {
                        rev[dlen] = b'0' + (tmp % 10) as u8;
                        tmp /= 10;
                        dlen += 1;
                    }
                    for i in 0..dlen {
                        pid_c_buf[i] = rev[dlen - 1 - i];
                    }
                    pid_c_buf[dlen] = 0;

                    let pid_fd_raw = unsafe {
                        libc::openat(
                            proc_fd,
                            pid_c_buf.as_ptr().cast(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if pid_fd_raw < 0 {
                        continue;
                    }
                    let pid_fd = FdGuard(pid_fd_raw);
                    let mut ns_buf = [0u8; 64];
                    let ns_len = if self_mnt_ns_len > 0 {
                        let n = unsafe {
                            libc::readlinkat(
                                pid_fd.0,
                                c"ns/mnt".as_ptr(),
                                ns_buf.as_mut_ptr().cast(),
                                ns_buf.len(),
                            )
                        };
                        if n > 0 { n as usize } else { 0 }
                    } else {
                        0
                    };
                    let container_mounts: Option<Vec<LinuxMountEntry>> = if self_mnt_ns_len > 0
                        && ns_len > 0
                        && ns_buf[..ns_len] != self_mnt_ns[..self_mnt_ns_len]
                    {
                        read_proc_pid_mountinfo(pid_fd.0).map(|raw_mi| {
                            let cm = parse_linux_mountinfo(&raw_mi);
                            let hm = get_host_mounts();
                            for m in &cm {
                                for host_mp in map_fs_root_to_all_host_paths(&m.dev, &m.fs_root, hm)
                                {
                                    if matches_raw_bytes(&host_mp)
                                        && let Some(pb) = path_from_os_bytes(&host_mp)
                                    {
                                        local_held.push(pb);
                                    }
                                }
                            }
                            cm
                        })
                    } else {
                        None
                    };

                    // `readlinkat` FIRST on `cwd` and `exe`: avoids triggering SELinux `getattr`
                    // on thousands of unrelated sockets/pipes; `fstatat` runs ONLY when prefix matches!
                    for (entry_c, proc_name) in [(c"cwd", "cwd"), (c"exe", "exe")] {
                        let ln = unsafe {
                            libc::readlinkat(
                                pid_fd.0,
                                entry_c.as_ptr(),
                                link_buf.as_mut_ptr().cast(),
                                link_buf.len(),
                            )
                        };
                        if ln > 0 {
                            let long_target = if (ln as usize) == link_buf.len() {
                                fs::read_link(format!("/proc/{pid}/{proc_name}")).ok()
                            } else {
                                None
                            };
                            let raw = match long_target {
                                Some(ref p) => p.as_os_str().as_bytes(),
                                None => &link_buf[..ln as usize],
                            };
                            let candidates = match container_mounts.as_ref() {
                                Some(cm) => {
                                    let mut v = translate_container_path_to_all_host(
                                        raw,
                                        cm,
                                        get_host_mounts(),
                                    );
                                    v.push(raw.to_vec());
                                    v
                                }
                                None => vec![raw.to_vec()],
                            };
                            let mut st_checked: Option<bool> = None;
                            for eff in &candidates {
                                if matches_raw_bytes(eff) {
                                    let live = *st_checked.get_or_insert_with(|| {
                                        let mut target_st: libc::stat =
                                            unsafe { std::mem::zeroed() };
                                        let rc = unsafe {
                                            libc::fstatat(
                                                pid_fd.0,
                                                entry_c.as_ptr(),
                                                &mut target_st,
                                                0,
                                            )
                                        };
                                        rc == 0 && target_st.st_nlink > 0
                                    });
                                    if live && let Some(pb) = path_from_os_bytes(eff) {
                                        local_held.push(pb);
                                    }
                                }
                            }
                        }
                    }

                    let fd_dir_raw = unsafe {
                        libc::openat(
                            pid_fd.0,
                            c"fd".as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if fd_dir_raw < 0 {
                        continue;
                    }
                    let fd_dirp = unsafe { libc::fdopendir(fd_dir_raw) };
                    if fd_dirp.is_null() {
                        unsafe {
                            let _ = libc::close(fd_dir_raw);
                        }
                        continue;
                    }
                    let fd_dir_guard = DirGuard(fd_dirp);
                    let fd_dfd = unsafe { libc::dirfd(fd_dir_guard.0) };
                    let mut scanned = 0usize;
                    while scanned < 65_536 {
                        let fent = unsafe { libc::readdir(fd_dir_guard.0) };
                        if fent.is_null() {
                            break;
                        }
                        let fname_c = unsafe { CStr::from_ptr((*fent).d_name.as_ptr()) };
                        let fnb = fname_c.to_bytes();
                        if fnb == b"." || fnb == b".." {
                            continue;
                        }
                        scanned += 1;
                        let n = unsafe {
                            libc::readlinkat(
                                fd_dfd,
                                fname_c.as_ptr(),
                                link_buf.as_mut_ptr().cast(),
                                link_buf.len(),
                            )
                        };
                        if n <= 0 {
                            continue;
                        }
                        let long_target = if (n as usize) == link_buf.len() {
                            std::str::from_utf8(fnb).ok().and_then(|fd_s| {
                                fs::read_link(format!("/proc/{pid}/fd/{fd_s}")).ok()
                            })
                        } else {
                            None
                        };
                        let raw = match long_target {
                            Some(ref p) => p.as_os_str().as_bytes(),
                            None => &link_buf[..n as usize],
                        };
                        let candidates = match container_mounts.as_ref() {
                            Some(cm) => {
                                let mut v = translate_container_path_to_all_host(
                                    raw,
                                    cm,
                                    get_host_mounts(),
                                );
                                v.push(raw.to_vec());
                                v
                            }
                            None => vec![raw.to_vec()],
                        };
                        let mut st_checked: Option<bool> = None;
                        for eff in &candidates {
                            if matches_raw_bytes(eff) {
                                let live = *st_checked.get_or_insert_with(|| {
                                    let mut target_st: libc::stat = unsafe { std::mem::zeroed() };
                                    let rc = unsafe {
                                        libc::fstatat(fd_dfd, fname_c.as_ptr(), &mut target_st, 0)
                                    };
                                    rc == 0 && target_st.st_nlink > 0
                                });
                                if live && let Some(pb) = path_from_os_bytes(eff) {
                                    local_held.push(pb);
                                }
                            }
                        }
                    }
                    if scanned == 65_536 && !unsafe { libc::readdir(fd_dir_guard.0) }.is_null() {
                        local_incomplete = true;
                    }
                }
                (local_held, local_incomplete)
            };

            let (mut held, scan_incomplete) = if my_pids.len() < 96 {
                scan_pid_slice(&my_pids)
            } else {
                let workers = 4usize;
                let chunk_sz = my_pids.len().div_ceil(workers);
                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(workers);
                    for chunk in my_pids.chunks(chunk_sz) {
                        let run_slice = &scan_pid_slice;
                        handles.push(s.spawn(move || run_slice(chunk)));
                    }
                    let mut merged = Vec::new();
                    let mut inc = false;
                    for h in handles {
                        match h.join() {
                            Ok((part, part_inc)) => {
                                merged.extend(part);
                                inc |= part_inc;
                            }
                            Err(_) => inc = true,
                        }
                    }
                    (merged, inc)
                })
            };
            held.sort();
            held.dedup();
            Self { held_paths: held, scan_incomplete }
        }
        #[cfg(target_os = "macos")]
        {
            use libc::{c_int, c_void};
            const PROC_PIDLISTFDS: c_int = 1;
            const PROC_PIDVNODEPATHINFO: c_int = 9;
            const PROC_PIDFDVNODEPATHINFO: c_int = 2;
            const PROX_FDTYPE_VNODE: u32 = 1;
            #[repr(C)]
            #[derive(Copy, Clone)]
            struct ProcFdInfo {
                proc_fd: i32,
                proc_fdtype: u32,
            }
            #[repr(C)]
            struct VnodeInfoPath {
                _vip_vi: [u8; 152],
                vip_path: [u8; 1024],
            }
            #[repr(C)]
            struct ProcVnodePathInfo {
                pvi_cdir: VnodeInfoPath,
                pvi_rdir: VnodeInfoPath,
            }
            #[repr(C)]
            struct VnodeFdInfoWithPath {
                _pfi: [u8; 24],
                pvip: VnodeInfoPath,
            }
            unsafe extern "C" {
                fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
                fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
                fn proc_pidinfo(
                    pid: c_int,
                    flavor: c_int,
                    arg: u64,
                    buffer: *mut c_void,
                    buffersize: c_int,
                ) -> c_int;
                fn proc_pidfdinfo(
                    pid: c_int,
                    fd: c_int,
                    flavor: c_int,
                    buffer: *mut c_void,
                    buffersize: c_int,
                ) -> c_int;
            }
            use std::os::unix::ffi::OsStrExt;
            let mut exact_roots: Vec<Vec<u8>> = Vec::new();
            let mut slash_roots: Vec<Vec<u8>> = Vec::new();
            if let Some(rs) = filter_roots {
                let mut raw_clean: Vec<Vec<u8>> = rs
                    .iter()
                    .filter_map(|r| {
                        let b = r.as_os_str().as_bytes();
                        let t = b.strip_suffix(b"/").unwrap_or(b);
                        (!t.is_empty()).then(|| t.to_vec())
                    })
                    .collect();
                raw_clean.sort();
                raw_clean.dedup();
                if raw_clean.is_empty() {
                    return Self { held_paths: Vec::new(), scan_incomplete: false };
                }
                exact_roots = raw_clean.clone();
                let mut with_slash: Vec<Vec<u8>> = raw_clean
                    .into_iter()
                    .map(|mut v| {
                        v.push(b'/');
                        v
                    })
                    .collect();
                with_slash.sort();
                for cand in with_slash {
                    if slash_roots.last().is_some_and(|prev| cand.starts_with(prev)) {
                        continue;
                    }
                    slash_roots.push(cand);
                }
            }
            let matches_any = |p: &Path| -> bool {
                if filter_roots.is_none() {
                    return true;
                }
                let raw = p.as_os_str().as_bytes();
                if exact_roots.binary_search_by(|probe| probe.as_slice().cmp(raw)).is_ok() {
                    return true;
                }
                let idx = slash_roots.partition_point(|probe| probe.as_slice() <= raw);
                idx > 0 && raw.starts_with(&slash_roots[idx - 1])
            };
            let push_vip = |vip: &VnodeInfoPath, out: &mut Vec<PathBuf>| {
                let nul = vip.vip_path.iter().position(|&b| b == 0).unwrap_or(vip.vip_path.len());
                if nul > 0
                    && let Some(p) = path_from_os_bytes(&vip.vip_path[..nul])
                    && matches_any(&p)
                {
                    out.push(p);
                }
            };
            let my_pid = std::process::id() as c_int;
            // XNU `proc_listallpids` returns a PID COUNT (already divided by `sizeof(int)` inside
            // `libproc`), NOT a byte count! Dynamically grow until strictly below buffer capacity
            // so hosts with > 4,096 processes never truncate PIDs, failing closed on error.
            let est_pids = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
            let mut cap_pids = (est_pids.max(0) as usize + 1024).clamp(4096, 1_048_576);
            let mut pids: Vec<i32>;
            let mut count: c_int;
            let mut scan_incomplete = false;
            loop {
                pids = vec![0i32; cap_pids];
                let bytes =
                    (pids.len() * std::mem::size_of::<i32>()).min(i32::MAX as usize) as c_int;
                count = unsafe { proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
                if count <= 0 {
                    scan_incomplete = true;
                    break;
                }
                if (count as usize) < pids.len() {
                    break;
                }
                if cap_pids >= 1_048_576 {
                    scan_incomplete = true;
                    break;
                }
                cap_pids = (cap_pids * 2).min(1_048_576);
            }
            let mut held = Vec::new();
            let mut fd_buf = vec![ProcFdInfo { proc_fd: 0, proc_fdtype: 0 }; 1024];
            if count > 0 {
                let n = (count as usize).min(pids.len());
                let vneed = std::mem::size_of::<ProcVnodePathInfo>() as c_int;
                let fd_vneed = std::mem::size_of::<VnodeFdInfoWithPath>() as c_int;
                for &pid in &pids[..n] {
                    if pid <= 0 || pid == my_pid {
                        continue;
                    }
                    let mut exe_buf = [0u8; 4096];
                    let exe_len = unsafe {
                        proc_pidpath(
                            pid,
                            exe_buf.as_mut_ptr().cast::<c_void>(),
                            exe_buf.len() as u32,
                        )
                    };
                    if exe_len > 0
                        && let Some(ep) =
                            path_from_os_bytes(&exe_buf[..(exe_len as usize).min(exe_buf.len())])
                        && matches_any(&ep)
                    {
                        held.push(ep);
                    }
                    let mut vinfo: ProcVnodePathInfo = unsafe { std::mem::zeroed() };
                    let got = unsafe {
                        proc_pidinfo(
                            pid,
                            PROC_PIDVNODEPATHINFO,
                            0,
                            std::ptr::from_mut(&mut vinfo).cast::<c_void>(),
                            vneed,
                        )
                    };
                    if got == vneed {
                        push_vip(&vinfo.pvi_cdir, &mut held);
                    }
                    // Also inspect open vnode file descriptors (`PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO`):
                    let fbytes =
                        unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
                    if fbytes <= 0 {
                        continue;
                    }
                    let est_fds = (fbytes as usize) / std::mem::size_of::<ProcFdInfo>();
                    if est_fds >= 16_384 {
                        scan_incomplete = true;
                    }
                    let want_fds = (est_fds + 16).min(16_384);
                    if fd_buf.len() < want_fds {
                        fd_buf.resize(want_fds, ProcFdInfo { proc_fd: 0, proc_fdtype: 0 });
                    }
                    let got_fbytes = unsafe {
                        proc_pidinfo(
                            pid,
                            PROC_PIDLISTFDS,
                            0,
                            fd_buf.as_mut_ptr().cast::<c_void>(),
                            (want_fds * std::mem::size_of::<ProcFdInfo>()) as c_int,
                        )
                    };
                    if got_fbytes <= 0 {
                        continue;
                    }
                    let nfds = (got_fbytes as usize) / std::mem::size_of::<ProcFdInfo>();
                    if nfds >= 16_384 {
                        scan_incomplete = true;
                    }
                    for fdi in &fd_buf[..nfds.min(fd_buf.len())] {
                        if fdi.proc_fdtype != PROX_FDTYPE_VNODE {
                            continue;
                        }
                        let mut fv: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
                        let fgot = unsafe {
                            proc_pidfdinfo(
                                pid,
                                fdi.proc_fd,
                                PROC_PIDFDVNODEPATHINFO,
                                std::ptr::from_mut(&mut fv).cast::<c_void>(),
                                fd_vneed,
                            )
                        };
                        if fgot >= fd_vneed {
                            push_vip(&fv.pvip, &mut held);
                        }
                    }
                }
            }
            held.sort();
            held.dedup();
            Self { held_paths: held, scan_incomplete }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            let _ = filter_roots;
            Self { held_paths: Vec::new(), scan_incomplete: false }
        }
    }

    /// Counts distinct open path references inside `sandbox_root` (matching both raw and canonical).
    pub fn count_refs_under(&self, sandbox_root: &Path) -> u32 {
        if self.scan_incomplete {
            return 1;
        }
        if self.held_paths.is_empty() {
            return 0;
        }
        let canon = crate::sys::canonicalize_portable(sandbox_root).ok();
        let count_for = |prefix: &Path| -> u32 {
            let idx = self.held_paths.partition_point(|p| p.as_path() < prefix);
            let mut n = 0u32;
            for p in &self.held_paths[idx..] {
                if p.starts_with(prefix) {
                    n = n.saturating_add(1);
                } else {
                    break;
                }
            }
            n
        };
        let mut total = count_for(sandbox_root);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        for alias in expand_linux_host_bind_aliases(sandbox_root) {
            total = total.max(count_for(&alias));
        }
        if let Some(ref c) = canon
            && c != sandbox_root
        {
            total = total.max(count_for(c));
            #[cfg(any(target_os = "linux", target_os = "android"))]
            for alias in expand_linux_host_bind_aliases(c) {
                total = total.max(count_for(&alias));
            }
        }
        total
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn cached_linux_host_mounts() -> &'static [LinuxMountEntry] {
    static HOST_MOUNTS: OnceLock<Vec<LinuxMountEntry>> = OnceLock::new();
    HOST_MOUNTS.get_or_init(|| {
        fs::read("/proc/self/mountinfo").map(|b| parse_linux_mountinfo(&b)).unwrap_or_default()
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn expand_linux_host_bind_aliases(p: &Path) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let raw = p.as_os_str().as_bytes();
    let trimmed = if raw.len() > 1 { raw.strip_suffix(b"/").unwrap_or(raw) } else { raw };
    let hm = cached_linux_host_mounts();
    translate_container_path_to_all_host(trimmed, hm, hm)
        .into_iter()
        .filter(|cand| cand.as_slice() != trimmed)
        .filter_map(|cand| path_from_os_bytes(&cand))
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct LinuxMountEntry {
    dev: Vec<u8>,
    fs_root: Vec<u8>,
    mount_point: Vec<u8>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unescape_mountinfo_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && (b'0'..=b'3').contains(&raw[i + 1])
            && (b'0'..=b'7').contains(&raw[i + 2])
            && (b'0'..=b'7').contains(&raw[i + 3])
        {
            out.push(((raw[i + 1] - b'0') << 6) | ((raw[i + 2] - b'0') << 3) | (raw[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_linux_mountinfo(raw: &[u8]) -> Vec<LinuxMountEntry> {
    let mut entries = Vec::new();
    for line in raw.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let mut cols = line.split(|&b| b == b' ').filter(|c| !c.is_empty());
        let (_id, _parent, Some(dev), Some(fs_root), Some(mp)) =
            (cols.next(), cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        entries.push(LinuxMountEntry {
            dev: dev.to_vec(),
            fs_root: unescape_mountinfo_bytes(fs_root),
            mount_point: unescape_mountinfo_bytes(mp),
        });
    }
    entries
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_pid_mountinfo(pid_fd: libc::c_int) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::io::FromRawFd;
    let mfd =
        unsafe { libc::openat(pid_fd, c"mountinfo".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if mfd < 0 {
        return None;
    }
    let f = unsafe { File::from_raw_fd(mfd) };
    let mut buf = Vec::new();
    f.take(1024 * 1024).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn strip_posix_prefix<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if prefix == b"/" {
        return path.strip_prefix(b"/");
    }
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() { Some(&[]) } else { rest.strip_prefix(b"/") }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn join_posix_bytes(base: &[u8], rel: &[u8]) -> Vec<u8> {
    if rel.is_empty() {
        return base.to_vec();
    }
    let mut out = Vec::with_capacity(base.len() + 1 + rel.len());
    if base != b"/" {
        out.extend_from_slice(base);
    }
    out.push(b'/');
    out.extend_from_slice(rel);
    out
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn map_fs_root_to_all_host_paths(
    dev: &[u8],
    fs_path: &[u8],
    host_mounts: &[LinuxMountEntry],
) -> Vec<Vec<u8>> {
    host_mounts
        .iter()
        .filter(|hm| hm.dev == dev)
        .filter_map(|hm| {
            let rel = strip_posix_prefix(fs_path, &hm.fs_root)?;
            Some(join_posix_bytes(&hm.mount_point, rel))
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn translate_container_path_to_all_host(
    container_path: &[u8],
    container_mounts: &[LinuxMountEntry],
    host_mounts: &[LinuxMountEntry],
) -> Vec<Vec<u8>> {
    let Some((_, cm, rel)) = container_mounts
        .iter()
        .filter_map(|m| {
            let r = strip_posix_prefix(container_path, &m.mount_point)?;
            Some((m.mount_point.len(), m, r))
        })
        .max_by_key(|(len, _, _)| *len)
    else {
        return Vec::new();
    };
    let fs_full = join_posix_bytes(&cm.fs_root, rel);
    map_fs_root_to_all_host_paths(&cm.dev, &fs_full, host_mounts)
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod mountinfo_tests {
    use super::*;

    #[test]
    fn container_mountinfo_btrfs_subvol_and_octal_escape_translation() {
        let host_raw = br#"61 1 0:34 /home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p3 rw,subvol=/home
62 61 0:34 /home/pedro/.cache/ztree/workspaces /srv/lanes rw,relatime - btrfs /dev/nvme0n1p3 rw,subvol=/home
"#;
        let cont_raw = br#"102 99 0:34 /home/pedro/.cache/ztree/workspaces/repo\040a/lane-1 /workspace rw,relatime - btrfs /dev/nvme0n1p3 rw,subvol=/home
"#;
        let hm = parse_linux_mountinfo(host_raw);
        let cm = parse_linux_mountinfo(cont_raw);
        let mps = map_fs_root_to_all_host_paths(&cm[0].dev, &cm[0].fs_root, &hm);
        assert!(mps.contains(&b"/home/pedro/.cache/ztree/workspaces/repo a/lane-1".to_vec()));
        assert!(mps.contains(&b"/srv/lanes/repo a/lane-1".to_vec()));
        let trans = translate_container_path_to_all_host(b"/workspace/src/main.rs", &cm, &hm);
        assert!(
            trans.contains(
                &b"/home/pedro/.cache/ztree/workspaces/repo a/lane-1/src/main.rs".to_vec()
            )
        );
        assert!(trans.contains(&b"/srv/lanes/repo a/lane-1/src/main.rs".to_vec()));
    }
}
