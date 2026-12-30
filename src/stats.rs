//! Opt-in, zero-network, lock-free local usage telemetry (`~/.cache/ztree/v1/stats.bin`).
//! Strictly OFF by default (`ENOENT` fast path); redacts all repo paths via keyed SipHash.

use std::{
    env,
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use memmap2::MmapRaw;

use crate::sys::{
    atomic_replace_file, create_private_dir_all, format_bytes, le_u32, now_epoch_secs,
    open_private_ro, open_private_temp, state_v1_dir,
};

const STATS_MAGIC: &[u8; 8] = b"ZTSTS001";
const STATS_VERSION: u32 = 1;
const STATS_LEN: usize = 4096;
const COUNTERS_OFF: usize = 64;
const NUM_COUNTERS: usize = 32;

pub const CNT_TOTAL_CALLS: usize = 0;
pub const CNT_SANDBOX_NEW: usize = 1;
pub const CNT_SANDBOX_RUN: usize = 2;
pub const CNT_COW_FILES: usize = 3;
pub const CNT_COW_BYTES_SAVED: usize = 4;
pub const CNT_HARVESTS: usize = 5;
pub const CNT_COMPACTIONS: usize = 6;
pub const CNT_BYTES_RECLAIMED: usize = 7;
pub const CNT_ATTIC_SNAPSHOTS: usize = 8;
pub const CNT_ATTIC_RESTORES: usize = 9;
pub const CNT_CLOSES: usize = 10;
pub const CNT_LAT_LT_10MS: usize = 11;
pub const CNT_LAT_10_50MS: usize = 12;
pub const CNT_LAT_50_250MS: usize = 13;
pub const CNT_LAT_GE_250MS: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryCmd {
    Status { json: bool },
    Enable { json: bool },
    Disable { json: bool },
    Reset { json: bool },
}

struct SharedStats {
    mmap: MmapRaw,
}

static HANDLE: OnceLock<Option<SharedStats>> = OnceLock::new();
static SUPPRESS_STATS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_stats_suppressed(suppressed: bool) {
    SUPPRESS_STATS.store(suppressed, Ordering::Relaxed);
}

pub fn stats_path() -> Option<PathBuf> {
    Some(state_v1_dir()?.join("stats.bin"))
}

fn open_rw_mmap(path: &Path) -> Option<MmapRaw> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !m.is_file() || m.uid() != crate::sys::euid() {
            return None;
        }
    }
    if !m.is_file() || m.len() != STATS_LEN as u64 {
        return None;
    }
    let mmap = MmapRaw::map_raw(&f).ok().filter(|mm| mm.len() == STATS_LEN)?;
    let ptr = mmap.as_mut_ptr();
    let magic = unsafe { &*(ptr as *const AtomicU64) }.load(Ordering::Relaxed).to_le_bytes();
    let ver = unsafe { &*(ptr.add(8) as *const AtomicU64) }.load(Ordering::Relaxed).to_le_bytes();
    (&magic == STATS_MAGIC && le_u32(&ver, 0) == STATS_VERSION).then_some(mmap)
}

fn active_stats() -> Option<&'static SharedStats> {
    HANDLE
        .get_or_init(|| {
            if crate::sys::env_flag_enabled("ZTREE_NO_STATS")
                || env::var_os("ZTREE_TELEMETRY").is_some_and(|v| {
                    let s = v.to_string_lossy();
                    let t = s.trim();
                    t == "0" || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("false")
                })
            {
                return None;
            }
            Some(SharedStats { mmap: open_rw_mmap(&stats_path()?)? })
        })
        .as_ref()
}

pub fn add_metric(counter: usize, delta: u64) {
    if delta == 0 || counter >= NUM_COUNTERS || SUPPRESS_STATS.load(Ordering::Relaxed) {
        return;
    }
    if let Some(st) = active_stats() {
        let p = unsafe { st.mmap.as_mut_ptr().add(COUNTERS_OFF + counter * 8) as *const AtomicU64 };
        unsafe { &*p }.fetch_add(delta, Ordering::Relaxed);
    }
}

pub fn record_invocation(primary_counter: Option<usize>, dur_us: u64) {
    if SUPPRESS_STATS.load(Ordering::Relaxed) {
        return;
    }
    let Some(st) = active_stats() else { return };
    let add = |idx: usize, val: u64| {
        if idx >= NUM_COUNTERS {
            return;
        }
        let p = unsafe { st.mmap.as_mut_ptr().add(COUNTERS_OFF + idx * 8) as *const AtomicU64 };
        unsafe { &*p }.fetch_add(val, Ordering::Relaxed);
    };
    add(CNT_TOTAL_CALLS, 1);
    if let Some(c) = primary_counter {
        add(c, 1);
    }
    let bucket = match dur_us {
        0..10_000 => CNT_LAT_LT_10MS,
        10_000..50_000 => CNT_LAT_10_50MS,
        50_000..250_000 => CNT_LAT_50_250MS,
        _ => CNT_LAT_GE_250MS,
    };
    add(bucket, 1);
}

fn init_stats_file(path: &Path) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        create_private_dir_all(p)?;
    }
    let (mut f, tmp) = open_private_temp(path, "stats")?;
    let mut buf = [0u8; STATS_LEN];
    buf[0..8].copy_from_slice(STATS_MAGIC);
    buf[8..12].copy_from_slice(&STATS_VERSION.to_le_bytes());
    buf[16..24].copy_from_slice(&now_epoch_secs().to_le_bytes());
    if let Err(e) = f.write_all(&buf).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    atomic_replace_file(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

pub fn run_telemetry_cmd(cmd: TelemetryCmd) -> i32 {
    // Disarm post-dispatch `record_invocation` via `SUPPRESS_STATS` so `--telemetry status`,
    // `--telemetry off`, and `--telemetry reset` never mutate `stats.bin` on process exit,
    // even if `HANDLE` was already initialized earlier in the process!
    SUPPRESS_STATS.store(true, Ordering::Relaxed);
    let _ = HANDLE.set(None);
    let Some(path) = stats_path() else {
        eprintln!("ztree: cannot resolve private state directory");
        return 1;
    };
    match cmd {
        TelemetryCmd::Enable { json } => {
            if open_rw_mmap(&path).is_some() {
                if json {
                    println!(
                        "{{\"enabled\":true,\"already_enabled\":true,\"network\":false,\"path\":\"{}\"}}",
                        crate::sys::json_escape(&path.to_string_lossy())
                    );
                } else {
                    println!(
                        "ztree local telemetry: already enabled ({}, 0600, local-only, zero network)",
                        path.display()
                    );
                }
                return 0;
            }
            match init_stats_file(&path) {
                Ok(()) => {
                    if json {
                        println!(
                            "{{\"enabled\":true,\"already_enabled\":false,\"network\":false,\"path\":\"{}\"}}",
                            crate::sys::json_escape(&path.to_string_lossy())
                        );
                    } else {
                        println!(
                            "ztree local telemetry: enabled ({}, 4 KiB mmap, 0600, zero network)",
                            path.display()
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ztree: failed to initialize telemetry {}: {e}", path.display());
                    1
                }
            }
        }
        TelemetryCmd::Reset { json } => {
            if !path.exists() {
                if json {
                    println!("{{\"reset\":true,\"enabled\":false,\"network\":false}}");
                } else {
                    println!("ztree local telemetry: reset (remains disabled; off by default)");
                }
                return 0;
            }
            match init_stats_file(&path) {
                Ok(()) => {
                    if json {
                        println!(
                            "{{\"reset\":true,\"enabled\":true,\"network\":false,\"path\":\"{}\"}}",
                            crate::sys::json_escape(&path.to_string_lossy())
                        );
                    } else {
                        println!("ztree local telemetry: reset ({})", path.display());
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ztree: failed to reset telemetry {}: {e}", path.display());
                    1
                }
            }
        }
        TelemetryCmd::Disable { json } => {
            match fs::remove_file(&path) {
                Ok(()) => {
                    if json {
                        println!("{{\"enabled\":false,\"removed\":true,\"network\":false}}");
                    } else {
                        println!(
                            "ztree local telemetry: disabled and removed ({})",
                            path.display()
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if json {
                        println!("{{\"enabled\":false,\"removed\":false,\"network\":false}}");
                    } else {
                        println!("ztree local telemetry: disabled (off by default)");
                    }
                }
                Err(e) => {
                    eprintln!("ztree: failed to remove {}: {e}", path.display());
                    return 1;
                }
            }
            0
        }
        TelemetryCmd::Status { json } => {
            if !path.exists() {
                if json {
                    println!("{{\"enabled\":false,\"network\":false}}");
                } else {
                    println!(
                        "ztree local telemetry: disabled (off by default; zero network)\n  enable with `ztree --telemetry on` or `ztree --stats --enable`"
                    );
                }
                return 0;
            }
            let Some(mut f) = open_private_ro(&path) else {
                eprintln!("ztree: invalid or untrusted telemetry file");
                return 1;
            };
            if f.metadata().map_or(0, |m| m.len()) != STATS_LEN as u64 {
                eprintln!("ztree: corrupt telemetry file length (run `ztree --telemetry reset`)");
                return 1;
            }
            let mut raw = [0u8; STATS_LEN];
            if std::io::Read::read_exact(&mut f, &mut raw).is_err()
                || &raw[0..8] != STATS_MAGIC
                || le_u32(&raw, 8) != STATS_VERSION
            {
                eprintln!("ztree: corrupt telemetry file (run `ztree --telemetry reset`)");
                return 1;
            }
            let started = crate::sys::le_u64(&raw, 16);
            let age_s = now_epoch_secs().saturating_sub(started);
            let c: [u64; NUM_COUNTERS] =
                std::array::from_fn(|i| crate::sys::le_u64(&raw, COUNTERS_OFF + i * 8));
            if json {
                println!(
                    "{{\"enabled\":true,\"network\":false,\"uptime_secs\":{age_s},\
                     \"total_calls\":{},\"sandboxes_new\":{},\"sandboxes_run\":{},\
                     \"cow_files_cloned\":{},\"cow_bytes_saved\":{},\"harvests\":{},\
                     \"compactions\":{},\"bytes_reclaimed\":{},\"attic_snapshots\":{},\
                     \"attic_restores\":{},\"closes\":{},\
                     \"latency\":{{\"lt_10ms\":{},\"ms_10_50\":{},\"ms_50_250\":{},\"ge_250ms\":{}}}}}",
                    c[CNT_TOTAL_CALLS],
                    c[CNT_SANDBOX_NEW],
                    c[CNT_SANDBOX_RUN],
                    c[CNT_COW_FILES],
                    c[CNT_COW_BYTES_SAVED],
                    c[CNT_HARVESTS],
                    c[CNT_COMPACTIONS],
                    c[CNT_BYTES_RECLAIMED],
                    c[CNT_ATTIC_SNAPSHOTS],
                    c[CNT_ATTIC_RESTORES],
                    c[CNT_CLOSES],
                    c[CNT_LAT_LT_10MS],
                    c[CNT_LAT_10_50MS],
                    c[CNT_LAT_50_250MS],
                    c[CNT_LAT_GE_250MS]
                );
            } else {
                println!(
                    "ztree local telemetry: enabled (uptime {}s, zero network, file: {})\n  \
                     calls={} | new={} run={} close={} | CoW saved={} ({} files)\n  \
                     harvests={} | compactions={} (reclaimed {}) | attic snapshots={} restores={}\n  \
                     latency: <10ms={} 10-50ms={} 50-250ms={} >=250ms={}",
                    age_s,
                    path.display(),
                    c[CNT_TOTAL_CALLS],
                    c[CNT_SANDBOX_NEW],
                    c[CNT_SANDBOX_RUN],
                    c[CNT_CLOSES],
                    format_bytes(c[CNT_COW_BYTES_SAVED]),
                    c[CNT_COW_FILES],
                    c[CNT_HARVESTS],
                    c[CNT_COMPACTIONS],
                    format_bytes(c[CNT_BYTES_RECLAIMED]),
                    c[CNT_ATTIC_SNAPSHOTS],
                    c[CNT_ATTIC_RESTORES],
                    c[CNT_LAT_LT_10MS],
                    c[CNT_LAT_10_50MS],
                    c[CNT_LAT_50_250MS],
                    c[CNT_LAT_GE_250MS],
                );
            }
            0
        }
    }
}
