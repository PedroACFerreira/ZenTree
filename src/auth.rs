//! Keyed 8-lane NH-SipHash-2-4 authentication, XXH64 content checksums (RFC 8878 Zstd),
//! 128-bit FNV-1a identifiers, and OS CSPRNG per-user `0600` key management (`ztree.key`).

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::sys::{
    atomic_replace_file, create_private_dir_all, le_u64, open_private_rw, open_private_temp,
};

#[inline(always)]
pub const fn mix64(mut h: u64) -> u64 {
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[inline]
pub fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut h: u128 = 0x6c62272e07bb014262b821756295c58d;
    for &b in bytes {
        h = (h ^ (b as u128)).wrapping_mul(0x0000000001000000000000000000013b);
    }
    h
}

/// Exact XXHash64 (`seed = 0` lower 32 bits is the RFC 8878 Zstandard frame content checksum).
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;

    #[inline(always)]
    fn round(acc: u64, lane: u64) -> u64 {
        acc.wrapping_add(lane.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
    }
    #[inline(always)]
    fn merge_round(mut acc: u64, val: u64) -> u64 {
        acc ^= round(0, val);
        acc.wrapping_mul(P1).wrapping_add(P4)
    }

    let mut h: u64;
    let mut rem = input;
    if input.len() >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while rem.len() >= 32 {
            v1 = round(v1, le_u64(rem, 0));
            v2 = round(v2, le_u64(rem, 8));
            v3 = round(v3, le_u64(rem, 16));
            v4 = round(v4, le_u64(rem, 24));
            rem = &rem[32..];
        }
        h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = merge_round(h, v1);
        h = merge_round(h, v2);
        h = merge_round(h, v3);
        h = merge_round(h, v4);
    } else {
        h = seed.wrapping_add(P5);
    }

    h = h.wrapping_add(input.len() as u64);
    while rem.len() >= 8 {
        let k1 = round(0, le_u64(rem, 0));
        h = (h ^ k1).rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        rem = &rem[8..];
    }
    if rem.len() >= 4 {
        let k1 = (u32::from_le_bytes(rem[..4].try_into().unwrap()) as u64).wrapping_mul(P1);
        h = (h ^ k1).rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rem = &rem[4..];
    }
    for &b in rem {
        let k1 = (b as u64).wrapping_mul(P5);
        h = (h ^ k1).rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// Zero-allocation streaming XXH64 hasher producing bit-identical digests to `xxh64(bytes, seed)`.
pub struct Xxh64Stream {
    seed: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    total_len: u64,
    buf: [u8; 32],
    buf_len: usize,
}

impl Xxh64Stream {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;

    #[inline]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            v1: seed.wrapping_add(Self::P1).wrapping_add(Self::P2),
            v2: seed.wrapping_add(Self::P2),
            v3: seed,
            v4: seed.wrapping_sub(Self::P1),
            total_len: 0,
            buf: [0u8; 32],
            buf_len: 0,
        }
    }

    #[inline(always)]
    fn round(acc: u64, lane: u64) -> u64 {
        acc.wrapping_add(lane.wrapping_mul(Self::P2)).rotate_left(31).wrapping_mul(Self::P1)
    }

    #[inline(always)]
    fn merge_round(mut acc: u64, val: u64) -> u64 {
        acc ^= Self::round(0, val);
        acc.wrapping_mul(Self::P1).wrapping_add(Self::P4)
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len + input.len() < 32 {
            self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
            self.buf_len += input.len();
            return;
        }
        if self.buf_len > 0 {
            let fill = 32 - self.buf_len;
            self.buf[self.buf_len..32].copy_from_slice(&input[..fill]);
            self.v1 = Self::round(self.v1, le_u64(&self.buf, 0));
            self.v2 = Self::round(self.v2, le_u64(&self.buf, 8));
            self.v3 = Self::round(self.v3, le_u64(&self.buf, 16));
            self.v4 = Self::round(self.v4, le_u64(&self.buf, 24));
            self.buf_len = 0;
            input = &input[fill..];
        }
        while input.len() >= 32 {
            self.v1 = Self::round(self.v1, le_u64(input, 0));
            self.v2 = Self::round(self.v2, le_u64(input, 8));
            self.v3 = Self::round(self.v3, le_u64(input, 16));
            self.v4 = Self::round(self.v4, le_u64(input, 24));
            input = &input[32..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    pub fn finish(&self) -> u64 {
        let mut h = if self.total_len >= 32 {
            let mut acc = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
            acc = Self::merge_round(acc, self.v1);
            acc = Self::merge_round(acc, self.v2);
            acc = Self::merge_round(acc, self.v3);
            Self::merge_round(acc, self.v4)
        } else {
            self.seed.wrapping_add(Self::P5)
        };
        h = h.wrapping_add(self.total_len);
        let mut rem = &self.buf[..self.buf_len];
        while rem.len() >= 8 {
            let k1 = Self::round(0, le_u64(rem, 0));
            h = (h ^ k1).rotate_left(27).wrapping_mul(Self::P1).wrapping_add(Self::P4);
            rem = &rem[8..];
        }
        if rem.len() >= 4 {
            let k1 =
                (u32::from_le_bytes(rem[..4].try_into().unwrap()) as u64).wrapping_mul(Self::P1);
            h = (h ^ k1).rotate_left(23).wrapping_mul(Self::P2).wrapping_add(Self::P3);
            rem = &rem[4..];
        }
        for &b in rem {
            let k1 = (b as u64).wrapping_mul(Self::P5);
            h = (h ^ k1).rotate_left(11).wrapping_mul(Self::P1);
        }
        h ^= h >> 33;
        h = h.wrapping_mul(Self::P2);
        h ^= h >> 29;
        h = h.wrapping_mul(Self::P3);
        h ^ (h >> 32)
    }
}

/// Computes `(xxh64_digest, byte_len)` over a file using a 64 KiB stack buffer (`0` heap bytes).
pub fn xxh64_file(path: &Path, seed: u64) -> std::io::Result<(u64, u64)> {
    let mut f = crate::sys::open_nonblocking_ro(path)?;
    let mut st = Xxh64Stream::new(seed);
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        st.update(&buf[..n]);
        total += n as u64;
    }
    Ok((st.finish(), total))
}

#[inline(always)]
fn fold_mul128(a: u64, b: u64) -> u64 {
    let p = (a as u128).wrapping_mul(b as u128);
    (p as u64) ^ ((p >> 64) as u64)
}

#[inline(always)]
fn tail_u64(rem: &[u8]) -> u64 {
    let mut tail = [0u8; 8];
    tail[..rem.len()].copy_from_slice(rem);
    u64::from_le_bytes(tail)
}

#[inline(always)]
fn nh_acc(s: u64, rot: u32, w0: u64, k_lo: u64, w1: u64, k_hi: u64) -> u64 {
    s.rotate_left(rot).wrapping_add(fold_mul128(w0.wrapping_add(s ^ k_lo), w1.wrapping_add(k_hi)))
}

/// SipHash-2-4 MAC over arbitrary bytes with 256-bit secret folded into `(k0, k1)`.
pub fn siphash24_keyed(secret: &[u8; 32], data: &[u8]) -> u64 {
    let k0 = le_u64(secret, 0) ^ le_u64(secret, 16).rotate_left(17);
    let k1 = le_u64(secret, 8) ^ le_u64(secret, 24).rotate_left(31);
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;

    macro_rules! sipround {
        ($n:literal) => {
            for _ in 0..$n {
                v0 = v0.wrapping_add(v1);
                v1 = v1.rotate_left(13) ^ v0;
                v0 = v0.rotate_left(32);
                v2 = v2.wrapping_add(v3);
                v3 = v3.rotate_left(16) ^ v2;
                v0 = v0.wrapping_add(v3);
                v3 = v3.rotate_left(21) ^ v0;
                v2 = v2.wrapping_add(v1);
                v1 = v1.rotate_left(17) ^ v2;
                v2 = v2.rotate_left(32);
            }
        };
    }

    let (chunks, rem) = data.as_chunks::<8>();
    for ch in chunks {
        let m = u64::from_le_bytes(*ch);
        v3 ^= m;
        sipround!(2);
        v0 ^= m;
    }
    let last = rem
        .iter()
        .enumerate()
        .fold(((data.len() & 0xff) as u64) << 56, |acc, (i, &b)| acc | ((b as u64) << (i * 8)));
    v3 ^= last;
    sipround!(2);
    v0 ^= last;
    v2 ^= 0xff;
    sipround!(4);
    v0 ^ v1 ^ v2 ^ v3
}

/// 8-lane superscalar NH-SipHash-2-4 MAC (~40+ GiB/s) for lease & Attic sidecars.
pub fn keyed_fast_hash64(secret: &[u8; 32], bytes: &[u8]) -> u64 {
    let k0 = le_u64(secret, 0) ^ 0xa076_1d64_78bd_642f;
    let k1 = le_u64(secret, 8) ^ 0xe703_7ed1_a0b4_28db;
    let k2 = le_u64(secret, 16) ^ 0x8ebc_6af0_9c88_c6e3;
    let k3 = le_u64(secret, 24) ^ 0x5899_65cc_7537_4cc3;
    let k4 = k0.rotate_left(29).wrapping_add(0x1d8e_4e27_c47d_124f);
    let k5 = k1.rotate_left(31).wrapping_add(0x9e37_79b9_7f4a_7c15);
    let k6 = k2.rotate_left(37).wrapping_add(0xbf58_476d_1ce4_e5b9);
    let k7 = k3.rotate_left(43).wrapping_add(0x94d0_49bb_1331_11eb);

    let mut s0 = k0 ^ (bytes.len() as u64);
    let (mut s1, mut s2, mut s3) = (k1.rotate_left(17), k2.rotate_left(33), k3.rotate_left(49));

    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        s0 = nh_acc(s0, 29, le_u64(b, 0), k0, le_u64(b, 8), k4);
        s1 = nh_acc(s1, 31, le_u64(b, 16), k1, le_u64(b, 24), k5);
        s2 = nh_acc(s2, 37, le_u64(b, 32), k2, le_u64(b, 40), k6);
        s3 = nh_acc(s3, 43, le_u64(b, 48), k3, le_u64(b, 56), k7);
    }
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*ch);
        s0 = s0
            .rotate_left(23)
            .wrapping_add(fold_mul128(w.wrapping_add(s0 ^ k0), [k4, k5, k6, k7][i & 3]));
    }
    if !rem.is_empty() {
        s1 = s1.rotate_left(19).wrapping_add(fold_mul128(
            tail_u64(rem).wrapping_add(s1 ^ k1),
            k7 ^ ((rem.len() as u64) << 56),
        ));
    }
    let mut out = [0u8; 40];
    for (i, v) in [s0, s1, s2, s3, bytes.len() as u64].into_iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    siphash24_keyed(secret, &out)
}

/// 128-bit keyed MAC tag (`(lo64, hi64)`) over a length-prefixed domain-separated payload.
pub fn keyed_mac128(secret: &[u8; 32], domain: &[u8], payload: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(8 + domain.len() + payload.len());
    buf.extend_from_slice(&(domain.len() as u64).to_le_bytes());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(payload);

    let lo = keyed_fast_hash64(secret, &buf);

    // Derive an independent 256-bit subkey for the upper 64-bit NH-SipHash lane so both halves
    // carry full keyed PRF security over `buf` (no unkeyed `xxh64` shortcut).
    const SUBKEY_MASK: [u64; 4] = [
        0x9e37_79b9_7f4a_7c15,
        0xd1b5_4a32_d192_ed03,
        0x94d0_49bb_1331_11eb,
        0xbf58_476d_1ce4_e5b9,
    ];
    let mut secret_hi = [0u8; 32];
    for (i, &c) in SUBKEY_MASK.iter().enumerate() {
        let w = le_u64(secret, i * 8).rotate_left(17) ^ c;
        secret_hi[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let hi = keyed_fast_hash64(&secret_hi, &buf);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

pub fn constant_time_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

static SECRET_CACHE: Mutex<Option<(PathBuf, [u8; 32])>> = Mutex::new(None);

fn fill_os_csprng(fresh: &mut [u8; 32]) -> bool {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .open("/dev/urandom")
            .is_ok_and(|mut u| u.read_exact(fresh).is_ok() && *fresh != [0u8; 32])
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
        }
        let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), fresh.as_mut_ptr(), 32, 2) };
        st == 0 && *fresh != [0u8; 32]
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fresh;
        false
    }
}

/// Loads or atomically initializes `<v1_dir>/ztree.key` (`0600`, 32 bytes from OS CSPRNG).
pub fn load_or_init_secret(v1_dir: &Path) -> Option<[u8; 32]> {
    enum KeyState {
        Valid([u8; 32]),
        Missing,
        Invalid,
        Transient,
    }
    if let Ok(g) = SECRET_CACHE.lock()
        && let Some((ref d, k)) = *g
        && d == v1_dir
    {
        return Some(k);
    }
    let key_path = v1_dir.join("ztree.key");
    let read_existing = |kp: &Path| -> KeyState {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = match opts.open(kp) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return KeyState::Missing,
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return KeyState::Invalid,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return KeyState::Invalid,
            Err(_) => return KeyState::Transient,
        };
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let Ok(m) = f.metadata() else { return KeyState::Transient };
            if !m.is_file() || m.len() != 32 || m.uid() != crate::sys::euid() {
                return KeyState::Invalid;
            }
            if (m.permissions().mode() & 0o077) != 0 {
                // Tighten loose permissions in place on the verified open FD rather than rotating
                // `ztree.key` and invalidating existing leases and Attic snapshots!
                if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
                    return KeyState::Invalid;
                }
            }
        }
        #[cfg(not(unix))]
        if !f.metadata().is_ok_and(|m| m.is_file() && m.len() == 32) {
            return KeyState::Invalid;
        }
        let mut k = [0u8; 32];
        match f.read_exact(&mut k) {
            Ok(()) if k != [0u8; 32] => KeyState::Valid(k),
            Ok(()) => KeyState::Invalid,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => KeyState::Invalid,
            Err(_) => KeyState::Transient,
        }
    };
    let valid_opt = |s| if let KeyState::Valid(v) = s { Some(v) } else { None };
    let k = match read_existing(&key_path) {
        KeyState::Valid(existing) => existing,
        // Fail closed without overwriting an existing corrupt/unreadable `ztree.key` so saved
        // Attic snapshots and leases are never orphaned by silent key replacement!
        KeyState::Transient | KeyState::Invalid => return None,
        KeyState::Missing => {
            if has_existing_signed_records_or_unreadable(v1_dir) {
                return None;
            }
            create_private_dir_all(v1_dir).ok()?;
            let lock_file = open_private_rw(&v1_dir.join("ztree.key.lock"), false).ok()?;
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                match crate::sys::try_lock_file_exclusive_portable(&lock_file) {
                    Ok(true) => break,
                    Ok(false) => {
                        if Instant::now() >= dl {
                            return valid_opt(read_existing(&key_path));
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return valid_opt(read_existing(&key_path)),
                }
            }
            let rechecked = match read_existing(&key_path) {
                KeyState::Valid(v) => Some(v),
                KeyState::Transient | KeyState::Invalid => return None,
                KeyState::Missing => {
                    if has_existing_signed_records_or_unreadable(v1_dir) {
                        return None;
                    }
                    let mut fresh = [0u8; 32];
                    if !fill_os_csprng(&mut fresh) {
                        return None;
                    }
                    let (mut f, tmp) = open_private_temp(&key_path, "key").ok()?;
                    if f.write_all(&fresh).is_err() || f.sync_data().is_err() {
                        drop(f);
                        let _ = fs::remove_file(&tmp);
                        return None;
                    }
                    drop(f);
                    if let Err(e) = fs::hard_link(&tmp, &key_path)
                        && e.kind() != ErrorKind::AlreadyExists
                        && !key_path.exists()
                    {
                        let _ = atomic_replace_file(&tmp, &key_path);
                    }
                    let _ = fs::remove_file(&tmp);
                    valid_opt(read_existing(&key_path))
                }
            };
            drop(lock_file);
            rechecked?
        }
    };
    if let Ok(mut g) = SECRET_CACHE.lock() {
        *g = Some((v1_dir.to_path_buf(), k));
    }
    Some(k)
}

/// Refuses automatic fresh-key generation when `ztree.key` is missing *after* signed `.lease`
/// files or completed `attic/` snapshots (`meta.bin` / `meta.sig`) already exist on disk (or when
/// those directories are transiently unreadable), preventing silent key rotation from orphaning
/// saved Attic snapshots or active leases.
fn has_existing_signed_records_or_unreadable(v1_dir: &Path) -> bool {
    match fs::read_dir(v1_dir.join("leases")) {
        Ok(mut rd) => {
            if rd.any(|e| {
                e.ok().is_some_and(|ent| {
                    ent.path().extension().and_then(|s| s.to_str()) == Some("lease")
                })
            }) {
                return true;
            }
        }
        Err(e) if e.kind() != ErrorKind::NotFound => return true,
        Err(_) => {}
    }
    let attic_opt = v1_dir.parent().map(|p| p.join("attic")).or_else(crate::sys::attic_dir);
    if let Some(aroot) = attic_opt {
        match fs::read_dir(&aroot) {
            Ok(mut rd) => {
                if rd.any(|e| {
                    e.ok().is_some_and(|ent| {
                        let p = ent.path();
                        p.join("meta.sig").symlink_metadata().is_ok()
                            || p.join("meta.bin").symlink_metadata().is_ok()
                    })
                }) {
                    return true;
                }
            }
            Err(e) if e.kind() != ErrorKind::NotFound => return true,
            Err(_) => {}
        }
    }
    false
}
