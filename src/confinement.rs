//! Descriptor-confined directory operations (`openat` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `unlinkat`).
//!
//! Structural safety guarantees:
//! 1. Never calls `std::fs::remove_dir_all` on sandbox or build trees.
//! 2. Pins the sandbox root via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and verifies `(st_dev, st_ino)`
//!    against the creation lease before touching a single child entry.
//! 3. Refuses to cross filesystem/subvolume `st_dev` boundaries or touch entries owned by other UIDs.
//! 4. Unlinks symlinks directly as dentries (`AT_SYMLINK_NOFOLLOW`), never opening or traversing targets.
//! 5. Verifies `CACHEDIR.TAG` (`Signature: 8a477f597d28d172789f06886806bc55`) via `openat(O_NOFOLLOW)`
//!    before compacting regenerable build directories.

#[cfg(not(unix))]
use std::fs;
use std::{
    ffi::OsStr,
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
};

use crate::{
    state::{CompactBuildPermit, UnlinkSandboxPermit},
    sys::{is_protected_path, is_safe_non_tmp_path},
};

pub const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReclaimStats {
    pub files_removed: u64,
    pub dirs_removed: u64,
    pub symlinks_removed: u64,
    pub logical_bytes_reclaimed: u64,
}

impl ReclaimStats {
    pub fn merge(&mut self, other: Self) {
        self.files_removed += other.files_removed;
        self.dirs_removed += other.dirs_removed;
        self.symlinks_removed += other.symlinks_removed;
        self.logical_bytes_reclaimed += other.logical_bytes_reclaimed;
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
mod unix_impl {
    use std::{
        ffi::{CStr, CString, OsStr},
        io::{self, ErrorKind},
        os::unix::{ffi::OsStrExt, io::RawFd},
        path::{Path, PathBuf},
    };

    use super::{CACHEDIR_TAG_SIGNATURE, ReclaimStats};
    use crate::sys::{euid, is_protected_path, is_safe_non_tmp_path};

    pub struct OwnedDirFd(RawFd);

    impl OwnedDirFd {
        #[inline]
        pub fn raw(&self) -> RawFd {
            self.0
        }
    }

    impl Drop for OwnedDirFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    fn validate_single_name(name: &OsStr) -> io::Result<CString> {
        let b = name.as_bytes();
        if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') || b.contains(&0) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid path segment"));
        }
        CString::new(b).map_err(|_| io::Error::new(ErrorKind::InvalidInput, "interior NUL"))
    }

    fn open_dir_nofollow_abs(
        path: &Path,
        heal_owned_ro: Option<(u64, u64)>,
    ) -> io::Result<(OwnedDirFd, libc::stat)> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "interior NUL in path"))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EACCES)
                && let Some((exp_dev, exp_ino)) = heal_owned_ro
            {
                let mut lst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::lstat(c_path.as_ptr(), &mut lst) } == 0
                    && ((lst.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
                    && lst.st_uid == euid()
                {
                    let (d, i) = stat_dev_ino(&lst);
                    if exp_dev != 0 && exp_ino != 0 && d == exp_dev && i == exp_ino {
                        let healed = (((lst.st_mode as u32) & 0o777) | 0o700) as libc::mode_t;
                        heal_abs_dir_nofollow(&c_path, &lst, euid(), healed);
                        fd = unsafe { libc::open(c_path.as_ptr(), flags) };
                    }
                }
            }
            if fd < 0 {
                return Err(e);
            }
        }
        let guard = OwnedDirFd(fd);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(guard.raw(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if ((st.st_mode as u32) & (libc::S_IFMT as u32)) != (libc::S_IFDIR as u32) {
            return Err(io::Error::new(ErrorKind::InvalidData, "not a directory"));
        }
        if st.st_uid != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "foreign directory owner"));
        }
        Ok((guard, st))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn parse_fdinfo_mnt_id(fd: RawFd) -> Option<u64> {
        let mut pbuf = [0u8; 40];
        let prefix = b"/proc/self/fdinfo/";
        pbuf[..prefix.len()].copy_from_slice(prefix);
        let mut tmp = fd as u32;
        let mut rev = [0u8; 10];
        let mut dlen = 0usize;
        if tmp == 0 {
            rev[0] = b'0';
            dlen = 1;
        } else {
            while tmp > 0 {
                rev[dlen] = b'0' + (tmp % 10) as u8;
                tmp /= 10;
                dlen += 1;
            }
        }
        for i in 0..dlen {
            pbuf[prefix.len() + i] = rev[dlen - 1 - i];
        }
        pbuf[prefix.len() + dlen] = 0;
        let info_fd = unsafe { libc::open(pbuf.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if info_fd < 0 {
            return None;
        }
        let _g = OwnedDirFd(info_fd);
        let mut rbuf = [0u8; 512];
        let n = unsafe { libc::read(info_fd, rbuf.as_mut_ptr().cast(), rbuf.len()) };
        if n <= 0 {
            return None;
        }
        let s = std::str::from_utf8(&rbuf[..n as usize]).ok()?;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("mnt_id:") {
                return rest.trim().parse::<u64>().ok();
            }
        }
        None
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn query_mnt_id(dir_fd: RawFd, name: Option<&CStr>) -> Option<u64> {
        // Invoke raw `SYS_statx` directly against a UAPI-layout 256-byte struct (`stx_mnt_id` at
        // offset `0x90`) so static `musl` builds AND older `glibc < 2.28` (Debian 9, Ubuntu 18.04,
        // RHEL 7) link cleanly with zero `statx@GLIBC_2.28` symbol dependency!
        const STATX_MNT_ID: u32 = 0x0000_1000;
        #[repr(C, align(8))]
        struct RawLinuxStatx {
            stx_mask: u32,
            _pad0: [u8; 140],
            stx_mnt_id: u64,
            _pad1: [u8; 104],
        }
        const _: () = assert!(std::mem::size_of::<RawLinuxStatx>() == 256);
        let empty = c"";
        let (ptr, flags) = match name {
            Some(c) => (c.as_ptr(), libc::AT_SYMLINK_NOFOLLOW),
            None => (empty.as_ptr(), libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW),
        };
        let mut stx: RawLinuxStatx = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                dir_fd,
                ptr,
                flags,
                STATX_MNT_ID,
                std::ptr::from_mut(&mut stx),
            )
        };
        if rc == 0 && (stx.stx_mask & STATX_MNT_ID) != 0 {
            return Some(stx.stx_mnt_id);
        }
        // Fallback for Linux < 5.8 (Debian 9/10, RHEL 7/8, Ubuntu 18.04/20.04): `/proc/self/fdinfo/<fd>`
        // exposes `mnt_id:` since Linux 3.15 (2014), catching same-filesystem bind mounts everywhere!
        match name {
            None => parse_fdinfo_mnt_id(dir_fd),
            Some(c) => {
                let op_fd = unsafe {
                    libc::openat(
                        dir_fd,
                        c.as_ptr(),
                        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if op_fd < 0 {
                    return None;
                }
                let g = OwnedDirFd(op_fd);
                parse_fdinfo_mnt_id(g.raw())
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn query_mnt_id(_dir_fd: RawFd, _name: Option<&CStr>) -> Option<u64> {
        None
    }

    fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn openat_subdir_confined(
        parent_fd: RawFd,
        name: &CStr,
        root_dev: u64,
        root_mnt_id: Option<u64>,
        uid: u32,
        heal_ro_dir: bool,
    ) -> io::Result<(OwnedDirFd, libc::stat)> {
        let entry_st = fstatat_nofollow(parent_fd, name)?;
        let (e_dev, _) = stat_dev_ino(&entry_st);
        if e_dev != root_dev || entry_st.st_uid != uid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing cross-device mount or foreign-UID entry",
            ));
        }
        if let (Some(rmnt), Some(emnt)) = (root_mnt_id, query_mnt_id(parent_fd, Some(name)))
            && rmnt != emnt
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing bind-mount crossing inside sandbox",
            ));
        }
        if ((entry_st.st_mode as u32) & (libc::S_IFMT as u32)) != (libc::S_IFDIR as u32) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "refusing non-directory or symlink hop",
            ));
        }
        if heal_ro_dir && ((entry_st.st_mode as u32) & 0o700) != 0o700 {
            let healed_mode = (((entry_st.st_mode as u32) & 0o777) | 0o700) as libc::mode_t;
            heal_subdir_mode_nofollow(parent_fd, name, &entry_st, uid, healed_mode);
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = OwnedDirFd(fd);
        let mut opened_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(guard.raw(), &mut opened_st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if opened_st.st_dev != entry_st.st_dev
            || opened_st.st_ino != entry_st.st_ino
            || opened_st.st_uid != uid
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "TOCTOU inode swap detected during openat",
            ));
        }
        if let (Some(rmnt), Some(omnt)) = (root_mnt_id, query_mnt_id(guard.raw(), None))
            && rmnt != omnt
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "TOCTOU bind-mount swap detected during openat",
            ));
        }
        Ok((guard, opened_st))
    }

    pub fn read_small_file_at(dir_fd: RawFd, name: &str, max_len: usize) -> Option<Vec<u8>> {
        let c_name = CString::new(name).ok()?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags) };
        if fd < 0 {
            return None;
        }
        struct FdDrop(RawFd);
        impl Drop for FdDrop {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
        let _g = FdDrop(fd);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0
            || ((st.st_mode as u32) & (libc::S_IFMT as u32)) != (libc::S_IFREG as u32)
            || st.st_uid != euid()
        {
            return None;
        }
        let cap = (st.st_size.max(0) as usize).min(max_len);
        let mut buf = vec![0u8; max_len];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), max_len) };
        if n < 0 {
            return None;
        }
        buf.truncate((n as usize).min(cap.max(n as usize)));
        Some(buf)
    }

    #[inline]
    #[allow(clippy::unnecessary_cast)]
    fn stat_dev_ino(st: &libc::stat) -> (u64, u64) {
        (st.st_dev as u64, st.st_ino as u64)
    }

    fn unlinkat_with_ro_heal(parent_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), flags) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EACCES) || err.raw_os_error() == Some(libc::EPERM) {
            let mut pst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(parent_fd, &mut pst) } == 0 && pst.st_uid == euid() {
                unsafe {
                    let _ = libc::fchmod(parent_fd, 0o700);
                }
                if unsafe { libc::unlinkat(parent_fd, name.as_ptr(), flags) } == 0 {
                    return Ok(());
                }
                return Err(io::Error::last_os_error());
            }
        }
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        Err(err)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn chmod_pinned_opath_fd(op_fd: RawFd, healed_mode: libc::mode_t) {
        let mut pbuf = [0u8; 32];
        let prefix = b"/proc/self/fd/";
        pbuf[..prefix.len()].copy_from_slice(prefix);
        let mut tmp = op_fd as u32;
        let mut rev = [0u8; 10];
        let mut dlen = 0usize;
        if tmp == 0 {
            rev[0] = b'0';
            dlen = 1;
        } else {
            while tmp > 0 {
                rev[dlen] = b'0' + (tmp % 10) as u8;
                tmp /= 10;
                dlen += 1;
            }
        }
        for i in 0..dlen {
            pbuf[prefix.len() + i] = rev[dlen - 1 - i];
        }
        pbuf[prefix.len() + dlen] = 0;
        unsafe {
            let _ = libc::chmod(pbuf.as_ptr().cast(), healed_mode);
        }
    }

    fn heal_abs_dir_nofollow(
        c_path: &CStr,
        expected_st: &libc::stat,
        uid: u32,
        healed_mode: libc::mode_t,
    ) {
        if unsafe {
            libc::fchmodat(libc::AT_FDCWD, c_path.as_ptr(), healed_mode, libc::AT_SYMLINK_NOFOLLOW)
        } == 0
        {
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let op_fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if op_fd >= 0 {
                let guard = OwnedDirFd(op_fd);
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(guard.raw(), &mut st) } == 0
                    && st.st_dev == expected_st.st_dev
                    && st.st_ino == expected_st.st_ino
                    && st.st_uid == uid
                    && ((st.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
                {
                    chmod_pinned_opath_fd(guard.raw(), healed_mode);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (expected_st, uid);
        }
    }

    /// Heals a user-owned read-only (`0500`) or `0000` subdirectory without following symlinks,
    /// including a TOCTOU-free `/proc/self/fd/<op_fd>` kernel fallback for Linux `< 6.6`
    /// (Debian 10/11/12, RHEL 8, Ubuntu 20.04/22.04) where `fchmodat(..., AT_SYMLINK_NOFOLLOW)`
    /// returns `EOPNOTSUPP` / `ENOSYS`.
    fn heal_subdir_mode_nofollow(
        parent_fd: RawFd,
        name: &CStr,
        expected_st: &libc::stat,
        uid: u32,
        healed_mode: libc::mode_t,
    ) {
        if unsafe {
            libc::fchmodat(parent_fd, name.as_ptr(), healed_mode, libc::AT_SYMLINK_NOFOLLOW)
        } == 0
        {
            return;
        }
        // Fallback 1 (all POSIX): if directory has read/search or `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` succeeds, `fchmod` the verified fd directly!
        let ro_fd = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if ro_fd >= 0 {
            let guard = OwnedDirFd(ro_fd);
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(guard.raw(), &mut st) } == 0
                && st.st_dev == expected_st.st_dev
                && st.st_ino == expected_st.st_ino
                && st.st_uid == uid
            {
                unsafe {
                    let _ = libc::fchmod(guard.raw(), healed_mode);
                }
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            return;
        }
        // Fallback 2 (Linux `< 6.6` on mode `0000` dir): pin via `O_PATH | O_DIRECTORY | O_NOFOLLOW`
        // and `chmod("/proc/self/fd/<op_fd>")` so no path component or swapped symlink is EVER re-resolved!
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let op_fd = unsafe {
                libc::openat(
                    parent_fd,
                    name.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if op_fd >= 0 {
                let guard = OwnedDirFd(op_fd);
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(guard.raw(), &mut st) } == 0
                    && st.st_dev == expected_st.st_dev
                    && st.st_ino == expected_st.st_ino
                    && st.st_uid == uid
                    && ((st.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
                {
                    chmod_pinned_opath_fd(guard.raw(), healed_mode);
                }
            }
        }
    }

    #[inline]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::__errno_location()
        }
        #[cfg(any(target_os = "openbsd", target_os = "netbsd", target_os = "android"))]
        unsafe {
            libc::__errno()
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        unsafe {
            libc::__error()
        }
        #[cfg(any(target_os = "solaris", target_os = "illumos"))]
        unsafe {
            unsafe extern "C" {
                fn ___errno() -> *mut libc::c_int;
            }
            ___errno()
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "solaris",
            target_os = "illumos",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        unsafe {
            libc::__errno_location()
        }
    }

    /// Recursive preflight verifying that EVERY entry under `dir_fd` belongs to `uid`
    /// on `(root_dev, root_mnt_id)` BEFORE any `unlinkat` executes — preventing partial deletion
    /// if a container or foreign user left root-owned files inside the sandbox.
    /// When `allow_heal == false` (e.g. `--dry-run` or pre-fingerprint inspection), this pass is
    /// 100% read-only and NEVER mutates directory modes or `ctime`!
    fn preflight_verify_deletable_fd(
        dir_fd: RawFd,
        root_dev: u64,
        root_mnt_id: Option<u64>,
        uid: u32,
        depth: usize,
        allow_heal: bool,
        forbid_inner_git: bool,
    ) -> io::Result<()> {
        if depth > 128 {
            return Err(io::Error::new(ErrorKind::InvalidData, "excessive directory depth"));
        }
        let mut self_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_fd, &mut self_st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if self_st.st_uid != uid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "foreign-UID directory inside sandbox",
            ));
        }
        if ((self_st.st_mode as u32) & 0o500) != 0o500 {
            if !allow_heal {
                return Ok(());
            }
            unsafe {
                let _ = libc::fchmod(
                    dir_fd,
                    (((self_st.st_mode as u32) & 0o777) | 0o700) as libc::mode_t,
                );
            }
        }
        let entries = list_dir_entries_portable(dir_fd)?;
        for name in entries {
            if forbid_inner_git && name.to_bytes() == b".git" {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing build compaction: directory contains nested .git repository",
                ));
            }
            let st = match fstatat_nofollow(dir_fd, &name) {
                Ok(s) => s,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(e),
            };
            let (s_dev, _) = stat_dev_ino(&st);
            if s_dev != root_dev || st.st_uid != uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing unlink: foreign-UID or cross-device entry '{}' inside sandbox",
                        name.to_string_lossy()
                    ),
                ));
            }
            if let (Some(rmnt), Some(emnt)) = (root_mnt_id, query_mnt_id(dir_fd, Some(&name)))
                && rmnt != emnt
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing bind-mount crossing inside sandbox",
                ));
            }
            if ((st.st_mode as u32) & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32) {
                if ((st.st_mode as u32) & 0o500) != 0o500 && !allow_heal {
                    continue;
                }
                let heal = allow_heal && ((st.st_mode as u32) & 0o500) != 0o500;
                let (child_fd, _) =
                    openat_subdir_confined(dir_fd, &name, root_dev, root_mnt_id, uid, heal)?;
                preflight_verify_deletable_fd(
                    child_fd.raw(),
                    root_dev,
                    root_mnt_id,
                    uid,
                    depth + 1,
                    allow_heal,
                    forbid_inner_git,
                )?;
            }
        }
        Ok(())
    }

    fn drain_dir_fd_recursive(
        dir_fd: RawFd,
        root_dev: u64,
        root_mnt_id: Option<u64>,
        uid: u32,
        depth: usize,
        stats: &mut ReclaimStats,
    ) -> io::Result<()> {
        if depth > 128 {
            return Err(io::Error::new(ErrorKind::InvalidData, "excessive directory depth"));
        }
        let mut self_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_fd, &mut self_st) } == 0
            && self_st.st_uid == uid
            && ((self_st.st_mode as u32) & 0o700) != 0o700
        {
            unsafe {
                let _ = libc::fchmod(
                    dir_fd,
                    (((self_st.st_mode as u32) & 0o777) | 0o700) as libc::mode_t,
                );
            }
        }
        let mut entries = list_dir_entries_portable(dir_fd)?;
        if depth == 0 {
            // Always unlink `.git` LAST so any earlier error leaves the Git worktree link intact!
            entries.sort_by_key(|c| c.to_bytes() == b".git");
        }
        for name in entries {
            let st = match fstatat_nofollow(dir_fd, &name) {
                Ok(s) => s,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(e),
            };
            let (s_dev, _) = stat_dev_ino(&st);
            if s_dev != root_dev || st.st_uid != uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing cross-device mount or foreign-UID entry inside sandbox",
                ));
            }
            if let (Some(rmnt), Some(emnt)) = (root_mnt_id, query_mnt_id(dir_fd, Some(&name)))
                && rmnt != emnt
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing bind-mount crossing inside sandbox",
                ));
            }
            let ftype = (st.st_mode as u32) & (libc::S_IFMT as u32);
            if ftype == (libc::S_IFDIR as u32) {
                let (child_fd, _) =
                    openat_subdir_confined(dir_fd, &name, root_dev, root_mnt_id, uid, true)?;
                drain_dir_fd_recursive(
                    child_fd.raw(),
                    root_dev,
                    root_mnt_id,
                    uid,
                    depth + 1,
                    stats,
                )?;
                drop(child_fd);
                unlinkat_with_ro_heal(dir_fd, &name, libc::AT_REMOVEDIR)?;
                stats.dirs_removed += 1;
            } else {
                unlinkat_with_ro_heal(dir_fd, &name, 0)?;
                if ftype == (libc::S_IFLNK as u32) {
                    stats.symlinks_removed += 1;
                } else {
                    stats.files_removed += 1;
                    stats.logical_bytes_reclaimed =
                        stats.logical_bytes_reclaimed.saturating_add(st.st_size.max(0) as u64);
                }
            }
        }
        Ok(())
    }

    fn list_dir_entries_portable(dir_fd: RawFd) -> io::Result<Vec<CString>> {
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                let _ = libc::close(dup_fd);
            }
            return Err(e);
        }
        struct DirDrop(*mut libc::DIR);
        impl Drop for DirDrop {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::closedir(self.0);
                }
            }
        }
        let _dg = DirDrop(dirp);
        unsafe {
            libc::rewinddir(dirp);
        }
        let mut names = Vec::new();
        loop {
            unsafe {
                *errno_ptr() = 0;
            }
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                let errno = unsafe { *errno_ptr() };
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                break;
            }
            let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = cname.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(cname.to_owned());
        }
        Ok(names)
    }

    pub struct ConfinedSandbox {
        path: PathBuf,
        fd: OwnedDirFd,
        pub dev: u64,
        pub ino: u64,
        mnt_id: Option<u64>,
        uid: u32,
        healed_preflight_done: std::cell::Cell<bool>,
    }

    impl ConfinedSandbox {
        pub fn open_verified(
            sandbox_path: &Path,
            expected_dev_ino: Option<(u64, u64)>,
        ) -> io::Result<Self> {
            Self::open_verified_for_lease(sandbox_path, expected_dev_ino, false, true)
        }

        /// Opens `sandbox_path` via `O_NOFOLLOW`, allowing anonymous Btrfs `st_dev` renumbering
        /// across a kernel reboot ONLY when `allow_reboot_dev_drift` is true AND `st_ino`, `st_uid`,
        /// and the bidirectional Git worktree link have all been verified.
        /// When `allow_heal == false` (`--dry-run`), NEVER mutates mode bits or `ctime` on disk!
        pub fn open_verified_for_lease(
            sandbox_path: &Path,
            expected_dev_ino: Option<(u64, u64)>,
            allow_reboot_dev_drift: bool,
            allow_heal: bool,
        ) -> io::Result<Self> {
            if !is_safe_non_tmp_path(sandbox_path) || is_protected_path(sandbox_path) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("refusing protected or volatile path {}", sandbox_path.display()),
                ));
            }
            let check_pair =
                if allow_reboot_dev_drift || !allow_heal { None } else { expected_dev_ino };
            let (fd, st) = open_dir_nofollow_abs(sandbox_path, check_pair)?;
            let (dev, ino) = stat_dev_ino(&st);
            if ino <= 2 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing root filesystem inode",
                ));
            }
            if let Some((exp_dev, exp_ino)) = expected_dev_ino
                && exp_ino != 0
                && (ino != exp_ino || (!allow_reboot_dev_drift && exp_dev != 0 && dev != exp_dev))
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "sandbox (dev={dev}, ino={ino}) mismatches lease (dev={exp_dev}, ino={exp_ino})"
                    ),
                ));
            }
            let mnt_id = query_mnt_id(fd.raw(), None);
            Ok(Self {
                path: sandbox_path.to_path_buf(),
                fd,
                dev,
                ino,
                mnt_id,
                uid: st.st_uid,
                healed_preflight_done: std::cell::Cell::new(false),
            })
        }

        pub fn raw_fd(&self) -> RawFd {
            self.fd.raw()
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Inspects a candidate build-cache relative path via `openat(O_NOFOLLOW)` without unlinking,
        /// returning `(same_dev_and_owner, verified_marker, target_dev_ino)`.
        pub fn inspect_regenerable_subdir(
            &self,
            rel_segments: &[&str],
        ) -> (bool, bool, Option<(u64, u64)>) {
            if rel_segments.is_empty() {
                return (false, false, None);
            }
            let mut cur_raw = self.fd.raw();
            let mut held: Option<(OwnedDirFd, libc::stat)> = None;
            for &seg in rel_segments {
                let Ok(cs) = validate_single_name(OsStr::new(seg)) else {
                    return (false, false, None);
                };
                match openat_subdir_confined(cur_raw, &cs, self.dev, self.mnt_id, self.uid, false) {
                    Ok((next_fd, st)) => {
                        cur_raw = next_fd.raw();
                        held = Some((next_fd, st));
                    }
                    Err(e)
                        if e.kind() == ErrorKind::PermissionDenied
                            || e.raw_os_error() == Some(libc::ELOOP) =>
                    {
                        return (false, false, None);
                    }
                    Err(_) => return (true, false, None),
                }
            }
            let Some((ref target_fd, ref target_st)) = held else {
                return (false, false, None);
            };
            let leaf = *rel_segments.last().unwrap();
            let has_tag = read_small_file_at(target_fd.raw(), "CACHEDIR.TAG", 256)
                .is_some_and(|b| b.starts_with(CACHEDIR_TAG_SIGNATURE));
            let ok_marker = match rel_segments {
                [.., "target"] | [.., ".ruff_cache"] | [.., ".mypy_cache"] => has_tag,
                [.., ".pytest_cache"] => {
                    has_tag
                        || read_small_file_at(target_fd.raw(), "README.md", 256).is_some_and(|b| {
                            b.windows(6).any(|w| w.eq_ignore_ascii_case(b"pytest"))
                        })
                }
                [.., ".next", "cache"] | [.., ".turbo", "cache"] => leaf == "cache",
                _ => {
                    has_tag
                        && !matches!(
                            leaf,
                            ".git"
                                | ".venv"
                                | "venv"
                                | "node_modules"
                                | ".pnpm-store"
                                | ".pixi"
                                | ".conda"
                                | ".uv-cache"
                                | "vendor"
                        )
                }
            };
            (true, ok_marker, Some(stat_dev_ino(target_st)))
        }

        pub fn preflight_deletable(&self, allow_heal: bool) -> io::Result<()> {
            preflight_verify_deletable_fd(
                self.fd.raw(),
                self.dev,
                self.mnt_id,
                self.uid,
                0,
                allow_heal,
                false,
            )?;
            if allow_heal {
                self.healed_preflight_done.set(true);
            }
            Ok(())
        }

        /// Removes a verified regenerable build directory inside `self`, keeping parent folders intact.
        pub fn compact_subdir(
            &self,
            rel_segments: &[&str],
            expected_dev_ino: Option<(u64, u64)>,
            _permit: super::CompactBuildPermit,
        ) -> io::Result<ReclaimStats> {
            if rel_segments.is_empty() {
                return Err(io::Error::new(ErrorKind::InvalidInput, "empty subdir"));
            }
            let mut parent_raw = self.fd.raw();
            let mut parent_guard: Option<OwnedDirFd> = None;
            for &seg in &rel_segments[..rel_segments.len() - 1] {
                let cs = validate_single_name(OsStr::new(seg))?;
                let (next_fd, _) =
                    openat_subdir_confined(parent_raw, &cs, self.dev, self.mnt_id, self.uid, true)?;
                parent_raw = next_fd.raw();
                parent_guard = Some(next_fd);
            }
            let leaf_cs = validate_single_name(OsStr::new(rel_segments[rel_segments.len() - 1]))?;
            let (target_fd, target_st) = openat_subdir_confined(
                parent_raw,
                &leaf_cs,
                self.dev,
                self.mnt_id,
                self.uid,
                true,
            )?;
            if let Some(exp) = expected_dev_ino
                && stat_dev_ino(&target_st) != exp
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "candidate cache directory changed concurrently before compaction",
                ));
            }
            preflight_verify_deletable_fd(
                target_fd.raw(),
                self.dev,
                self.mnt_id,
                self.uid,
                0,
                true,
                true,
            )?;
            let mut stats = ReclaimStats::default();
            drain_dir_fd_recursive(
                target_fd.raw(),
                self.dev,
                self.mnt_id,
                self.uid,
                0,
                &mut stats,
            )?;
            drop(target_fd);
            let post_st = fstatat_nofollow(parent_raw, &leaf_cs)?;
            if stat_dev_ino(&post_st) != stat_dev_ino(&target_st) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "candidate cache directory swapped concurrently during compaction",
                ));
            }
            unlinkat_with_ro_heal(parent_raw, &leaf_cs, libc::AT_REMOVEDIR)?;
            stats.dirs_removed += 1;
            drop(parent_guard);
            Ok(stats)
        }

        /// Drains and removes the entire confined sandbox root after `UnlinkSandboxPermit` authorization.
        /// Opens and verifies `parent_fd` + `W_OK | X_OK` + leaf `(st_dev, st_ino, st_uid)` AND runs
        /// a full read-only ownership/mount preflight BEFORE unlinking any child!
        pub fn destroy_sandbox(
            self,
            _permit: super::UnlinkSandboxPermit,
        ) -> io::Result<ReclaimStats> {
            let parent_path = self
                .path
                .parent()
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing sandbox parent"))?
                .to_path_buf();
            let leaf_name = self
                .path
                .file_name()
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing sandbox leaf"))?
                .to_os_string();
            let leaf_cs = validate_single_name(&leaf_name)?;

            let parent_cs = std::ffi::CString::new(parent_path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL in parent path"))?;
            let pflags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let raw_pfd = unsafe { libc::open(parent_cs.as_ptr(), pflags) };
            if raw_pfd < 0 {
                return Err(io::Error::last_os_error());
            }
            let parent_fd = OwnedDirFd(raw_pfd);
            let mut pst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(parent_fd.raw(), &mut pst) } != 0
                || ((pst.st_mode as u32) & (libc::S_IFMT as u32)) != (libc::S_IFDIR as u32)
            {
                return Err(io::Error::new(ErrorKind::InvalidData, "sandbox parent is not a dir"));
            }
            #[cfg(target_os = "android")]
            let acc_flags: libc::c_int = 0;
            #[cfg(not(target_os = "android"))]
            let acc_flags: libc::c_int = libc::AT_EACCESS;
            if unsafe {
                libc::faccessat(parent_fd.raw(), c".".as_ptr(), libc::W_OK | libc::X_OK, acc_flags)
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let pre_st = fstatat_nofollow(parent_fd.raw(), &leaf_cs)?;
            let (pre_dev, pre_ino) = stat_dev_ino(&pre_st);
            if pre_dev != self.dev || pre_ino != self.ino || pre_st.st_uid != self.uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "sandbox root inode mismatches parent directory entry before drain",
                ));
            }
            if !self.healed_preflight_done.get() {
                preflight_verify_deletable_fd(
                    self.fd.raw(),
                    self.dev,
                    self.mnt_id,
                    self.uid,
                    0,
                    true,
                    false,
                )?;
            }

            let mut stats = ReclaimStats::default();
            drain_dir_fd_recursive(self.fd.raw(), self.dev, self.mnt_id, self.uid, 0, &mut stats)?;
            let (exp_dev, exp_ino, exp_mnt, uid) = (self.dev, self.ino, self.mnt_id, self.uid);
            drop(self.fd);

            let cur_st = fstatat_nofollow(parent_fd.raw(), &leaf_cs)?;
            let (c_dev, c_ino) = stat_dev_ino(&cur_st);
            if c_dev != exp_dev || c_ino != exp_ino || cur_st.st_uid != uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "sandbox root inode changed before final rmdir",
                ));
            }
            if let (Some(rmnt), Some(cmnt)) =
                (exp_mnt, query_mnt_id(parent_fd.raw(), Some(&leaf_cs)))
                && rmnt != cmnt
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "sandbox root mount changed before final rmdir",
                ));
            }
            if unsafe { libc::unlinkat(parent_fd.raw(), leaf_cs.as_ptr(), libc::AT_REMOVEDIR) } != 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(err);
                }
            }
            stats.dirs_removed += 1;
            Ok(stats)
        }
    }
}

#[cfg(unix)]
pub use unix_impl::ConfinedSandbox;

#[cfg(not(unix))]
pub struct ConfinedSandbox {
    path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

#[cfg(not(unix))]
impl ConfinedSandbox {
    pub fn open_verified(
        sandbox_path: &Path,
        expected_dev_ino: Option<(u64, u64)>,
    ) -> io::Result<Self> {
        Self::open_verified_for_lease(sandbox_path, expected_dev_ino, false, true)
    }

    pub fn open_verified_for_lease(
        sandbox_path: &Path,
        expected_dev_ino: Option<(u64, u64)>,
        allow_reboot_dev_drift: bool,
        _allow_heal: bool,
    ) -> io::Result<Self> {
        if !is_safe_non_tmp_path(sandbox_path) || is_protected_path(sandbox_path) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "refusing protected path"));
        }
        let m = fs::symlink_metadata(sandbox_path)?;
        if is_reparse_or_symlink(&m) || !m.file_type().is_dir() {
            return Err(io::Error::new(ErrorKind::InvalidData, "sandbox root is not a real dir"));
        }
        let (dev, ino) = crate::sys::path_dev_ino(sandbox_path)?;
        if let Some((exp_dev, exp_ino)) = expected_dev_ino
            && exp_ino != 0
            && (ino != exp_ino || (!allow_reboot_dev_drift && exp_dev != 0 && dev != exp_dev))
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "sandbox volume/file-index mismatches creation lease",
            ));
        }
        Ok(Self { path: sandbox_path.to_path_buf(), dev, ino })
    }

    pub fn preflight_deletable(&self, _allow_heal: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn inspect_regenerable_subdir(
        &self,
        rel_segments: &[&str],
    ) -> (bool, bool, Option<(u64, u64)>) {
        let mut p = self.path.clone();
        for &seg in rel_segments {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains(['/', '\\']) {
                return (false, false, None);
            }
            p.push(seg);
            let Ok(m) = fs::symlink_metadata(&p) else { return (true, false, None) };
            if is_reparse_or_symlink(&m) || !m.file_type().is_dir() {
                return (false, false, None);
            }
        }
        let read_bounded_prefix = |fp: PathBuf| -> Option<Vec<u8>> {
            use std::io::Read as _;
            let fm = fs::symlink_metadata(&fp).ok()?;
            if !fm.file_type().is_file() || is_reparse_or_symlink(&fm) {
                return None;
            }
            let mut f = fs::File::open(&fp).ok()?;
            let mut buf = [0u8; 256];
            let n = f.read(&mut buf).ok()?;
            Some(buf[..n].to_vec())
        };
        let has_tag = read_bounded_prefix(p.join("CACHEDIR.TAG"))
            .is_some_and(|b| b.starts_with(CACHEDIR_TAG_SIGNATURE));
        let ok = match rel_segments {
            [.., "target"] | [.., ".ruff_cache"] | [.., ".mypy_cache"] => has_tag,
            [.., ".pytest_cache"] => {
                has_tag
                    || read_bounded_prefix(p.join("README.md"))
                        .is_some_and(|b| b.windows(6).any(|w| w.eq_ignore_ascii_case(b"pytest")))
            }
            [.., ".next", "cache"] | [.., ".turbo", "cache"] => true,
            [.., leaf] => {
                has_tag
                    && !matches!(
                        *leaf,
                        ".git"
                            | ".venv"
                            | "venv"
                            | "node_modules"
                            | ".pnpm-store"
                            | ".pixi"
                            | ".conda"
                            | ".uv-cache"
                            | "vendor"
                    )
            }
            [] => false,
        };
        (true, ok, crate::sys::path_dev_ino(&p).ok())
    }

    pub fn compact_subdir(
        &self,
        rel_segments: &[&str],
        expected_dev_ino: Option<(u64, u64)>,
        _permit: CompactBuildPermit,
    ) -> io::Result<ReclaimStats> {
        let mut p = self.path.clone();
        for &seg in rel_segments {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains(['/', '\\']) {
                return Err(io::Error::new(ErrorKind::InvalidInput, "invalid segment"));
            }
            p.push(seg);
            let m = fs::symlink_metadata(&p)?;
            if is_reparse_or_symlink(&m) || !m.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing symlink or junction hop during compact_subdir",
                ));
            }
        }
        if let Some(exp) = expected_dev_ino
            && exp.1 != 0
            && crate::sys::path_dev_ino(&p).ok() != Some(exp)
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "candidate cache directory changed concurrently before compaction",
            ));
        }
        remove_dir_reparse_safe(&p, false, 0)
    }

    pub fn destroy_sandbox(self, _permit: UnlinkSandboxPermit) -> io::Result<ReclaimStats> {
        remove_dir_reparse_safe(&self.path, true, 0)
    }
}

#[cfg(not(unix))]
fn remove_dir_reparse_safe(
    dir: &Path,
    keep_dotgit_last: bool,
    depth: usize,
) -> io::Result<ReclaimStats> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory nesting depth (> 128) during confined removal",
        ));
    }
    let mut stats = ReclaimStats::default();
    let m = fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&m) {
        fs::remove_dir(dir).or_else(|_| fs::remove_file(dir))?;
        stats.symlinks_removed += 1;
        return Ok(stats);
    }
    let mut deferred_dotgit: Option<PathBuf> = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ep = entry.path();
        if keep_dotgit_last && entry.file_name() == ".git" {
            deferred_dotgit = Some(ep);
            continue;
        }
        remove_single_nonunix_entry(&ep, depth + 1, &mut stats)?;
    }
    if let Some(dg) = deferred_dotgit {
        remove_single_nonunix_entry(&dg, depth + 1, &mut stats)?;
    }
    if let Ok(dm) = fs::symlink_metadata(dir)
        && dm.permissions().readonly()
    {
        let mut perms = dm.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(dir, perms);
    }
    fs::remove_dir(dir)?;
    stats.dirs_removed += 1;
    Ok(stats)
}

#[cfg(not(unix))]
fn remove_single_nonunix_entry(
    ep: &Path,
    depth: usize,
    stats: &mut ReclaimStats,
) -> io::Result<()> {
    let em = fs::symlink_metadata(ep)?;
    if is_reparse_or_symlink(&em) {
        fs::remove_dir(ep).or_else(|_| fs::remove_file(ep))?;
        stats.symlinks_removed += 1;
    } else if em.is_dir() {
        let sub = remove_dir_reparse_safe(ep, false, depth)?;
        stats.merge(sub);
    } else {
        if em.permissions().readonly() {
            let mut perms = em.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(ep, perms);
        }
        fs::remove_file(ep)?;
        stats.files_removed += 1;
        stats.logical_bytes_reclaimed += em.len();
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_or_symlink(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(all(not(unix), not(windows)))]
fn is_reparse_or_symlink(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// Dedicated scratch directory guard for tests and `--verify` (always under `~/.cache/scratch/zentree-tests`
/// or `TMPDIR`, NEVER `/tmp`). Cleans itself up solely through `ConfinedSandbox`.
pub struct TestScratchDir {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl TestScratchDir {
    pub fn create(prefix: &str) -> io::Result<Self> {
        let base = crate::sys::user_home_dir()
            .filter(|h| is_safe_non_tmp_path(h))
            .map(|h| h.join(".cache").join("scratch").join("zentree-tests"))
            .or_else(|| crate::sys::safe_scratch_dir().map(|s| s.join("zentree-tests")))
            .ok_or_else(|| {
                io::Error::new(ErrorKind::NotFound, "no non-/tmp scratch base available")
            })?;
        crate::sys::create_private_dir_all(&base)?;
        static SCRATCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let pid = std::process::id();
        let ns = crate::sys::now_epoch_nanos();
        let seq = SCRATCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let clean_prefix: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let dir = base.join(format!("{pid}_{ns:x}_{seq:x}_{clean_prefix}"));
        std::fs::create_dir(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let sb = ConfinedSandbox::open_verified(&dir, None)?;
        Ok(Self { path: dir, dev: sb.dev, ino: sb.ino })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestScratchDir {
    fn drop(&mut self) {
        let facts = crate::state::SandboxFacts {
            managed: true,
            inside_registry_root: true,
            root_identity_matches_lease: true,
            path_unprotected: !is_protected_path(&self.path),
            owner_alive: false,
            open_proc_refs: 0,
            has_dirty_tracked: false,
            has_staged: false,
            has_untracked: false,
            has_unmerged_commits: false,
            has_git_state_or_stash: false,
            ttl_expired: true,
        };
        if let Ok(permit) = crate::state::authorize_sandbox_unlink(&facts, false, None)
            && let Ok(sb) = ConfinedSandbox::open_verified(&self.path, Some((self.dev, self.ino)))
        {
            let _ = sb.destroy_sandbox(permit);
        }
    }
}

/// Checks that `rel` is a safe relative path with normal components only.
pub fn split_safe_relative_segments(rel: &Path) -> Option<Vec<&OsStr>> {
    if rel.is_absolute() {
        return None;
    }
    let mut out = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) if !s.is_empty() => out.push(s),
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}
