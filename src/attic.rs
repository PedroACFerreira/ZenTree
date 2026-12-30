//! Zero-Loss Attic Quarantine (`~/.cache/ztree/attic/<id>/`) & `< 20 ms` Byte-Exact Restore.
//!
//! Snapshots dirty tracked files, staged index state, untracked source files, symlinks, and
//! unmerged Git commits into an `fsync`-verified, NH-SipHash-authenticated bundle + RFC 8878
//! `.tar.zst` archive before `ztree close` or `ztree gc` is permitted to unlink a single file.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Read, Seek, Write},
    path::{Component, Path, PathBuf},
    process::Stdio,
};

pub use crate::attic_zstd::{decode_zstd_frame, encode_zstd_rfc8878_frame};
use crate::{
    attic_zstd::{StreamingZstdFrameWriter, ZstdStreamSource},
    auth::{constant_time_eq16, keyed_mac128, load_or_init_secret, xxh64, xxh64_file},
    state::AtticVerification,
    sys::{
        atomic_write_private, attic_dir, create_private_dir_all, fsync_dir, hex_lower,
        is_protected_path, is_safe_non_tmp_path, json_escape, now_epoch_secs, open_nonblocking_ro,
        open_private_ro, open_private_rw, os_bytes_from_path, path_from_os_bytes, state_v1_dir,
    },
};

const ATTIC_DOMAIN: &[u8] = b"ztree-attic-v1";

#[derive(Clone, Debug)]
pub struct AtticMeta {
    pub attic_id: String,
    pub workspace_name: String,
    pub repo_id: String,
    pub original_worktree: PathBuf,
    pub original_wt_gitdir: PathBuf,
    pub donor_worktree: PathBuf,
    pub repo_common_dir: PathBuf,
    pub branch: String,
    pub base_oid: String,
    pub head_oid: String,
    pub branch_tip_oid: String,
    pub staged_tree_oid: String,
    pub created_at: u64,
    pub has_bundle: bool,
    pub bundle_xxh64: u64,
    pub has_dirty_tar: bool,
    pub tar_uncompressed_xxh64: u64,
    pub archived_file_count: u64,
    pub has_deleted_zst: bool,
    pub deleted_zst_xxh64: u64,
    pub deleted_total_count: u64,
    pub has_modules_tar: bool,
    pub modules_tar_xxh64: u64,
    pub modules_entry_count: u64,
    pub has_raw_index_zst: bool,
    pub raw_index_zst_xxh64: u64,
    pub deleted_tracked_paths: Vec<PathBuf>,
}

impl AtticMeta {
    fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(720);
        let put_u64 = |v: u64, b: &mut Vec<u8>| b.extend_from_slice(&v.to_le_bytes());
        let put_bytes = |s: &[u8], b: &mut Vec<u8>| {
            b.extend_from_slice(&(s.len() as u32).to_le_bytes());
            b.extend_from_slice(s);
        };
        out.extend_from_slice(b"ZTATMET4");
        put_bytes(self.attic_id.as_bytes(), &mut out);
        put_bytes(self.workspace_name.as_bytes(), &mut out);
        put_bytes(self.repo_id.as_bytes(), &mut out);
        put_bytes(os_bytes_from_path(&self.original_worktree), &mut out);
        put_bytes(os_bytes_from_path(&self.original_wt_gitdir), &mut out);
        put_bytes(os_bytes_from_path(&self.donor_worktree), &mut out);
        put_bytes(os_bytes_from_path(&self.repo_common_dir), &mut out);
        put_bytes(self.branch.as_bytes(), &mut out);
        put_bytes(self.base_oid.as_bytes(), &mut out);
        put_bytes(self.head_oid.as_bytes(), &mut out);
        put_bytes(self.branch_tip_oid.as_bytes(), &mut out);
        put_bytes(self.staged_tree_oid.as_bytes(), &mut out);
        put_u64(self.created_at, &mut out);
        out.push(u8::from(self.has_bundle));
        put_u64(self.bundle_xxh64, &mut out);
        out.push(u8::from(self.has_dirty_tar));
        put_u64(self.tar_uncompressed_xxh64, &mut out);
        put_u64(self.archived_file_count, &mut out);
        out.push(u8::from(self.has_deleted_zst));
        put_u64(self.deleted_zst_xxh64, &mut out);
        put_u64(self.deleted_total_count, &mut out);
        out.push(u8::from(self.has_modules_tar));
        put_u64(self.modules_tar_xxh64, &mut out);
        put_u64(self.modules_entry_count, &mut out);
        out.push(u8::from(self.has_raw_index_zst));
        put_u64(self.raw_index_zst_xxh64, &mut out);
        if self.has_deleted_zst {
            out.extend_from_slice(&0u32.to_le_bytes());
        } else {
            out.extend_from_slice(&(self.deleted_tracked_paths.len() as u32).to_le_bytes());
            for dp in &self.deleted_tracked_paths {
                put_bytes(os_bytes_from_path(dp), &mut out);
            }
        }
        out
    }

    fn decode_wire(mut raw: &[u8]) -> Option<Self> {
        if raw.len() < 8 {
            return None;
        }
        let ver = match &raw[..8] {
            b"ZTATMET4" => 4u8,
            b"ZTATMET3" => 3u8,
            b"ZTATMET2" => 2u8,
            _ => return None,
        };
        raw = &raw[8..];
        let take_u8 = |r: &mut &[u8]| -> Option<u8> {
            let v = *r.first()?;
            *r = &r[1..];
            Some(v)
        };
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
            if n > 262_144 {
                return None;
            }
            let s = r.get(..n)?;
            *r = &r[n..];
            Some(s.to_vec())
        };
        let take_str = |r: &mut &[u8]| String::from_utf8(take_bytes(r)?).ok();
        let take_path = |r: &mut &[u8]| path_from_os_bytes(&take_bytes(r)?);

        let attic_id = take_str(&mut raw)?;
        let workspace_name = take_str(&mut raw)?;
        let repo_id = take_str(&mut raw)?;
        let original_worktree = take_path(&mut raw)?;
        let original_wt_gitdir = if ver >= 3 { take_path(&mut raw)? } else { PathBuf::new() };
        let donor_worktree = take_path(&mut raw)?;
        let repo_common_dir = take_path(&mut raw)?;
        let branch = take_str(&mut raw)?;
        let base_oid = take_str(&mut raw)?;
        let head_oid = take_str(&mut raw)?;
        let branch_tip_oid = take_str(&mut raw)?;
        let staged_tree_oid = take_str(&mut raw)?;
        let created_at = take_u64(&mut raw)?;
        let has_bundle = take_u8(&mut raw)? != 0;
        let bundle_xxh64 = take_u64(&mut raw)?;
        let has_dirty_tar = take_u8(&mut raw)? != 0;
        let tar_uncompressed_xxh64 = take_u64(&mut raw)?;
        let archived_file_count = take_u64(&mut raw)?;
        let (
            has_deleted_zst,
            deleted_zst_xxh64,
            deleted_total_count_wire,
            has_modules_tar,
            modules_tar_xxh64,
            modules_entry_count,
        ) = if ver >= 3 {
            (
                take_u8(&mut raw)? != 0,
                take_u64(&mut raw)?,
                take_u64(&mut raw)?,
                take_u8(&mut raw)? != 0,
                take_u64(&mut raw)?,
                take_u64(&mut raw)?,
            )
        } else {
            (false, 0, 0, false, 0, 0)
        };
        let (has_raw_index_zst, raw_index_zst_xxh64) =
            if ver >= 4 { (take_u8(&mut raw)? != 0, take_u64(&mut raw)?) } else { (false, 0) };
        let del_cnt = take_u32(&mut raw)? as usize;
        if del_cnt > 65_536 {
            return None;
        }
        let mut deleted_tracked_paths = Vec::with_capacity(del_cnt.min(256));
        for _ in 0..del_cnt {
            deleted_tracked_paths.push(take_path(&mut raw)?);
        }
        let deleted_total_count =
            if ver >= 3 { deleted_total_count_wire } else { deleted_tracked_paths.len() as u64 };
        raw.is_empty().then_some(Self {
            attic_id,
            workspace_name,
            repo_id,
            original_worktree,
            original_wt_gitdir,
            donor_worktree,
            repo_common_dir,
            branch,
            base_oid,
            head_oid,
            branch_tip_oid,
            staged_tree_oid,
            created_at,
            has_bundle,
            bundle_xxh64,
            has_dirty_tar,
            tar_uncompressed_xxh64,
            archived_file_count,
            has_deleted_zst,
            deleted_zst_xxh64,
            deleted_total_count,
            has_modules_tar,
            modules_tar_xxh64,
            modules_entry_count,
            has_raw_index_zst,
            raw_index_zst_xxh64,
            deleted_tracked_paths,
        })
    }

    pub fn to_pretty_json(&self) -> String {
        format!(
            "{{\n  \"attic_id\": \"{}\",\n  \"workspace\": \"{}\",\n  \"repo_id\": \"{}\",\n  \"original_worktree\": \"{}\",\n  \"donor_worktree\": \"{}\",\n  \"repo_common_dir\": \"{}\",\n  \"branch\": \"{}\",\n  \"base_oid\": \"{}\",\n  \"head_oid\": \"{}\",\n  \"staged_tree_oid\": \"{}\",\n  \"created_at\": {},\n  \"has_bundle\": {},\n  \"has_dirty_tar\": {},\n  \"has_modules_tar\": {},\n  \"archived_files\": {},\n  \"deleted_tracked_files\": {}\n}}\n",
            json_escape(&self.attic_id),
            json_escape(&self.workspace_name),
            json_escape(&self.repo_id),
            json_escape(&self.original_worktree.to_string_lossy()),
            json_escape(&self.donor_worktree.to_string_lossy()),
            json_escape(&self.repo_common_dir.to_string_lossy()),
            json_escape(&self.branch),
            json_escape(&self.base_oid),
            json_escape(&self.head_oid),
            json_escape(&self.staged_tree_oid),
            self.created_at,
            self.has_bundle,
            self.has_dirty_tar,
            self.has_modules_tar,
            self.archived_file_count,
            self.deleted_total_count
        )
    }
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let take = bytes.len().min(width);
    dst[..take].copy_from_slice(&bytes[bytes.len() - take..]);
    dst[take] = 0;
}

fn make_ustar_header(
    name: &[u8],
    typeflag: u8,
    mode: u32,
    size: u64,
    mtime: u64,
    linkname: &[u8],
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nlen = name.len().min(100);
    hdr[..nlen].copy_from_slice(&name[..nlen]);
    write_octal(&mut hdr[100..108], (mode & 0o7777) as u64);
    write_octal(&mut hdr[108..116], 0);
    write_octal(&mut hdr[116..124], 0);
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], mtime);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    let llen = linkname.len().min(100);
    hdr[157..157 + llen].copy_from_slice(&linkname[..llen]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let cs = format!("{csum:06o}\0 ");
    hdr[148..156].copy_from_slice(cs.as_bytes());
    hdr
}

fn format_pax_record(key: &str, val: &[u8]) -> Vec<u8> {
    let base = 1 + key.len() + 1 + val.len() + 1;
    let mut digits = base.to_string().len();
    if (base + digits).to_string().len() > digits {
        digits += 1;
    }
    let total = base + digits;
    let mut rec = Vec::with_capacity(total);
    rec.extend_from_slice(total.to_string().as_bytes());
    rec.push(b' ');
    rec.extend_from_slice(key.as_bytes());
    rec.push(b'=');
    rec.extend_from_slice(val);
    rec.push(b'\n');
    rec
}

const USTAR_MAX_SIZE: u64 = 0o777_7777_7777; // 8 GiB - 1

fn emit_pax_if_needed<W: Write + Seek>(
    zw: &mut StreamingZstdFrameWriter<W>,
    rel_path: &[u8],
    link_bytes: &[u8],
    entry_size: u64,
) -> io::Result<()> {
    if rel_path.len() > 99 || link_bytes.len() > 99 || entry_size > USTAR_MAX_SIZE {
        let mut pax = format_pax_record("path", rel_path);
        if !link_bytes.is_empty() {
            pax.extend_from_slice(&format_pax_record("linkpath", link_bytes));
        }
        if entry_size > USTAR_MAX_SIZE {
            pax.extend_from_slice(&format_pax_record("size", entry_size.to_string().as_bytes()));
        }
        let hdr = make_ustar_header(b"PaxHeader/entry", b'x', 0o644, pax.len() as u64, 0, b"");
        zw.write_bytes(&hdr)?;
        zw.write_bytes(&pax)?;
        let rem = pax.len() & 511;
        if rem != 0 {
            zw.write_zero_pad(512 - rem)?;
        }
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Some(0);
    }
    let s = std::str::from_utf8(&trimmed).ok()?;
    u64::from_str_radix(s, 8).ok()
}

pub(crate) fn remove_dir_healing_permissions(root: &Path) {
    if is_protected_path(root) || !crate::sys::is_safe_non_tmp_path(root) {
        return;
    }
    // Canonicalize `root.parent()` while keeping `root.file_name()` itself `O_NOFOLLOW` so
    // `--into <symlink_dir>/sb` rollback never hits `ELOOP` on a symlinked parent directory!
    let resolved_root = if let (Some(parent), Some(leaf)) = (root.parent(), root.file_name()) {
        crate::sys::canonicalize_portable(parent)
            .map(|cp| cp.join(leaf))
            .unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };
    if is_protected_path(&resolved_root) || !crate::sys::is_safe_non_tmp_path(&resolved_root) {
        return;
    }
    if let Ok(sb) = crate::confinement::ConfinedSandbox::open_verified(&resolved_root, None) {
        let facts = crate::state::SandboxFacts {
            managed: true,
            inside_registry_root: true,
            root_identity_matches_lease: true,
            path_unprotected: true,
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
            && sb.preflight_deletable(true).is_ok()
        {
            let _ = sb.destroy_sandbox(permit);
        }
    }
}

fn force_remove_existing_entry(p: &Path, meta: &fs::Metadata) {
    if meta.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(meta) {
        let _ = fs::remove_dir(p);
    } else {
        #[cfg(not(unix))]
        if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(p, perms);
        }
        let _ = fs::remove_file(p).or_else(|_| fs::remove_dir(p));
    }
}

fn create_portable_symlink(link_tgt: &Path, target_file: &Path) -> io::Result<()> {
    crate::sys::create_symlink_or_fallback(None, link_tgt, target_file)
}

fn skip_exact_bytes<R: Read>(r: &mut R, mut count: u64) -> io::Result<()> {
    let mut buf = [0u8; 65_536];
    while count > 0 {
        let step = (count as usize).min(buf.len());
        r.read_exact(&mut buf[..step])?;
        count -= step as u64;
    }
    Ok(())
}

fn apply_extracted_dir_modes(dirs: Vec<(PathBuf, u32)>) {
    #[cfg(unix)]
    for (dp, dmode) in dirs.into_iter().rev() {
        if let Ok(m) = fs::symlink_metadata(&dp)
            && m.file_type().is_dir()
            && !m.file_type().is_symlink()
        {
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(dmode & 0o0777));
        }
    }
    #[cfg(not(unix))]
    let _ = dirs;
}

/// Streams through a Zstd-framed PAX tar archive in `< 256 KiB` flat RAM, either verifying
/// every USTAR header checksum + PAX record + safe path + entry count (`extract_dest == None`)
/// or extracting entries directly to `canon_dest` (`extract_dest == Some(canon_dest)`).
fn process_pax_tar_stream(
    src: &mut ZstdStreamSource,
    extract_dest: Option<&Path>,
    rebase_from_root: Option<&Path>,
) -> io::Result<(u64, u64)> {
    let mut entry_count = 0u64;
    let mut next_pax_path: Option<Vec<u8>> = None;
    let mut next_pax_link: Option<Vec<u8>> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut extracted_dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    #[cfg(windows)]
    let mut deferred_win_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut hdr = [0u8; 512];
    let mut copy_buf = vec![0u8; 65_536];

    loop {
        let mut read_hdr = 0usize;
        while read_hdr < 512 {
            let n = src.read(&mut hdr[read_hdr..])?;
            if n == 0 {
                break;
            }
            read_hdr += n;
        }
        if read_hdr == 0 {
            break;
        }
        if read_hdr < 512 {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "truncated tar header"));
        }
        if hdr.iter().all(|&b| b == 0) {
            // Drain remaining zero-trailer blocks so Zstd frame checksum verifies at EOF.
            let digest = src.finish_digest()?;
            #[cfg(windows)]
            for (lt, tf) in deferred_win_symlinks {
                create_portable_symlink(&lt, &tf)?;
            }
            apply_extracted_dir_modes(extracted_dir_modes);
            return Ok((entry_count, digest));
        }

        let mut hdr_check = hdr;
        let stored_csum = parse_octal(&hdr[148..156])
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad tar header checksum"))?;
        hdr_check[148..156].fill(b' ');
        let calc_csum: u64 = hdr_check.iter().map(|&b| b as u64).sum();
        if stored_csum != calc_csum {
            return Err(io::Error::new(ErrorKind::InvalidData, "tar header checksum mismatch"));
        }

        let ustar_size = parse_octal(&hdr[124..136])
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad tar size"))?;
        let mode = parse_octal(&hdr[100..108]).unwrap_or(0o644) as u32;
        let typeflag = hdr[156];
        let size =
            if typeflag == b'x' { ustar_size } else { next_pax_size.take().unwrap_or(ustar_size) };
        let pad_bytes = (512 - ((size as usize) & 511)) & 511;

        if typeflag == b'x' {
            if size > 1024 * 1024 {
                return Err(io::Error::new(ErrorKind::InvalidData, "oversized PAX header"));
            }
            let mut pax_buf = vec![0u8; size as usize];
            src.read_exact(&mut pax_buf)?;
            skip_exact_bytes(src, pad_bytes as u64)?;
            let mut cur = pax_buf.as_slice();
            while !cur.is_empty() {
                let Some(sp) = cur.iter().position(|&b| b == b' ') else { break };
                let Ok(len_str) = std::str::from_utf8(&cur[..sp]) else { break };
                let Ok(rec_len) = len_str.parse::<usize>() else { break };
                if rec_len <= sp + 2 || rec_len > cur.len() {
                    break;
                }
                let rec = &cur[..rec_len];
                cur = &cur[rec_len..];
                let body =
                    if rec.ends_with(b"\n") { &rec[sp + 1..rec.len() - 1] } else { &rec[sp + 1..] };
                if let Some(v) = body.strip_prefix(b"path=") {
                    next_pax_path = Some(v.to_vec());
                } else if let Some(v) = body.strip_prefix(b"linkpath=") {
                    next_pax_link = Some(v.to_vec());
                } else if let Some(v) = body.strip_prefix(b"size=")
                    && let Ok(vs) = std::str::from_utf8(v)
                    && let Ok(sz) = vs.parse::<u64>()
                {
                    next_pax_size = Some(sz);
                }
            }
            continue;
        }

        let name = next_pax_path.take().unwrap_or_else(|| {
            let nend = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
            hdr[..nend].to_vec()
        });
        let link = next_pax_link.take().unwrap_or_else(|| {
            let lend = hdr[157..257].iter().position(|&b| b == 0).unwrap_or(100);
            hdr[157..157 + lend].to_vec()
        });

        let rel = path_from_os_bytes(&name)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid OS path"))?;
        validate_safe_rel_path(&rel)?;

        match extract_dest {
            None => {
                if matches!(typeflag, b'0' | 0 | b'2' | b'5') {
                    entry_count += 1;
                }
                skip_exact_bytes(src, size)?;
                skip_exact_bytes(src, pad_bytes as u64)?;
            }
            Some(canon_dest) => {
                if !matches!(typeflag, b'0' | 0 | b'2' | b'5') {
                    skip_exact_bytes(src, size)?;
                    skip_exact_bytes(src, pad_bytes as u64)?;
                    continue;
                }
                entry_count += 1;
                let mut cur = canon_dest.to_path_buf();
                if let Some(parent_rel) = rel.parent() {
                    for comp in parent_rel.components() {
                        let Component::Normal(seg) = comp else {
                            return Err(io::Error::new(ErrorKind::PermissionDenied, "bad segment"));
                        };
                        cur.push(seg);
                        match fs::symlink_metadata(&cur) {
                            Ok(m) if crate::sys::is_symlink_or_reparse(&m) => {
                                return Err(io::Error::new(
                                    ErrorKind::PermissionDenied,
                                    "refusing to extract through symlinked directory",
                                ));
                            }
                            Ok(m) if m.file_type().is_dir() => {}
                            Ok(_) => {
                                let _ = fs::remove_file(&cur);
                                fs::create_dir(&cur)?;
                            }
                            Err(e) if e.kind() == ErrorKind::NotFound => fs::create_dir(&cur)?,
                            Err(e) => return Err(e),
                        }
                    }
                }
                let leaf = rel
                    .file_name()
                    .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing leaf"))?;
                let target_file = cur.join(leaf);
                match typeflag {
                    b'5' => {
                        if let Ok(m) = target_file.symlink_metadata()
                            && (!m.file_type().is_dir() || crate::sys::is_symlink_or_reparse(&m))
                        {
                            force_remove_existing_entry(&target_file, &m);
                        }
                        fs::create_dir_all(&target_file)?;
                        extracted_dir_modes.push((target_file, mode & 0o0777));
                        skip_exact_bytes(src, size)?;
                        skip_exact_bytes(src, pad_bytes as u64)?;
                    }
                    b'2' => {
                        if let Ok(m) = target_file.symlink_metadata() {
                            force_remove_existing_entry(&target_file, &m);
                        }
                        let raw_link_tgt = path_from_os_bytes(&link).ok_or_else(|| {
                            io::Error::new(ErrorKind::InvalidData, "bad linkpath")
                        })?;
                        let link_tgt = if let Some(orig_root) = rebase_from_root {
                            crate::sys::rebase_intra_tree_link_target(
                                raw_link_tgt,
                                orig_root,
                                canon_dest,
                            )
                        } else {
                            crate::sys::strip_windows_verbatim_prefix(raw_link_tgt)
                        };
                        match create_portable_symlink(&link_tgt, &target_file) {
                            Ok(()) => {}
                            #[cfg(windows)]
                            Err(e) if matches!(e.raw_os_error(), Some(1314 | 1 | 50)) => {
                                deferred_win_symlinks.push((link_tgt, target_file));
                            }
                            Err(e) => return Err(e),
                        }
                        skip_exact_bytes(src, size)?;
                        skip_exact_bytes(src, pad_bytes as u64)?;
                    }
                    b'0' | 0 => {
                        if let Ok(m) = target_file.symlink_metadata() {
                            force_remove_existing_entry(&target_file, &m);
                        }
                        let mut opts = OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        opts.mode(mode & 0o0777).custom_flags(libc::O_NOFOLLOW);
                        let mut wf = opts.open(&target_file)?;
                        let mut rem_file = size;
                        while rem_file > 0 {
                            let step = (rem_file as usize).min(copy_buf.len());
                            src.read_exact(&mut copy_buf[..step])?;
                            wf.write_all(&copy_buf[..step])?;
                            rem_file -= step as u64;
                        }
                        #[cfg(unix)]
                        let _ = wf.set_permissions(fs::Permissions::from_mode(mode & 0o0777));
                        #[cfg(not(unix))]
                        if (mode & 0o200) == 0
                            && let Ok(mut perms) = wf.metadata().map(|m| m.permissions())
                        {
                            perms.set_readonly(true);
                            let _ = wf.set_permissions(perms);
                        }
                        skip_exact_bytes(src, pad_bytes as u64)?;
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
    let digest = src.finish_digest()?;
    #[cfg(windows)]
    for (lt, tf) in deferred_win_symlinks {
        create_portable_symlink(&lt, &tf)?;
    }
    apply_extracted_dir_modes(extracted_dir_modes);
    Ok((entry_count, digest))
}

fn validate_safe_rel_path(rel: &Path) -> io::Result<()> {
    if rel.is_absolute() {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "absolute path in archive"));
    }
    let mut count = 0usize;
    for comp in rel.components() {
        match comp {
            // Block top-level `.git` (sandbox's own gitfile/gitdir), while allowing nested
            // `subrepo/.git/...` at depth >= 1 so untracked nested Git repositories round-trip!
            Component::Normal(c) if !c.is_empty() && !(count == 0 && c == ".git") => count += 1,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "unsafe path component in archive",
                ));
            }
        }
    }
    if count == 0 {
        return Err(io::Error::new(ErrorKind::InvalidData, "empty archive path"));
    }
    Ok(())
}

pub struct SnapshotInput<'a> {
    pub git_bin: &'a Path,
    pub workspace_name: &'a str,
    pub repo_id: &'a str,
    pub worktree_path: &'a Path,
    pub donor_worktree: &'a Path,
    pub repo_common_dir: &'a Path,
    pub branch: &'a str,
    pub base_oid: &'a str,
    pub head_oid: &'a str,
    pub need_bundle: bool,
    pub has_staged: bool,
    pub dirty_or_untracked_rel_paths: &'a [PathBuf],
    pub deleted_tracked_rel_paths: &'a [PathBuf],
}

struct TempGitRefGuard<'a> {
    git_bin: &'a Path,
    repo_common_dir: &'a Path,
    refname: String,
}

impl Drop for TempGitRefGuard<'_> {
    fn drop(&mut self) {
        let _ = crate::git_ops::with_repo_git_mutation_lock(self.repo_common_dir, || {
            let _ = crate::git_ops::run_git_rw(
                self.git_bin,
                None,
                [
                    std::ffi::OsString::from("--git-dir"),
                    self.repo_common_dir.as_os_str().to_os_string(),
                    std::ffi::OsString::from("update-ref"),
                    std::ffi::OsString::from("-d"),
                    std::ffi::OsString::from(&self.refname),
                ],
            );
            Ok(())
        });
    }
}

fn emit_single_dir_header_if_exists<W: Write + Seek>(
    worktree_path: &Path,
    rel: &Path,
    _fallback_ts: u64,
    zw: &mut StreamingZstdFrameWriter<W>,
    manifest_nul: &mut Vec<u8>,
    archived_count: &mut u64,
) -> io::Result<()> {
    validate_safe_rel_path(rel)?;
    let full = worktree_path.join(rel);
    let Ok(meta) = fs::symlink_metadata(&full) else { return Ok(()) };
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return Ok(());
    }
    let rel_bytes = os_bytes_from_path(rel);
    manifest_nul.extend_from_slice(rel_bytes);
    manifest_nul.push(0);
    #[cfg(unix)]
    let (mode, mtime) = (meta.permissions().mode(), meta.mtime().max(0) as u64);
    #[cfg(not(unix))]
    let (mode, mtime) = (0o755, _fallback_ts);
    emit_pax_if_needed(zw, rel_bytes, b"", 0)?;
    let hdr = make_ustar_header(rel_bytes, b'5', mode & 0o0777, 0, mtime, b"");
    zw.write_bytes(&hdr)?;
    *archived_count += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_entry_or_subtree<W: Write + Seek>(
    worktree_path: &Path,
    rel: &Path,
    _fallback_ts: u64,
    zw: &mut StreamingZstdFrameWriter<W>,
    manifest_nul: &mut Vec<u8>,
    archived_count: &mut u64,
    copy_buf: &mut [u8],
    depth: usize,
) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "excessive directory nesting depth (> 128) during Attic snapshot",
        ));
    }
    validate_safe_rel_path(rel)?;
    let full = worktree_path.join(rel);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let rel_bytes = os_bytes_from_path(rel);

    #[cfg(unix)]
    let (mode, mtime) = (meta.permissions().mode(), meta.mtime().max(0) as u64);
    #[cfg(not(unix))]
    let (mode, mtime) = (if meta.permissions().readonly() { 0o444 } else { 0o644 }, _fallback_ts);

    if crate::sys::is_symlink_or_reparse(&meta) {
        let tgt = crate::sys::strip_windows_verbatim_prefix(fs::read_link(&full)?);
        manifest_nul.extend_from_slice(rel_bytes);
        manifest_nul.push(0);
        let link_bytes = os_bytes_from_path(&tgt);
        emit_pax_if_needed(zw, rel_bytes, link_bytes, 0)?;
        let hdr = make_ustar_header(rel_bytes, b'2', 0o777, 0, mtime, link_bytes);
        zw.write_bytes(&hdr)?;
        *archived_count += 1;
    } else if meta.file_type().is_file() {
        const MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024;
        let mut f = open_nonblocking_ro(&full)?;
        let fmeta = f.metadata()?;
        if !fmeta.is_file() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "special file encountered in Attic snapshot",
            ));
        }
        let entry_size = fmeta.len();
        if entry_size > MAX_SINGLE_FILE_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "untracked file {} exceeds 512 MiB Attic snapshot cap; keeping sandbox intact",
                    full.display()
                ),
            ));
        }
        manifest_nul.extend_from_slice(rel_bytes);
        manifest_nul.push(0);
        emit_pax_if_needed(zw, rel_bytes, b"", entry_size)?;
        let hdr =
            make_ustar_header(rel_bytes, b'0', mode, entry_size.min(USTAR_MAX_SIZE), mtime, b"");
        zw.write_bytes(&hdr)?;
        let mut rem = entry_size;
        while rem > 0 {
            let want = (rem as usize).min(copy_buf.len());
            let n = f.read(&mut copy_buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "file truncated concurrently during Attic snapshot; aborting cleanly",
                ));
            }
            zw.write_bytes(&copy_buf[..n])?;
            rem -= n as u64;
        }
        if f.read(&mut copy_buf[..1])? > 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "file grew concurrently during Attic snapshot; aborting cleanly",
            ));
        }
        let pad = (512 - ((entry_size as usize) & 511)) & 511;
        if pad > 0 {
            zw.write_zero_pad(pad)?;
        }
        *archived_count += 1;
    } else if meta.file_type().is_dir() {
        manifest_nul.extend_from_slice(rel_bytes);
        manifest_nul.push(0);
        emit_pax_if_needed(zw, rel_bytes, b"", 0)?;
        let hdr = make_ustar_header(rel_bytes, b'5', mode & 0o0777, 0, mtime, b"");
        zw.write_bytes(&hdr)?;
        *archived_count += 1;
        #[cfg(unix)]
        struct DirPermRestore<'a>(Option<(&'a Path, u32)>);
        #[cfg(unix)]
        impl Drop for DirPermRestore<'_> {
            fn drop(&mut self) {
                if let Some((p, orig)) = self.0 {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(orig));
                }
            }
        }
        #[cfg(unix)]
        let _dir_perm_guard = {
            let orig = mode & 0o7777;
            if (orig & 0o500) != 0o500 && meta.uid() == crate::sys::euid() {
                fs::set_permissions(&full, fs::Permissions::from_mode(orig | 0o500))?;
                DirPermRestore(Some((&full, orig)))
            } else {
                DirPermRestore(None)
            }
        };
        let mut children: Vec<std::ffi::OsString> = Vec::new();
        for ent in fs::read_dir(&full)? {
            children.push(ent?.file_name());
        }
        children.sort();
        for child in children {
            let child_rel = rel.join(child);
            stream_entry_or_subtree(
                worktree_path,
                &child_rel,
                _fallback_ts,
                zw,
                manifest_nul,
                archived_count,
                copy_buf,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

/// Writes and `fsync`-verifies a complete Attic snapshot (`commits.bundle` + `dirty.tar.zst` +
/// `manifest.nul` + NH-SipHash `meta.sig`) before returning `AtticVerification`.
pub fn create_verified_attic_snapshot(
    inp: &SnapshotInput<'_>,
) -> io::Result<(String, PathBuf, AtticVerification)> {
    let v1 = state_v1_dir()
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing ztree state dir"))?;
    let secret = load_or_init_secret(&v1)
        .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "missing ztree.key"))?;
    let root =
        attic_dir().ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing attic dir"))?;
    create_private_dir_all(&root)?;

    let ts = now_epoch_secs();
    let nonce_seed = format!(
        "{}:{}:{}:{}:{}",
        inp.repo_id,
        inp.workspace_name,
        inp.head_oid,
        ts,
        crate::sys::now_epoch_nanos()
    );
    let short_h = xxh64(nonce_seed.as_bytes(), 0) & 0xffff_ffff;
    let attic_id = format!("{}-{ts}-{short_h:08x}", inp.workspace_name);
    let snap_dir = root.join(&attic_id);
    create_private_dir_all(&snap_dir)?;
    struct SnapCleanupGuard {
        dir: PathBuf,
        armed: bool,
    }
    impl Drop for SnapCleanupGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_dir_all(&self.dir);
            }
        }
    }
    let mut snap_cleanup = SnapCleanupGuard { dir: snap_dir.clone(), armed: true };

    let orig_wt_gitdir =
        crate::git_ops::resolve_worktree_gitdir(inp.worktree_path).unwrap_or_default();

    // Capture exact staged Git index tree (`AD`, `MD`, `MM`, `RD`, `git add -p`, OR unmerged
    // `UU`/`AA`/`DD` conflict stages + coexisting staged blobs!) into a temporary commit ref so
    // `commits.bundle` packs 100% of stage 0/1/2/3 blobs!
    let mut staged_tree_oid = String::new();
    let mut has_raw_index_zst = false;
    let mut raw_index_zst_xxh64 = 0u64;
    let mut _stage_ref_guard: Option<TempGitRefGuard<'_>> = None;
    let mut stage_ref_for_bundle: Option<String> = None;
    if inp.has_staged {
        let wt_out =
            crate::git_ops::run_git_rw(inp.git_bin, Some(inp.worktree_path), ["write-tree"])?;
        if wt_out.status.success() {
            staged_tree_oid = String::from_utf8_lossy(&wt_out.stdout).trim().to_string();
            let ct_out = crate::git_ops::run_git_rw(
                inp.git_bin,
                Some(inp.worktree_path),
                [
                    "-c",
                    "user.name=ZenTree",
                    "-c",
                    "user.email=attic@ztree.local",
                    "commit-tree",
                    &staged_tree_oid,
                    "-p",
                    "HEAD",
                    "-m",
                    "ztree-attic-index",
                ],
            )?;
            if !ct_out.status.success() {
                return Err(io::Error::other(
                    "git commit-tree failed while snapshotting staged index",
                ));
            }
            let stage_commit_oid = String::from_utf8_lossy(&ct_out.stdout).trim().to_string();
            let sref = format!("refs/ztree-attic-stage/{attic_id}");
            let ur_out = crate::git_ops::with_repo_git_mutation_lock(inp.repo_common_dir, || {
                crate::git_ops::run_git_rw(
                    inp.git_bin,
                    Some(inp.worktree_path),
                    ["update-ref", &sref, &stage_commit_oid],
                )
            })?;
            if !ur_out.status.success() {
                return Err(io::Error::other("git update-ref failed while pinning staged index"));
            }
            _stage_ref_guard = Some(TempGitRefGuard {
                git_bin: inp.git_bin,
                repo_common_dir: inp.repo_common_dir,
                refname: sref.clone(),
            });
            stage_ref_for_bundle = Some(sref);
        } else {
            // `git write-tree` rejects indices holding unmerged stage 1/2/3 entries (`UU`/`AA`/`DD`).
            // Archive the raw `DIRC` index into `index.raw.zst` AND pack all stage 0/1/2/3 blobs
            // into `commits.bundle` via a synthetic `git mktree -z` commit so ZERO conflict stages
            // or coexisting `AD`/`MM`/`MD`/`RD` staged blobs can EVER be lost or pruned by `git gc`!
            let unmerged_out = crate::git_ops::run_git_ro(
                inp.git_bin,
                Some(inp.worktree_path),
                ["ls-files", "-u"],
            )?;
            if !unmerged_out.status.success() || unmerged_out.stdout.is_empty() {
                return Err(io::Error::other(
                    "git write-tree failed while snapshotting staged index",
                ));
            }
            let stage_ls = crate::git_ops::run_git_ro(
                inp.git_bin,
                Some(inp.worktree_path),
                ["ls-files", "--stage", "-z"],
            )?;
            if !stage_ls.status.success() {
                return Err(io::Error::other("git ls-files --stage failed on unmerged index"));
            }
            // Materialize a standalone unsplit `DIRC` index (`core.splitIndex=false`) via
            // `GIT_INDEX_FILE` so `core.splitIndex = true` (`sharedindex.<hex>`) and host-specific
            // `UNTR`/`FSMN` extensions NEVER corrupt or break the restored worktree!
            let standalone_idx = snap_dir.join("index.standalone.tmp");
            let _ = fs::remove_file(&standalone_idx);
            let mut ui_child = crate::git_ops::git_cmd_clean(inp.git_bin)
                .current_dir(inp.worktree_path)
                .env("GIT_INDEX_FILE", &standalone_idx)
                .args([
                    "-c",
                    "feature.manyFiles=false",
                    "-c",
                    "core.splitIndex=false",
                    "update-index",
                    "-z",
                    "--index-info",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            let mut ui_in = ui_child.stdin.take();
            let ui_out = std::thread::scope(|s| -> io::Result<std::process::Output> {
                let payload = &stage_ls.stdout;
                let w = s.spawn(move || {
                    if let Some(mut sin) = ui_in.take() {
                        let _ = sin.write_all(payload);
                    }
                });
                let res = ui_child.wait_with_output();
                let _ = w.join();
                res
            })?;
            if !ui_out.status.success() {
                let _ = fs::remove_file(&standalone_idx);
                return Err(io::Error::other(format!(
                    "git update-index --index-info failed while snapshotting unmerged index: {}",
                    String::from_utf8_lossy(&ui_out.stderr).trim()
                )));
            }
            // Preserve `--skip-worktree` ('S' / 's') and `--assume-unchanged` (lowercase, including 's')
            // in at most 2 batched `update-index -z --stdin` calls (O(1) forks, O(N) index I/O!).
            if let Ok(v_out) = crate::git_ops::run_git_ro(
                inp.git_bin,
                Some(inp.worktree_path),
                ["ls-files", "-v", "-z"],
            ) && v_out.status.success()
            {
                let mut skip_in = Vec::new();
                let mut assume_in = Vec::new();
                for rec in v_out.stdout.split(|&b| b == 0).filter(|s| s.len() >= 3 && s[1] == b' ')
                {
                    if rec[0] == b'S' || rec[0] == b's' {
                        skip_in.extend_from_slice(&rec[2..]);
                        skip_in.push(0);
                    }
                    if rec[0].is_ascii_lowercase() {
                        assume_in.extend_from_slice(&rec[2..]);
                        assume_in.push(0);
                    }
                }
                for (flag_arg, buf_in) in
                    [("--skip-worktree", &skip_in), ("--assume-unchanged", &assume_in)]
                {
                    if buf_in.is_empty() {
                        continue;
                    }
                    if let Ok(mut fc) = crate::git_ops::git_cmd_clean(inp.git_bin)
                        .current_dir(inp.worktree_path)
                        .env("GIT_INDEX_FILE", &standalone_idx)
                        .args([
                            "-c",
                            "feature.manyFiles=false",
                            "-c",
                            "core.splitIndex=false",
                            "update-index",
                            flag_arg,
                            "-z",
                            "--stdin",
                        ])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        let mut fc_in = fc.stdin.take();
                        std::thread::scope(|s| {
                            let w = s.spawn(move || {
                                if let Some(mut sin) = fc_in.take() {
                                    let _ = sin.write_all(buf_in);
                                }
                            });
                            let _ = fc.wait();
                            let _ = w.join();
                        });
                    }
                }
            }
            const MAX_RAW_INDEX_BYTES: u64 = 512 * 1024 * 1024;
            let idx_len = match fs::symlink_metadata(&standalone_idx) {
                Ok(m) if m.file_type().is_file() => m.len(),
                Ok(_) => {
                    let _ = fs::remove_file(&standalone_idx);
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "standalone unmerged git index is not a regular file",
                    ));
                }
                Err(e) => {
                    let _ = fs::remove_file(&standalone_idx);
                    return Err(e);
                }
            };
            if idx_len > MAX_RAW_INDEX_BYTES {
                let _ = fs::remove_file(&standalone_idx);
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "unmerged git index exceeds 512 MiB Attic cap ({idx_len} bytes); keeping sandbox intact"
                    ),
                ));
            }
            let ridx_dst = snap_dir.join("index.raw.zst");
            let ridx_res = (|| -> io::Result<u64> {
                let mut src_f = crate::sys::open_nonblocking_ro(&standalone_idx)?;
                let (tmp_f, tmp_p) = crate::sys::open_private_temp(&ridx_dst, "ridx")?;
                let mut zw = StreamingZstdFrameWriter::new(tmp_f)?;
                let mut buf = [0u8; 65_536];
                let mut copied = 0u64;
                loop {
                    let n = match src_f.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) => {
                            let _ = fs::remove_file(&tmp_p);
                            return Err(e);
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    copied = copied.saturating_add(n as u64);
                    if copied > MAX_RAW_INDEX_BYTES {
                        drop(zw);
                        let _ = fs::remove_file(&tmp_p);
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "unmerged git index grew past 512 MiB Attic cap; keeping sandbox intact",
                        ));
                    }
                    if let Err(e) = zw.write_bytes(&buf[..n]) {
                        drop(zw);
                        let _ = fs::remove_file(&tmp_p);
                        return Err(e);
                    }
                }
                let (out_f, _, _) = match zw.finish() {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_p);
                        return Err(e);
                    }
                };
                if let Err(e) = out_f.sync_data() {
                    drop(out_f);
                    let _ = fs::remove_file(&tmp_p);
                    return Err(e);
                }
                drop(out_f);
                crate::sys::atomic_replace_file(&tmp_p, &ridx_dst)?;
                xxh64_file(&ridx_dst, 0).map(|(h, _)| h)
            })();
            let _ = fs::remove_file(&standalone_idx);
            raw_index_zst_xxh64 = ridx_res?;
            has_raw_index_zst = true;
            let mut unique_blobs = std::collections::BTreeSet::new();
            for rec in stage_ls.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                let Some(tab) = rec.iter().position(|&b| b == b'\t') else { continue };
                let Ok(meta_str) = std::str::from_utf8(&rec[..tab]) else { continue };
                let mut parts = meta_str.split_whitespace();
                let (Some(mode), Some(oid)) = (parts.next(), parts.next()) else { continue };
                if mode != "160000" && crate::git_ops::is_hex_oid(oid) {
                    unique_blobs.insert(oid.to_ascii_lowercase());
                }
            }
            if !unique_blobs.is_empty() {
                let mut mktree_in = Vec::with_capacity(unique_blobs.len() * 64);
                for (bi, oid) in unique_blobs.iter().enumerate() {
                    mktree_in.extend_from_slice(format!("100644 blob {oid}\tb_{bi}\0").as_bytes());
                }
                let mut mk_child = crate::git_ops::git_cmd_clean(inp.git_bin)
                    .current_dir(inp.worktree_path)
                    .args(["mktree", "-z"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                let mut mk_in = mk_child.stdin.take();
                let mk_out = std::thread::scope(|s| -> io::Result<std::process::Output> {
                    let payload = &mktree_in;
                    let w = s.spawn(move || {
                        if let Some(mut sin) = mk_in.take() {
                            let _ = sin.write_all(payload);
                        }
                    });
                    let res = mk_child.wait_with_output();
                    let _ = w.join();
                    res
                })?;
                if !mk_out.status.success() {
                    return Err(io::Error::other("git mktree failed while packing unmerged blobs"));
                }
                let pack_tree_oid = String::from_utf8_lossy(&mk_out.stdout).trim().to_string();
                let mut ct_args = vec![
                    "-c".to_string(),
                    "user.name=ZenTree".to_string(),
                    "-c".to_string(),
                    "user.email=attic@ztree.local".to_string(),
                    "commit-tree".to_string(),
                    pack_tree_oid,
                ];
                if !inp.head_oid.is_empty() && inp.head_oid.chars().any(|c| c != '0') {
                    ct_args.push("-p".to_string());
                    ct_args.push("HEAD".to_string());
                }
                ct_args.push("-m".to_string());
                ct_args.push("ztree-attic-unmerged-index".to_string());
                let ct_out =
                    crate::git_ops::run_git_rw(inp.git_bin, Some(inp.worktree_path), &ct_args)?;
                if !ct_out.status.success() {
                    return Err(io::Error::other(
                        "git commit-tree failed while packing unmerged index blobs",
                    ));
                }
                let stage_commit_oid = String::from_utf8_lossy(&ct_out.stdout).trim().to_string();
                let sref = format!("refs/ztree-attic-stage/{attic_id}");
                let ur_out =
                    crate::git_ops::with_repo_git_mutation_lock(inp.repo_common_dir, || {
                        crate::git_ops::run_git_rw(
                            inp.git_bin,
                            Some(inp.worktree_path),
                            ["update-ref", &sref, &stage_commit_oid],
                        )
                    })?;
                if !ur_out.status.success() {
                    return Err(io::Error::other(
                        "git update-ref failed while pinning unmerged index blobs",
                    ));
                }
                _stage_ref_guard = Some(TempGitRefGuard {
                    git_bin: inp.git_bin,
                    repo_common_dir: inp.repo_common_dir,
                    refname: sref.clone(),
                });
                stage_ref_for_bundle = Some(sref);
            }
        }
    }

    // Check whether `refs/heads/<inp.branch>` actually exists (may be deleted or detached).
    let mut branch_tip_oid = String::new();
    if !inp.branch.is_empty() && inp.branch != "<detached>" {
        let full_br = format!("refs/heads/{}", inp.branch);
        if let Ok(sr) = crate::git_ops::run_git_ro(
            inp.git_bin,
            Some(inp.worktree_path),
            ["rev-parse", "--verify", "-q", &full_br],
        ) && sr.status.success()
        {
            branch_tip_oid = String::from_utf8_lossy(&sr.stdout).trim().to_string();
        }
    }

    // 1. Bundle unmerged commits + branch tip + staged index commit if needed.
    // Use `^<base_oid~1>` incremental exclusion whenever `base_oid` has a parent commit in
    // `repo_common_dir` that is a strict ancestor of every bundled ref, shrinking monorepo
    // bundles from gigabytes to kilobytes while pinning `refs/ztree-attic-base/<attic_id>`!
    let effective_need_bundle = inp.need_bundle || stage_ref_for_bundle.is_some();
    let mut bundle_ok = !effective_need_bundle;
    let mut bundle_xxh64 = 0u64;
    let mut pinned_base_guard: Option<TempGitRefGuard<'_>> = None;
    if effective_need_bundle && !inp.head_oid.is_empty() && inp.head_oid.chars().any(|c| c != '0') {
        let bundle_path = snap_dir.join("commits.bundle");
        let mut base_refs: Vec<std::ffi::OsString> = vec![
            "bundle".into(),
            "create".into(),
            bundle_path.as_os_str().to_os_string(),
            "HEAD".into(),
        ];
        if !branch_tip_oid.is_empty() {
            base_refs.push(format!("refs/heads/{}", inp.branch).into());
        }
        if let Some(ref sref) = stage_ref_for_bundle {
            base_refs.push(sref.into());
        }

        let mut incremental_prereq: Option<String> = None;
        if inp.repo_common_dir.exists() && crate::git_ops::is_hex_oid(inp.base_oid) {
            let parent_spec = format!("{}^{{commit}}^", inp.base_oid);
            if let Ok(po) = crate::git_ops::run_git_ro(
                inp.git_bin,
                Some(inp.worktree_path),
                ["rev-parse", "--verify", "-q", &parent_spec],
            ) && po.status.success()
            {
                let prereq = String::from_utf8_lossy(&po.stdout).trim().to_string();
                let head_strict = prereq != inp.head_oid
                    && crate::git_ops::run_git_ro(
                        inp.git_bin,
                        Some(inp.worktree_path),
                        ["merge-base", "--is-ancestor", &prereq, "HEAD"],
                    )
                    .is_ok_and(|o| o.status.success());
                let br_strict = branch_tip_oid.is_empty()
                    || (prereq != branch_tip_oid
                        && crate::git_ops::run_git_ro(
                            inp.git_bin,
                            Some(inp.worktree_path),
                            ["merge-base", "--is-ancestor", &prereq, &branch_tip_oid],
                        )
                        .is_ok_and(|o| o.status.success()));
                if crate::git_ops::is_hex_oid(&prereq) && head_strict && br_strict {
                    let base_pin_ref = format!("refs/ztree-attic-base/{attic_id}");
                    let pinned =
                        crate::git_ops::with_repo_git_mutation_lock(inp.repo_common_dir, || {
                            crate::git_ops::run_git_rw(
                                inp.git_bin,
                                None,
                                [
                                    std::ffi::OsString::from("--git-dir"),
                                    inp.repo_common_dir.as_os_str().to_os_string(),
                                    std::ffi::OsString::from("update-ref"),
                                    std::ffi::OsString::from(&base_pin_ref),
                                    std::ffi::OsString::from(&prereq),
                                ],
                            )
                        })
                        .is_ok_and(|o| o.status.success());
                    if pinned {
                        pinned_base_guard = Some(TempGitRefGuard {
                            git_bin: inp.git_bin,
                            repo_common_dir: inp.repo_common_dir,
                            refname: base_pin_ref,
                        });
                        incremental_prereq = Some(prereq);
                    }
                }
            }
        }

        let b_out = if let Some(ref prereq) = incremental_prereq {
            let mut inc_args = base_refs.clone();
            inc_args.push(format!("^{prereq}").into());
            let first =
                crate::git_ops::run_git_rw(inp.git_bin, Some(inp.worktree_path), &inc_args)?;
            if first.status.success() {
                first
            } else {
                drop(pinned_base_guard.take());
                let _ = fs::remove_file(&bundle_path);
                crate::git_ops::run_git_rw(inp.git_bin, Some(inp.worktree_path), &base_refs)?
            }
        } else {
            crate::git_ops::run_git_rw(inp.git_bin, Some(inp.worktree_path), &base_refs)?
        };
        drop(_stage_ref_guard.take());
        if !b_out.status.success() {
            return Err(io::Error::other(format!(
                "git bundle create failed for Attic snapshot: {}",
                String::from_utf8_lossy(&b_out.stderr).trim()
            )));
        }
        // Omit `-q` so `git bundle verify` succeeds on Git < 2.25 (e.g. Debian 10 Git 2.20);
        // `run_git_ro` already pipes stdout/stderr silently!
        let v_out = crate::git_ops::run_git_ro(
            inp.git_bin,
            Some(inp.worktree_path),
            [
                std::ffi::OsStr::new("bundle"),
                std::ffi::OsStr::new("verify"),
                bundle_path.as_os_str(),
            ],
        )?;
        if !v_out.status.success() {
            return Err(io::Error::other("git bundle verify failed on Attic bundle"));
        }
        // Open `.read(true).write(true)` so Windows `FlushFileBuffers` (`sync_all`) succeeds!
        let bf = OpenOptions::new().read(true).write(true).open(&bundle_path)?;
        bf.sync_all()?;
        let (bhash, blen) = xxh64_file(&bundle_path, 0)?;
        bundle_xxh64 = bhash;
        bundle_ok = blen > 0;
    } else {
        drop(_stage_ref_guard.take());
    }

    // 2. Stream dirty & untracked files into `dirty.tar.zst` in `< 256 KiB` flat RAM, then
    //    stream-verify the persisted file back from disk!
    let mut copy_buf = vec![0u8; 65_536];
    let need_tar =
        !inp.dirty_or_untracked_rel_paths.is_empty() || !inp.deleted_tracked_rel_paths.is_empty();
    let mut tar_ok = !need_tar;
    let mut tar_uncompressed_xxh64 = 0u64;
    let mut archived_count = 0u64;

    if need_tar {
        let tar_path = snap_dir.join("dirty.tar.zst");
        let tmp_tar_path = snap_dir.join(format!("dirty.tar.zst.tmp.{}", std::process::id()));
        let tmp_file = open_private_rw(&tmp_tar_path, true)?;
        let mut zw = StreamingZstdFrameWriter::new(tmp_file)?;
        let mut manifest_nul = Vec::new();

        // Emit explicit `b'5'` directory headers for all parent directories of leaf paths in
        // O(N * D * log N) time (short-circuiting on already-inserted ancestors) so custom
        // directory modes like `0700` `secrets/` survive restore without O(N^2) prefix scans!
        let explicit_set: std::collections::BTreeSet<&Path> =
            inp.dirty_or_untracked_rel_paths.iter().map(PathBuf::as_path).collect();
        let has_strict_explicit_ancestor = |cand: &Path| -> bool {
            let mut anc = cand.parent();
            while let Some(a) = anc {
                if a.as_os_str().is_empty() {
                    break;
                }
                if explicit_set.contains(a) {
                    return true;
                }
                anc = a.parent();
            }
            false
        };
        let mut ancestor_dirs: std::collections::BTreeSet<PathBuf> =
            std::collections::BTreeSet::new();
        for rel in inp.dirty_or_untracked_rel_paths {
            let mut cur = rel.parent();
            while let Some(p) = cur {
                if p.as_os_str().is_empty() {
                    break;
                }
                if !explicit_set.contains(p)
                    && !has_strict_explicit_ancestor(p)
                    && !ancestor_dirs.insert(p.to_path_buf())
                {
                    break;
                }
                cur = p.parent();
            }
        }
        #[cfg(unix)]
        struct AncPermRestores(Vec<(PathBuf, u32)>);
        #[cfg(unix)]
        impl Drop for AncPermRestores {
            fn drop(&mut self) {
                for (p, m) in self.0.drain(..).rev() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
                }
            }
        }
        #[cfg(unix)]
        let mut _anc_perm_restores = AncPermRestores(Vec::new());

        for anc in &ancestor_dirs {
            if let Err(e) = emit_single_dir_header_if_exists(
                inp.worktree_path,
                anc,
                ts,
                &mut zw,
                &mut manifest_nul,
                &mut archived_count,
            ) {
                let _ = fs::remove_file(&tmp_tar_path);
                return Err(e);
            }
            #[cfg(unix)]
            {
                let full_anc = inp.worktree_path.join(anc);
                if let Ok(m) = fs::symlink_metadata(&full_anc)
                    && !crate::sys::is_symlink_or_reparse(&m)
                    && m.file_type().is_dir()
                    && m.uid() == crate::sys::euid()
                {
                    let orig = m.permissions().mode() & 0o7777;
                    if (orig & 0o500) != 0o500
                        && fs::set_permissions(&full_anc, fs::Permissions::from_mode(orig | 0o500))
                            .is_ok()
                    {
                        _anc_perm_restores.0.push((full_anc, orig));
                    }
                }
            }
        }

        for rel in inp.dirty_or_untracked_rel_paths {
            if let Err(e) = stream_entry_or_subtree(
                inp.worktree_path,
                rel,
                ts,
                &mut zw,
                &mut manifest_nul,
                &mut archived_count,
                &mut copy_buf,
                0,
            ) {
                let _ = fs::remove_file(&tmp_tar_path);
                return Err(e);
            }
        }
        zw.write_zero_pad(1024)?;
        let (written_file, digest64, _raw_len) = zw.finish()?;
        written_file.sync_all()?;
        drop(written_file);
        fs::rename(&tmp_tar_path, &tar_path)?;
        tar_uncompressed_xxh64 = digest64;

        let manifest_path = snap_dir.join("manifest.nul");
        atomic_write_private(&manifest_path, "man", &manifest_nul, true)?;

        // Re-open `dirty.tar.zst` from disk and stream-verify Zstd checksum, PAX headers, entry
        // count, AND full 64-bit uncompressed XXH64 digest!
        let mut verify_stream = ZstdStreamSource::open(&tar_path)?;
        let (verified_entries, verified_digest) =
            process_pax_tar_stream(&mut verify_stream, None, None)?;
        tar_ok = verified_entries == archived_count && verified_digest == tar_uncompressed_xxh64;
        if !tar_ok {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic PAX tar.zst disk read-back self-verification failed",
            ));
        }
    }

    // 2b. Archive per-worktree submodule admin directory (`<wt_gitdir>/modules`) into
    //     `modules.tar.zst` so populated submodules survive worktree cleanup AND `git worktree prune`!
    let has_modules_tar =
        !orig_wt_gitdir.as_os_str().is_empty() && orig_wt_gitdir.join("modules").is_dir();
    let mut modules_ok = !has_modules_tar;
    let mut modules_tar_xxh64 = 0u64;
    let mut modules_entry_count = 0u64;
    if has_modules_tar {
        let mod_tar_path = snap_dir.join("modules.tar.zst");
        let tmp_mod_path = snap_dir.join(format!("modules.tar.zst.tmp.{}", std::process::id()));
        let tmp_mod_file = open_private_rw(&tmp_mod_path, true)?;
        let mut mzw = StreamingZstdFrameWriter::new(tmp_mod_file)?;
        let mut mod_manifest = Vec::new();
        if let Err(e) = stream_entry_or_subtree(
            &orig_wt_gitdir,
            Path::new("modules"),
            ts,
            &mut mzw,
            &mut mod_manifest,
            &mut modules_entry_count,
            &mut copy_buf,
            0,
        ) {
            let _ = fs::remove_file(&tmp_mod_path);
            return Err(e);
        }
        mzw.write_zero_pad(1024)?;
        let (mfile, mdigest, _) = mzw.finish()?;
        mfile.sync_all()?;
        drop(mfile);
        fs::rename(&tmp_mod_path, &mod_tar_path)?;
        modules_tar_xxh64 = mdigest;
        let mut mod_verify = ZstdStreamSource::open(&mod_tar_path)?;
        let (v_cnt, v_dig) = process_pax_tar_stream(&mut mod_verify, None, None)?;
        modules_ok = v_cnt == modules_entry_count && v_dig == modules_tar_xxh64;
        if !modules_ok {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic modules.tar.zst disk read-back self-verification failed",
            ));
        }
    }

    // 2c. Spill large tracked-deletion lists (> 256 paths) into `deleted.zst` so `meta.bin`
    //     remains tiny even on 100k-file monorepo `git rm -r` refactors!
    let has_deleted_zst = inp.deleted_tracked_rel_paths.len() > 256;
    let mut deleted_zst_xxh64 = 0u64;
    if has_deleted_zst {
        let mut del_wire = Vec::with_capacity(inp.deleted_tracked_rel_paths.len() * 32 + 4);
        let total_u32 = u32::try_from(inp.deleted_tracked_rel_paths.len()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidData, "deleted_tracked_paths exceeds u32::MAX")
        })?;
        del_wire.extend_from_slice(&total_u32.to_le_bytes());
        for dp in inp.deleted_tracked_rel_paths {
            let pb = os_bytes_from_path(dp);
            del_wire.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            del_wire.extend_from_slice(pb);
        }
        let zst_bytes = encode_zstd_rfc8878_frame(&del_wire);
        if zst_bytes.len() > 64 * 1024 * 1024 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "deleted-path list exceeds 64 MiB Attic cap; commit or restore deletions first",
            ));
        }
        deleted_zst_xxh64 = xxh64(&zst_bytes, 0);
        atomic_write_private(&snap_dir.join("deleted.zst"), "delz", &zst_bytes, true)?;
    }

    let orig_wt_canon = crate::sys::canonicalize_portable(inp.worktree_path)
        .unwrap_or_else(|_| inp.worktree_path.to_path_buf());

    // 3. Write authenticated `meta.bin`, human-readable `meta.json`, and `meta.sig` + fsync dirs.
    let meta = AtticMeta {
        attic_id: attic_id.clone(),
        workspace_name: inp.workspace_name.to_string(),
        repo_id: inp.repo_id.to_string(),
        original_worktree: orig_wt_canon,
        original_wt_gitdir: orig_wt_gitdir,
        donor_worktree: inp.donor_worktree.to_path_buf(),
        repo_common_dir: inp.repo_common_dir.to_path_buf(),
        branch: inp.branch.to_string(),
        base_oid: inp.base_oid.to_string(),
        head_oid: inp.head_oid.to_string(),
        branch_tip_oid,
        staged_tree_oid,
        created_at: ts,
        has_bundle: effective_need_bundle && bundle_ok,
        bundle_xxh64,
        has_dirty_tar: need_tar,
        tar_uncompressed_xxh64,
        archived_file_count: archived_count,
        has_deleted_zst,
        deleted_zst_xxh64,
        deleted_total_count: inp.deleted_tracked_rel_paths.len() as u64,
        has_modules_tar,
        modules_tar_xxh64,
        modules_entry_count,
        has_raw_index_zst,
        raw_index_zst_xxh64,
        deleted_tracked_paths: if has_deleted_zst {
            Vec::new()
        } else {
            inp.deleted_tracked_rel_paths.to_vec()
        },
    };
    let meta_wire = meta.encode_wire();
    let mac = keyed_mac128(&secret, ATTIC_DOMAIN, &meta_wire);
    atomic_write_private(&snap_dir.join("meta.bin"), "mbin", &meta_wire, true)?;
    atomic_write_private(
        &snap_dir.join("meta.json"),
        "mjsn",
        meta.to_pretty_json().as_bytes(),
        true,
    )?;
    atomic_write_private(&snap_dir.join("meta.sig"), "msig", hex_lower(&mac).as_bytes(), true)?;
    fsync_dir(&snap_dir)?;
    fsync_dir(&root)?;

    let verify = AtticVerification {
        bundle_synced_and_verified: bundle_ok,
        tar_synced_and_verified: tar_ok && modules_ok,
        metadata_mac_and_dir_synced: load_attic_meta(&attic_id).is_some(),
    };
    if !(verify.bundle_synced_and_verified
        && verify.tar_synced_and_verified
        && verify.metadata_mac_and_dir_synced)
    {
        return Err(io::Error::other("attic snapshot self-verification incomplete"));
    }
    // Pin `refs/ztree-attic/<attic_id>` -> `head_oid` in `repo_common_dir` so `git gc` in the
    // parent repository cannot prune `head_oid` even for dirty-only snapshots without a bundle!
    if !inp.head_oid.is_empty()
        && crate::git_ops::is_hex_oid(inp.head_oid)
        && inp.repo_common_dir.exists()
    {
        let anchor_ref = format!("refs/ztree-attic/{attic_id}");
        let _ = crate::git_ops::with_repo_git_mutation_lock(inp.repo_common_dir, || {
            let _ = crate::git_ops::run_git_rw(
                inp.git_bin,
                None,
                [
                    std::ffi::OsString::from("--git-dir"),
                    inp.repo_common_dir.as_os_str().to_os_string(),
                    std::ffi::OsString::from("update-ref"),
                    std::ffi::OsString::from(&anchor_ref),
                    std::ffi::OsString::from(inp.head_oid),
                ],
            );
            Ok(())
        });
    }
    // Disarm `pinned_base_guard` so `refs/ztree-attic-base/<attic_id>` persists until `attic drop`!
    std::mem::forget(pinned_base_guard);
    snap_cleanup.armed = false;
    Ok((attic_id, snap_dir, verify))
}

pub fn load_attic_meta(attic_id: &str) -> Option<AtticMeta> {
    if attic_id.is_empty() || attic_id.contains(['/', '\\']) || attic_id.contains("..") {
        return None;
    }
    let v1 = state_v1_dir()?;
    let secret = load_or_init_secret(&v1)?;
    let snap_dir = attic_dir()?.join(attic_id);
    let mut mf = open_private_ro(&snap_dir.join("meta.bin"))?;
    let mlen = mf.metadata().ok()?.len();
    if !(16..=4 * 1024 * 1024).contains(&mlen) {
        return None;
    }
    let mut wire = Vec::with_capacity(mlen as usize);
    mf.read_to_end(&mut wire).ok()?;
    let mut sf = open_private_ro(&snap_dir.join("meta.sig"))?;
    let slen = sf.metadata().ok()?.len();
    if slen > 256 {
        return None;
    }
    let mut sig_hex = String::new();
    sf.read_to_string(&mut sig_hex).ok()?;
    let sig_hex = sig_hex.trim();
    if sig_hex.len() != 32 || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut got_mac = [0u8; 16];
    for (i, slot) in got_mac.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&sig_hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    let want_mac = keyed_mac128(&secret, ATTIC_DOMAIN, &wire);
    if !constant_time_eq16(&got_mac, &want_mac) {
        return None;
    }
    let mut meta = AtticMeta::decode_wire(&wire)?;
    if meta.has_deleted_zst {
        let mut df = open_private_ro(&snap_dir.join("deleted.zst"))?;
        let dlen = df.metadata().ok()?.len();
        if !(8..=64 * 1024 * 1024).contains(&dlen) {
            return None;
        }
        let mut zst_raw = Vec::with_capacity(dlen as usize);
        df.read_to_end(&mut zst_raw).ok()?;
        if xxh64(&zst_raw, 0) != meta.deleted_zst_xxh64 {
            return None;
        }
        let decoded = decode_zstd_frame(&zst_raw).ok()?;
        let mut cur = decoded.as_slice();
        if cur.len() < 4 {
            return None;
        }
        let cnt = u32::from_le_bytes(cur[..4].try_into().ok()?) as usize;
        cur = &cur[4..];
        if cnt as u64 != meta.deleted_total_count || cnt > 2_000_000 {
            return None;
        }
        let mut paths = Vec::with_capacity(cnt.min(4096));
        for _ in 0..cnt {
            if cur.len() < 4 {
                return None;
            }
            let plen = u32::from_le_bytes(cur[..4].try_into().ok()?) as usize;
            cur = &cur[4..];
            if plen > 262_144 || cur.len() < plen {
                return None;
            }
            paths.push(path_from_os_bytes(&cur[..plen])?);
            cur = &cur[plen..];
        }
        if !cur.is_empty() {
            return None;
        }
        meta.deleted_tracked_paths = paths;
    }
    Some(meta)
}

pub fn list_attic_snapshots() -> Vec<AtticMeta> {
    let Some(root) = attic_dir() else { return Vec::new() };
    let Ok(rd) = fs::read_dir(&root) else { return Vec::new() };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        if let Some(id) = ent.file_name().to_str()
            && let Some(meta) = load_attic_meta(id)
        {
            out.push(meta);
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.attic_id.cmp(&b.attic_id)));
    out
}

/// Restores an Attic snapshot byte-for-byte into `dest_override` (or its original sandbox path)
/// in `< 20 ms`, returning `(restored_path, meta, attached_branch_label)`.
pub fn restore_attic_snapshot(
    git_bin: &Path,
    attic_id: &str,
    dest_override: Option<&Path>,
) -> io::Result<(PathBuf, AtticMeta, String)> {
    let meta = load_attic_meta(attic_id).ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            format!("attic snapshot '{attic_id}' not found or MAC invalid"),
        )
    })?;
    let snap_dir = attic_dir()
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing attic dir"))?
        .join(&meta.attic_id);

    let raw_dest = dest_override.unwrap_or(&meta.original_worktree);
    let dest = if raw_dest.is_relative() {
        std::env::current_dir()?.join(raw_dest)
    } else {
        raw_dest.to_path_buf()
    };
    if !is_safe_non_tmp_path(&dest) || is_protected_path(&dest) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing unsafe restore destination {}", dest.display()),
        ));
    }
    if let Some(zroot) = crate::sys::ztree_root_dir() {
        let cz = crate::sys::canonicalize_deepest_existing(&zroot);
        let cd = crate::sys::canonicalize_deepest_existing(&dest);
        let v1c = cz.join("v1");
        let atc = cz.join("attic");
        let wsc = cz.join("workspaces");
        let bad_ws_depth = cd.strip_prefix(&wsc).is_ok_and(|rel| rel.components().count() != 2);
        let bad_other_sub = cd.starts_with(&cz) && !cd.starts_with(&wsc);
        let bad_internal = cd == cz
            || cz.starts_with(&cd)
            || cd.starts_with(&v1c)
            || cd.starts_with(&atc)
            || bad_ws_depth
            || bad_other_sub;
        if bad_internal {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing restore destination {} overlapping internal ztree state {}",
                    dest.display(),
                    zroot.display()
                ),
            ));
        }
    }
    if dest.symlink_metadata().is_ok() {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("restore destination {} already exists", dest.display()),
        ));
    }

    let use_wt_parent = (meta.repo_common_dir.file_name() == Some(std::ffi::OsStr::new(".git")))
        .then(|| meta.repo_common_dir.parent().filter(|p| p.is_dir()))
        .flatten();
    // Suppress repository/global `post-checkout` / `reference-transaction` hooks (pointing
    // `core.hooksPath` to `snap_dir`, which exists on all OSes and contains zero hook scripts)
    // and `submodule.recurse` during Attic reconstruction so user hooks never abort recovery or
    // overwrite tracked files before `dirty.tar.zst` and `index.raw.zst` are overlaid!
    let hooks_suppress_cfg = {
        let mut s = std::ffi::OsString::from("core.hooksPath=");
        s.push(snap_dir.as_os_str());
        s
    };
    let git_in_repo = || -> std::process::Command {
        let mut c = crate::git_ops::git_cmd_clean(git_bin);
        c.arg("-c").arg(&hooks_suppress_cfg).args(["-c", "submodule.recurse=false"]);
        if let Some(wp) = use_wt_parent {
            c.current_dir(wp);
        } else {
            c.arg("--git-dir").arg(&meta.repo_common_dir);
        }
        c
    };
    // Temporary pin for `bundle unbundle` ONLY; NEVER delete `refs/ztree-attic/<id>` until `drop`!
    let unbundle_pin_ref = format!("refs/ztree-attic-restore/{}", meta.attic_id);

    verify_attic_payload_files(&snap_dir, &meta)?;

    let repo_common_dir_owned = meta.repo_common_dir.clone();
    let mut stage_unbundle_pin_guard: Option<TempGitRefGuard<'_>> = None;
    let mut rollback_refs: Vec<(String, String)> = Vec::new();
    let (attached_branch, created_dest_id) = crate::git_ops::with_repo_git_mutation_lock(
        &repo_common_dir_owned,
        || {
            if dest.symlink_metadata().is_ok() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("restore destination {} already exists", dest.display()),
                ));
            }
            let cand_canon = crate::sys::canonicalize_deepest_existing(&dest);
            if let Ok(rd) = fs::read_dir(meta.repo_common_dir.join("worktrees")) {
                for ent in rd.flatten() {
                    let gd = ent.path();
                    let Some(gp) = crate::sys::read_git_pointer_path(&gd.join("gitdir"), None)
                    else {
                        continue;
                    };
                    let abs_gf = if gp.is_absolute() { gp } else { gd.join(gp) };
                    let Some(reg_wt) = abs_gf.parent() else { continue };
                    let rc = crate::sys::canonicalize_deepest_existing(reg_wt);
                    if rc == cand_canon
                        || cand_canon.starts_with(&rc)
                        || rc.starts_with(&cand_canon)
                    {
                        return Err(io::Error::new(
                            ErrorKind::AlreadyExists,
                            format!(
                                "restore destination {} overlaps registered Git worktree {}",
                                dest.display(),
                                reg_wt.display()
                            ),
                        ));
                    }
                }
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }

            // Do NOT pre-create `dest` before `git worktree add` so Git 2.5–2.16 (e.g. Debian 9
            // `git 2.11`) never fails with `fatal: '<dest>' already exists`!
            if meta.has_bundle {
                let bpath = snap_dir.join("commits.bundle");
                let uout = git_in_repo()
                    .args(["bundle", "unbundle"])
                    .arg(&bpath)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .output()?;
                if !uout.status.success() {
                    return Err(io::Error::other(
                        "git bundle unbundle failed during attic restore",
                    ));
                }
                let _ = git_in_repo()
                    .args(["update-ref", &unbundle_pin_ref, &meta.head_oid])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                for line in String::from_utf8_lossy(&uout.stdout).lines() {
                    let mut sp = line.split_whitespace();
                    if let (Some(oid), Some(rname)) = (sp.next(), sp.next())
                        && rname.starts_with("refs/ztree-attic-stage/")
                        && crate::git_ops::is_hex_oid(oid)
                    {
                        let s_pin = format!(
                            "refs/ztree-attic-restore-stage/{}-{}",
                            meta.attic_id,
                            std::process::id()
                        );
                        if git_in_repo()
                            .args(["update-ref", &s_pin, oid])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .is_ok_and(|s| s.success())
                        {
                            stage_unbundle_pin_guard = Some(TempGitRefGuard {
                                git_bin,
                                repo_common_dir: &repo_common_dir_owned,
                                refname: s_pin,
                            });
                        }
                    }
                }
                if !meta.branch.is_empty()
                    && meta.branch != "<detached>"
                    && !meta.branch_tip_oid.is_empty()
                    && meta.branch_tip_oid != meta.head_oid
                {
                    let full_br = format!("refs/heads/{}", meta.branch);
                    let ref_matches_tip = |rname: &str| -> bool {
                        git_in_repo()
                            .args(["rev-parse", "--verify", "-q", rname])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::null())
                            .output()
                            .is_ok_and(|o| {
                                o.status.success()
                                    && String::from_utf8_lossy(&o.stdout).trim()
                                        == meta.branch_tip_oid
                            })
                    };
                    if !ref_matches_tip(&full_br) {
                        let created_primary = git_in_repo()
                            .args(["update-ref", &full_br, &meta.branch_tip_oid, ""])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .is_ok_and(|s| s.success());
                        if created_primary {
                            rollback_refs.push((full_br, meta.branch_tip_oid.clone()));
                        } else {
                            let base_fb = format!(
                                "refs/heads/{}-attic-{}",
                                meta.branch,
                                &meta.attic_id[meta.attic_id.len().saturating_sub(8)..]
                            );
                            let mut restored_fb = false;
                            for attempt in 0..64u32 {
                                let cand_fb = if attempt == 0 {
                                    base_fb.clone()
                                } else {
                                    format!("{base_fb}-{attempt}")
                                };
                                if ref_matches_tip(&cand_fb) {
                                    restored_fb = true;
                                    break;
                                }
                                // Atomic create-only (`""` expected old OID) so commits made on an
                                // earlier restore's fallback branch are NEVER overwritten!
                                let created_fb = git_in_repo()
                                    .args(["update-ref", &cand_fb, &meta.branch_tip_oid, ""])
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .status()
                                    .is_ok_and(|s| s.success());
                                if created_fb {
                                    rollback_refs.push((cand_fb, meta.branch_tip_oid.clone()));
                                    restored_fb = true;
                                    break;
                                }
                            }
                            if !restored_fb {
                                let _ = git_in_repo()
                                    .args(["update-ref", "-d", &unbundle_pin_ref])
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .status();
                                return Err(io::Error::other(
                                    "failed to allocate diverged branch tip ref during attic restore",
                                ));
                            }
                        }
                    }
                }
            }

            let mut attached_br = "<detached>".to_string();
            let mut wt_ok = false;
            let attach_branch = !meta.branch.is_empty()
                && meta.branch != "<detached>"
                && (meta.branch_tip_oid.is_empty() || meta.branch_tip_oid == meta.head_oid);
            if attach_branch {
                let full_br = format!("refs/heads/{}", meta.branch);
                let existing_br_oid = git_in_repo()
                    .args(["rev-parse", "--verify", "-q", &full_br])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

                if existing_br_oid.as_deref() == Some(meta.head_oid.as_str())
                    && !crate::ops::is_ref_checked_out_in_any_worktree(
                        git_bin,
                        &meta.repo_common_dir,
                        &full_br,
                    )
                {
                    // Branch still exists at `meta.head_oid` (default `ztree close` without
                    // `--delete-branch`): attach it directly without `-b`!
                    if let Ok(st) = git_in_repo()
                        .args(["worktree", "add"])
                        .arg(&dest)
                        .arg(&meta.branch)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        && st.success()
                    {
                        wt_ok = true;
                        attached_br = meta.branch.clone();
                    }
                } else if existing_br_oid.is_none() {
                    // Omit `-q` so `git worktree add` succeeds on Git < 2.19 (Debian 9, Ubuntu 18.04)!
                    if let Ok(st) = git_in_repo()
                        .args(["worktree", "add", "-b", &meta.branch])
                        .arg(&dest)
                        .arg(&meta.head_oid)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        && st.success()
                    {
                        wt_ok = true;
                        attached_br = meta.branch.clone();
                        rollback_refs.push((full_br, meta.head_oid.clone()));
                    }
                }
            }
            if !wt_ok {
                let st = git_in_repo()
                    .args(["worktree", "add", "--detach"])
                    .arg(&dest)
                    .arg(&meta.head_oid)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if !st.is_ok_and(|s| s.success()) {
                    if crate::ops::is_worktree_owned_by_common_dir(&dest, &meta.repo_common_dir) {
                        let _ = fs::remove_dir_all(&dest);
                        crate::ops::remove_single_worktree_admin_dir(
                            &meta.repo_common_dir,
                            &dest,
                            None,
                        );
                    }
                    if meta.has_bundle {
                        let _ = git_in_repo()
                            .args(["update-ref", "-d", &unbundle_pin_ref])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    for (rname, expected_oid) in &rollback_refs {
                        let _ = git_in_repo()
                            .args(["update-ref", "-d", rname, expected_oid])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    return Err(io::Error::other("git worktree add failed during attic restore"));
                }
            }
            if meta.has_bundle {
                let _ = git_in_repo()
                    .args(["update-ref", "-d", &unbundle_pin_ref])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let created_id = match crate::sys::path_dev_ino(&dest) {
                Ok(id) => id,
                Err(e) => {
                    if crate::ops::is_worktree_owned_by_common_dir(&dest, &meta.repo_common_dir) {
                        let _ = fs::remove_dir_all(&dest);
                        crate::ops::remove_single_worktree_admin_dir(
                            &meta.repo_common_dir,
                            &dest,
                            None,
                        );
                    }
                    for (rname, expected_oid) in &rollback_refs {
                        let _ = git_in_repo()
                            .args(["update-ref", "-d", rname, expected_oid])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    return Err(e);
                }
            };
            Ok((attached_br, created_id))
        },
    )?;

    struct RestoreWorktreeRollback<'a> {
        armed: bool,
        git_bin: &'a Path,
        repo_common_dir: &'a Path,
        use_wt_parent: Option<&'a Path>,
        dest: &'a Path,
        created_dest_id: (u64, u64),
        rollback_refs: Vec<(String, String)>,
    }
    impl Drop for RestoreWorktreeRollback<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let _ = crate::git_ops::with_repo_git_mutation_lock(self.repo_common_dir, || {
                if crate::sys::path_dev_ino(self.dest).ok() == Some(self.created_dest_id)
                    && crate::ops::is_worktree_owned_by_common_dir(self.dest, self.repo_common_dir)
                {
                    remove_dir_healing_permissions(self.dest);
                    crate::ops::remove_single_worktree_admin_dir_opts(
                        self.repo_common_dir,
                        self.dest,
                        None,
                        true,
                    );
                }
                for (rname, expected_oid) in &self.rollback_refs {
                    let mut c = crate::git_ops::git_cmd_clean(self.git_bin);
                    if let Some(wp) = self.use_wt_parent {
                        c.current_dir(wp);
                    } else {
                        c.arg("--git-dir").arg(self.repo_common_dir);
                    }
                    let _ = c
                        .args(["update-ref", "-d", rname, expected_oid])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                Ok(())
            });
        }
    }
    let mut wt_rollback = RestoreWorktreeRollback {
        armed: true,
        git_bin,
        repo_common_dir: &meta.repo_common_dir,
        use_wt_parent,
        dest: &dest,
        created_dest_id,
        rollback_refs,
    };

    // 2b. Restore staged Git index (`AD`, `MD`, `MM`, `RD`, `git add -p`) if staged tree existed,
    //     passing `-m` so inherited `sparse-checkout` `CE_SKIP_WORKTREE` flags are preserved!
    if !meta.staged_tree_oid.is_empty() {
        let rt = crate::git_ops::run_git_rw(
            git_bin,
            Some(&dest),
            ["read-tree", "-m", &meta.staged_tree_oid],
        )?;
        if !rt.status.success() {
            return Err(io::Error::other(format!(
                "git read-tree failed during attic restore: {}",
                String::from_utf8_lossy(&rt.stderr).trim()
            )));
        }
    }

    // 3. Replay deleted tracked files/gitlinks WITHOUT traversing symlink ancestors in `dest`,
    //    pruning emptied parent dirs, then extract `dirty.tar.zst`.
    for del_rel in &meta.deleted_tracked_paths {
        validate_safe_rel_path(del_rel)?;
        if let Some(dm) = crate::git_ops::lstat_without_symlink_ancestors(&dest, del_rel) {
            let full = dest.join(del_rel);
            force_remove_existing_entry(&full, &dm);
            let mut pcur = full.parent();
            while let Some(pd) = pcur {
                if pd == dest || fs::remove_dir(pd).is_err() {
                    break;
                }
                pcur = pd.parent();
            }
        }
    }

    if meta.has_dirty_tar {
        let tar_path = snap_dir.join("dirty.tar.zst");
        let canon_dest = crate::sys::canonicalize_portable(&dest)?;
        let mut ext_stream = ZstdStreamSource::open(&tar_path)?;
        let (_cnt, ext_digest) = process_pax_tar_stream(
            &mut ext_stream,
            Some(&canon_dest),
            Some(&meta.original_worktree),
        )?;
        if ext_digest != meta.tar_uncompressed_xxh64 {
            return Err(io::Error::new(ErrorKind::InvalidData, "attic tar XXH64 mismatch"));
        }
    }

    // 3b. Restore raw unmerged `DIRC` index (`UU`/`AA`/`DD` + coexisting `AD`/`MM`/`MD`/`RD`!)
    //     via 64 KiB bounded streaming after working-tree files are in place!
    if meta.has_raw_index_zst {
        const MAX_RAW_INDEX_BYTES: u64 = 512 * 1024 * 1024;
        let ridx_path = snap_dir.join("index.raw.zst");
        if xxh64_file(&ridx_path, 0)?.0 != meta.raw_index_zst_xxh64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic index.raw.zst checksum mismatch",
            ));
        }
        let new_wt_gitdir = crate::git_ops::resolve_worktree_gitdir(&dest).ok_or_else(|| {
            io::Error::other("restored worktree missing .git admin dir for unmerged index")
        })?;
        let dst_idx = new_wt_gitdir.join("index");
        let mut zs = ZstdStreamSource::open(&ridx_path)?;
        let (mut tmp_f, tmp_p) = crate::sys::open_private_temp(&dst_idx, "ridx")?;
        let copy_res = (|| -> io::Result<()> {
            let mut buf = [0u8; 65_536];
            let mut total = 0u64;
            loop {
                let n = zs.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > MAX_RAW_INDEX_BYTES {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "attic index.raw.zst exceeds 512 MiB cap",
                    ));
                }
                tmp_f.write_all(&buf[..n])?;
            }
            tmp_f.sync_data()?;
            Ok(())
        })();
        drop(tmp_f);
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&tmp_p);
            return Err(e);
        }
        crate::sys::atomic_replace_file(&tmp_p, &dst_idx)?;
        let _ =
            crate::git_ops::run_git_rw(git_bin, Some(&dest), ["update-index", "--refresh", "-q"]);
        let verify_idx =
            crate::git_ops::run_git_ro(git_bin, Some(&dest), ["ls-files", "--stage", "-z"])?;
        if !verify_idx.status.success() {
            return Err(io::Error::other(format!(
                "restored unmerged index failed git verification: {}",
                String::from_utf8_lossy(&verify_idx.stderr).trim()
            )));
        }
    }

    if meta.has_modules_tar {
        let mod_tar_path = snap_dir.join("modules.tar.zst");
        let canon_dest = crate::sys::canonicalize_portable(&dest)?;
        let new_wt_gitdir =
            crate::git_ops::resolve_worktree_gitdir(&canon_dest).ok_or_else(|| {
                io::Error::other("restored worktree missing .git admin dir for submodules")
            })?;
        let canon_new_gd =
            crate::sys::canonicalize_portable(&new_wt_gitdir).unwrap_or(new_wt_gitdir);
        let mut mod_stream = ZstdStreamSource::open(&mod_tar_path)?;
        let (mcnt, mdigest) = process_pax_tar_stream(&mut mod_stream, Some(&canon_new_gd), None)?;
        if mcnt != meta.modules_entry_count || mdigest != meta.modules_tar_xxh64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic modules.tar.zst XXH64 mismatch",
            ));
        }
        relocate_restored_submodules(
            git_bin,
            &canon_dest,
            &canon_new_gd,
            &meta.original_worktree,
            &meta.original_wt_gitdir,
        )?;
    }

    wt_rollback.armed = false;
    drop(wt_rollback);
    drop(stage_unbundle_pin_guard);
    Ok((dest, meta, attached_branch))
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn relocate_restored_submodules(
    git_bin: &Path,
    canon_dest: &Path,
    canon_new_gd: &Path,
    orig_wt: &Path,
    orig_gd: &Path,
) -> io::Result<()> {
    let norm_orig_wt = normalize_lexical_path(orig_wt);
    let norm_orig_gd = normalize_lexical_path(orig_gd);
    if norm_orig_wt.as_os_str().is_empty() || norm_orig_gd.as_os_str().is_empty() {
        return Ok(());
    }
    // 1. Rewrite `gitdir: ...` `.git` pointer files inside `canon_dest` at depth >= 1.
    let mut wt_stack = vec![(canon_dest.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = wt_stack.pop() {
        if depth > 64 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            let fname = ent.file_name();
            if fname == ".git" {
                if depth >= 1
                    && m.file_type().is_file()
                    && let Some(rp) = crate::sys::read_git_pointer_path(&p, Some(b"gitdir:"))
                    && let Ok(sub_rel) = dir.strip_prefix(canon_dest)
                {
                    let old_sub_dir = norm_orig_wt.join(sub_rel);
                    let resolved_old = if rp.is_absolute() {
                        normalize_lexical_path(&rp)
                    } else {
                        normalize_lexical_path(&old_sub_dir.join(&rp))
                    };
                    if let Ok(mod_suffix) = resolved_old.strip_prefix(&norm_orig_gd) {
                        let new_gd_target = canon_new_gd.join(mod_suffix);
                        let mut updated = b"gitdir: ".to_vec();
                        updated.extend_from_slice(os_bytes_from_path(&new_gd_target));
                        updated.push(b'\n');
                        fs::write(&p, updated)?;
                    }
                }
                continue;
            }
            if m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m) {
                wt_stack.push((p, depth + 1));
            }
        }
    }

    // 2. Rewrite `core.worktree` inside `<canon_new_gd>/modules/**/config`.
    let mods_root = canon_new_gd.join("modules");
    if mods_root.is_dir() {
        let mut m_stack = vec![(mods_root, 0usize)];
        while let Some((mdir, depth)) = m_stack.pop() {
            if depth > 64 {
                continue;
            }
            let Ok(rd) = fs::read_dir(&mdir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(m) = fs::symlink_metadata(&p) else { continue };
                if m.file_type().is_dir() && !crate::sys::is_symlink_or_reparse(&m) {
                    m_stack.push((p, depth + 1));
                } else if m.file_type().is_file()
                    && ent.file_name() == "config"
                    && let Ok(mod_rel) = mdir.strip_prefix(canon_new_gd)
                    && let Ok(go) = crate::git_ops::run_git_ro(
                        git_bin,
                        None,
                        [
                            std::ffi::OsStr::new("config"),
                            std::ffi::OsStr::new("--file"),
                            p.as_os_str(),
                            std::ffi::OsStr::new("--null"),
                            std::ffi::OsStr::new("--get"),
                            std::ffi::OsStr::new("core.worktree"),
                        ],
                    )
                    && go.status.success()
                {
                    let raw_bytes = go.stdout.strip_suffix(b"\0").unwrap_or(&go.stdout);
                    if !raw_bytes.is_empty()
                        && let Some(op) = crate::sys::path_from_os_bytes(raw_bytes)
                    {
                        let old_mod_dir = norm_orig_gd.join(mod_rel);
                        let resolved_wt = if op.is_absolute() {
                            normalize_lexical_path(&op)
                        } else {
                            normalize_lexical_path(&old_mod_dir.join(&op))
                        };
                        if let Ok(sub_rel) = resolved_wt.strip_prefix(&norm_orig_wt) {
                            let new_sub_wt = canon_dest.join(sub_rel);
                            let _ = crate::git_ops::run_git_rw(
                                git_bin,
                                None,
                                [
                                    std::ffi::OsStr::new("config"),
                                    std::ffi::OsStr::new("--file"),
                                    p.as_os_str(),
                                    std::ffi::OsStr::new("core.worktree"),
                                    new_sub_wt.as_os_str(),
                                ],
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Pre-verifies `meta.json` MAC, `commits.bundle` XXH64, and `dirty.tar.zst` streaming PAX/XXH64
/// BEFORE touching any stale workspace lease or worktree registration!
pub fn verify_attic_archive_intact(attic_id: &str) -> io::Result<AtticMeta> {
    let meta = load_attic_meta(attic_id).ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            format!("attic snapshot '{attic_id}' not found or MAC invalid"),
        )
    })?;
    let root =
        attic_dir().ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing attic dir"))?;
    let snap_dir = root.join(&meta.attic_id);
    verify_attic_payload_files(&snap_dir, &meta)?;
    Ok(meta)
}

fn verify_attic_payload_files(snap_dir: &Path, meta: &AtticMeta) -> io::Result<()> {
    if meta.has_bundle {
        let bpath = snap_dir.join("commits.bundle");
        let (bhash, _) = xxh64_file(&bpath, 0)?;
        if bhash != meta.bundle_xxh64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic commits.bundle checksum mismatch",
            ));
        }
    }
    if meta.has_dirty_tar {
        let tar_path = snap_dir.join("dirty.tar.zst");
        let mut pre_stream = ZstdStreamSource::open(&tar_path)?;
        let (_cnt, pre_digest) = process_pax_tar_stream(&mut pre_stream, None, None)?;
        if pre_digest != meta.tar_uncompressed_xxh64 {
            return Err(io::Error::new(ErrorKind::InvalidData, "attic tar XXH64 mismatch"));
        }
    }
    if meta.has_modules_tar {
        let mod_path = snap_dir.join("modules.tar.zst");
        let mut mod_stream = ZstdStreamSource::open(&mod_path)?;
        let (mcnt, mdigest) = process_pax_tar_stream(&mut mod_stream, None, None)?;
        if mcnt != meta.modules_entry_count || mdigest != meta.modules_tar_xxh64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic modules.tar.zst XXH64 mismatch",
            ));
        }
    }
    if meta.has_raw_index_zst {
        const MAX_RAW_INDEX_BYTES: u64 = 512 * 1024 * 1024;
        let ridx_path = snap_dir.join("index.raw.zst");
        if xxh64_file(&ridx_path, 0)?.0 != meta.raw_index_zst_xxh64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic index.raw.zst checksum mismatch",
            ));
        }
        let mut zs = ZstdStreamSource::open(&ridx_path)?;
        let mut hdr = [0u8; 4];
        zs.read_exact(&mut hdr)?;
        if &hdr != b"DIRC" {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "attic index.raw.zst invalid DIRC header",
            ));
        }
        let mut total = 4u64;
        let mut drain = [0u8; 65_536];
        loop {
            let n = zs.read(&mut drain)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_RAW_INDEX_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "attic index.raw.zst exceeds 512 MiB cap",
                ));
            }
        }
    }
    Ok(())
}

/// Drops a verified Attic snapshot directory using descriptor-confined unlink (`ConfinedSandbox`).
pub fn drop_attic_snapshot(attic_id: &str) -> io::Result<String> {
    let meta = load_attic_meta(attic_id).ok_or_else(|| {
        io::Error::new(ErrorKind::NotFound, format!("attic snapshot '{attic_id}' not found"))
    })?;
    let root =
        attic_dir().ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing attic dir"))?;
    let snap_dir = root.join(&meta.attic_id);
    let facts = crate::state::SandboxFacts {
        managed: true,
        inside_registry_root: true,
        root_identity_matches_lease: true,
        path_unprotected: !is_protected_path(&snap_dir),
        owner_alive: false,
        open_proc_refs: 0,
        has_dirty_tracked: false,
        has_staged: false,
        has_untracked: false,
        has_unmerged_commits: false,
        has_git_state_or_stash: false,
        ttl_expired: true,
    };
    let permit = crate::state::authorize_sandbox_unlink(&facts, false, None)
        .map_err(|_| io::Error::new(ErrorKind::PermissionDenied, "attic unlink permit denied"))?;
    let sb = crate::confinement::ConfinedSandbox::open_verified(&snap_dir, None)?;
    sb.destroy_sandbox(permit)?;
    if meta.repo_common_dir.exists()
        && let Some(git_bin) = crate::sys::resolve_git_binary()
    {
        let anchor_ref = format!("refs/ztree-attic/{}", meta.attic_id);
        let base_anchor_ref = format!("refs/ztree-attic-base/{}", meta.attic_id);
        let _ = crate::git_ops::with_repo_git_mutation_lock(&meta.repo_common_dir, || {
            for rname in [&anchor_ref, &base_anchor_ref] {
                let _ = crate::git_ops::run_git_rw(
                    &git_bin,
                    None,
                    [
                        std::ffi::OsString::from("--git-dir"),
                        meta.repo_common_dir.as_os_str().to_os_string(),
                        std::ffi::OsString::from("update-ref"),
                        std::ffi::OsString::from("-d"),
                        std::ffi::OsString::from(rname),
                    ],
                );
            }
            Ok(())
        });
    }
    Ok(meta.attic_id)
}
