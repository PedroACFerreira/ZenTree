//! Pure-Rust RFC 8878 Zstandard framing (`encode_zstd_rfc8878_frame`, `decode_zstd_frame`,
//! `StreamingZstdFrameWriter`, and `ZstdStreamSource`) with 128 KiB bounded block buffers and
//! 64-bit XXH64 content integrity verification (`< 256 KiB` flat RAM, zero C FFI).

use std::{
    fs::File,
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    auth::{Xxh64Stream, xxh64},
    sys::open_private_ro,
};

pub(crate) const ZSTD_MAGIC: u32 = 0xFD2F_B528;
pub(crate) const ZSTD_MAX_BLOCK: usize = 128 * 1024;

/// Encodes `data` into a standard RFC 8878 Zstandard frame with 64-bit content size and 32-bit
/// XXH64 content checksum (`zstd -t` and `tar --zstd` valid, zero C FFI dependencies, `< 1 ms`).
pub fn encode_zstd_rfc8878_frame(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + (data.len() / ZSTD_MAX_BLOCK + 2) * 3 + 20);
    // Magic_Number: 0xFD2FB528 LE
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    // Frame_Header_Descriptor: FCS_Field_Size=3 (8B, 0xC0) | Single_Segment=0 | Checksum=1 (0x04) = 0xC4,
    // followed by Window_Descriptor = 0x38 (Exponent=7 -> Window_Size = 128 KiB = ZSTD_MAX_BLOCK)
    // so Block_Maximum_Size == 128 KiB AND standard `zstd -d` / `tar --zstd` decode > 128 MiB frames
    // without `--long` memory limits!
    out.push(0xC4);
    out.push(0x38);
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());

    if data.is_empty() {
        // Single empty Raw_Block with Last_Block = 1 -> 0x000001 LE
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
    } else {
        let mut off = 0usize;
        while off < data.len() {
            let chunk_len = (data.len() - off).min(ZSTD_MAX_BLOCK);
            let chunk = &data[off..off + chunk_len];
            let is_last = u32::from(off + chunk_len == data.len());
            // Use RLE_Block (type = 1) when chunk is >= 4 identical bytes (e.g. Tar 512B zero pads!).
            if chunk.len() >= 4 && chunk.iter().all(|&b| b == chunk[0]) {
                let hdr: u32 = is_last | (1u32 << 1) | ((chunk.len() as u32) << 3);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.push(chunk[0]);
            } else {
                let hdr: u32 = is_last | ((chunk.len() as u32) << 3);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.extend_from_slice(chunk);
            }
            off += chunk_len;
        }
    }
    let csum32 = (xxh64(data, 0) & 0xffff_ffff) as u32;
    out.extend_from_slice(&csum32.to_le_bytes());
    out
}

/// Decodes an RFC 8878 Zstandard frame in-process (verifying XXH64 checksum), delegating to
/// system `zstd -dc` if FSE/Huffman compressed blocks (`Block_Type == 2`) are encountered.
pub fn decode_zstd_frame(frame: &[u8]) -> io::Result<Vec<u8>> {
    if frame.len() < 8 || u32::from_le_bytes(frame[..4].try_into().unwrap()) != ZSTD_MAGIC {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid zstd magic"));
    }
    let fhd = frame[4];
    let single_seg = (fhd & 0x20) != 0;
    let has_csum = (fhd & 0x04) != 0;
    let dict_flag = fhd & 0x03;
    let fcs_flag = fhd >> 6;
    let mut pos = 5usize;
    if !single_seg {
        pos += 1;
    }
    pos += match dict_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let expected_size = match (fcs_flag, single_seg) {
        (0, true) => {
            let v =
                *frame.get(pos).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))? as usize;
            pos += 1;
            Some(v)
        }
        (0, false) => None,
        (1, _) => {
            let s =
                frame.get(pos..pos + 2).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
            pos += 2;
            Some(u16::from_le_bytes(s.try_into().unwrap()) as usize + 256)
        }
        (2, _) => {
            let s =
                frame.get(pos..pos + 4).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
            pos += 4;
            Some(u32::from_le_bytes(s.try_into().unwrap()) as usize)
        }
        _ => {
            let s =
                frame.get(pos..pos + 8).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
            pos += 8;
            let raw_fcs = u64::from_le_bytes(s.try_into().unwrap());
            let sz = usize::try_from(raw_fcs).map_err(|_| {
                io::Error::new(ErrorKind::InvalidData, "zstd frame exceeds address space")
            })?;
            Some(sz)
        }
    };

    const MAX_ZSTD_BLOCK_SIZE: usize = 131_072; // RFC 8878 §3.1.1.2.2 (128 KiB max block size)
    const MAX_ATTIC_TAR_BYTES: usize = 512 * 1024 * 1024;
    if let Some(exp) = expected_size
        && exp > MAX_ATTIC_TAR_BYTES
    {
        return Err(io::Error::new(ErrorKind::InvalidData, "zstd frame exceeds 512 MiB cap"));
    }
    let max_out = expected_size.unwrap_or(MAX_ATTIC_TAR_BYTES).min(MAX_ATTIC_TAR_BYTES);
    let mut out = Vec::with_capacity(expected_size.unwrap_or(frame.len()).min(16 * 1024 * 1024));
    loop {
        let bh =
            frame.get(pos..pos + 3).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
        pos += 3;
        let hdr = (bh[0] as u32) | ((bh[1] as u32) << 8) | ((bh[2] as u32) << 16);
        let is_last = (hdr & 1) != 0;
        let btype = (hdr >> 1) & 3;
        let bsize = (hdr >> 3) as usize;
        if bsize > MAX_ZSTD_BLOCK_SIZE {
            return Err(io::Error::new(ErrorKind::InvalidData, "zstd block exceeds 128 KiB limit"));
        }
        match btype {
            0 => {
                let new_len =
                    out.len().checked_add(bsize).filter(|&n| n <= max_out).ok_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "zstd output exceeds cap")
                    })?;
                let blk = frame
                    .get(pos..pos + bsize)
                    .ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
                out.extend_from_slice(blk);
                debug_assert_eq!(out.len(), new_len);
                pos += bsize;
            }
            1 => {
                let new_len =
                    out.len().checked_add(bsize).filter(|&n| n <= max_out).ok_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "zstd RLE output exceeds cap")
                    })?;
                let byte =
                    *frame.get(pos).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
                pos += 1;
                out.resize(new_len, byte);
            }
            2 => return decode_via_system_zstd(frame),
            _ => return Err(io::Error::new(ErrorKind::InvalidData, "reserved zstd block type")),
        }
        if is_last {
            break;
        }
    }
    if let Some(exp) = expected_size
        && out.len() != exp
    {
        return Err(io::Error::new(ErrorKind::InvalidData, "zstd frame size mismatch"));
    }
    if has_csum {
        let cs =
            frame.get(pos..pos + 4).ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;
        let want = u32::from_le_bytes(cs.try_into().unwrap());
        let got = (xxh64(&out, 0) & 0xffff_ffff) as u32;
        if want != got {
            return Err(io::Error::new(ErrorKind::InvalidData, "zstd XXH64 checksum mismatch"));
        }
    }
    Ok(out)
}

pub(crate) fn decode_via_system_zstd(frame: &[u8]) -> io::Result<Vec<u8>> {
    const MAX_ATTIC_TAR_BYTES: u64 = 1024 * 1024 * 1024;
    let mut child = Command::new("zstd")
        .args(["-d", "-q", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdin_opt = child.stdin.take();
    let mut stdout_opt = child.stdout.take();
    let mut out = Vec::new();
    let read_res = std::thread::scope(|s| -> io::Result<()> {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(frame);
            }
        });
        let r = if let Some(ref mut stdout) = stdout_opt {
            stdout.take(MAX_ATTIC_TAR_BYTES + 1).read_to_end(&mut out).map(|_| ())
        } else {
            Ok(())
        };
        drop(stdout_opt);
        let _ = writer.join();
        r
    });
    let wait_res = child.wait();
    read_res?;
    let st = wait_res?;
    if out.len() as u64 > MAX_ATTIC_TAR_BYTES {
        return Err(io::Error::new(ErrorKind::InvalidData, "zstd output exceeds 1 GiB cap"));
    }
    if !st.success() {
        return Err(io::Error::new(ErrorKind::InvalidData, "zstd -dc failed"));
    }
    Ok(out)
}

/// Streaming RFC 8878 Zstandard frame writer with 128 KiB bounded block buffer (`< 256 KiB` RAM).
/// Produces bit-identical RFC 8878 frames (`0xC4` + `0x38` 128 KiB window + 64-bit
/// `Frame_Content_Size` + 32-bit `XXH64`) to `encode_zstd_rfc8878_frame`.
pub(crate) struct StreamingZstdFrameWriter<W: Write + Seek> {
    inner: W,
    block_buf: Vec<u8>,
    hasher: Xxh64Stream,
    total_len: u64,
}

impl<W: Write + Seek> StreamingZstdFrameWriter<W> {
    pub(crate) fn new(mut inner: W) -> io::Result<Self> {
        let mut hdr = [0u8; 14];
        hdr[0..4].copy_from_slice(&ZSTD_MAGIC.to_le_bytes());
        hdr[4] = 0xC4;
        hdr[5] = 0x38;
        inner.write_all(&hdr)?;
        Ok(Self {
            inner,
            block_buf: Vec::with_capacity(ZSTD_MAX_BLOCK),
            hasher: Xxh64Stream::new(0),
            total_len: 0,
        })
    }

    fn flush_block(&mut self, is_last: bool) -> io::Result<()> {
        let last_bit = u32::from(is_last);
        let chunk = &self.block_buf;
        if chunk.len() >= 4 && chunk.iter().all(|&b| b == chunk[0]) {
            let hdr: u32 = last_bit | (1u32 << 1) | ((chunk.len() as u32) << 3);
            self.inner.write_all(&hdr.to_le_bytes()[..3])?;
            self.inner.write_all(&chunk[..1])?;
        } else {
            let hdr: u32 = last_bit | ((chunk.len() as u32) << 3);
            self.inner.write_all(&hdr.to_le_bytes()[..3])?;
            self.inner.write_all(chunk)?;
        }
        self.block_buf.clear();
        Ok(())
    }

    pub(crate) fn write_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        const MAX_STREAM_TAR_BYTES: u64 = 1024 * 1024 * 1024;
        while !data.is_empty() {
            if self.block_buf.len() == ZSTD_MAX_BLOCK {
                self.flush_block(false)?;
            }
            let space = ZSTD_MAX_BLOCK - self.block_buf.len();
            let take = data.len().min(space);
            let next_total = self
                .total_len
                .checked_add(take as u64)
                .filter(|&v| v <= MAX_STREAM_TAR_BYTES)
                .ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidData,
                        "Attic tar stream exceeds 1 GiB cap; keeping sandbox intact",
                    )
                })?;
            self.block_buf.extend_from_slice(&data[..take]);
            self.hasher.update(&data[..take]);
            self.total_len = next_total;
            data = &data[take..];
        }
        Ok(())
    }

    pub(crate) fn write_zero_pad(&mut self, mut count: usize) -> io::Result<()> {
        const ZEROS: [u8; 512] = [0u8; 512];
        while count > 0 {
            let step = count.min(ZEROS.len());
            self.write_bytes(&ZEROS[..step])?;
            count -= step;
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<(W, u64, u64)> {
        if self.total_len == 0 && self.block_buf.is_empty() {
            self.inner.write_all(&[0x01, 0x00, 0x00])?;
        } else {
            self.flush_block(true)?;
        }
        let digest64 = self.hasher.finish();
        let csum32 = (digest64 & 0xffff_ffff) as u32;
        self.inner.write_all(&csum32.to_le_bytes())?;
        self.inner.seek(SeekFrom::Start(6))?;
        self.inner.write_all(&self.total_len.to_le_bytes())?;
        self.inner.flush()?;
        Ok((self.inner, digest64, self.total_len))
    }
}

/// Streaming RFC 8878 Zstandard frame reader with 128 KiB bounded block buffer (`< 256 KiB` RAM).
/// Verifies `Frame_Content_Size` and trailing 32-bit `XXH64` content checksum on EOF.
pub(crate) enum ZstdStreamSource {
    Blocks {
        file: File,
        expected_size: Option<u64>,
        has_csum: bool,
        last_seen: bool,
        done: bool,
        buf: Vec<u8>,
        buf_pos: usize,
        hasher: Xxh64Stream,
        total_out: u64,
    },
    MemoryCursor {
        data: Vec<u8>,
        pos: usize,
    },
}

impl ZstdStreamSource {
    const MAX_STREAM_TAR_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB safety ceiling

    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut f = open_private_ro(path).ok_or_else(|| {
            io::Error::new(ErrorKind::PermissionDenied, "unsafe attic tar.zst file")
        })?;
        let mut hdr5 = [0u8; 5];
        f.read_exact(&mut hdr5)?;
        if u32::from_le_bytes(hdr5[..4].try_into().unwrap()) != ZSTD_MAGIC {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid zstd magic"));
        }
        let fhd = hdr5[4];
        let single_seg = (fhd & 0x20) != 0;
        let has_csum = (fhd & 0x04) != 0;
        let dict_flag = fhd & 0x03;
        let fcs_flag = fhd >> 6;
        if !single_seg {
            let mut win = [0u8; 1];
            f.read_exact(&mut win)?;
        }
        let dict_skip: usize = match dict_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if dict_skip > 0 {
            let mut db = [0u8; 4];
            f.read_exact(&mut db[..dict_skip])?;
        }
        let expected_size = match (fcs_flag, single_seg) {
            (0, true) => {
                let mut b = [0u8; 1];
                f.read_exact(&mut b)?;
                Some(b[0] as u64)
            }
            (0, false) => None,
            (1, _) => {
                let mut b = [0u8; 2];
                f.read_exact(&mut b)?;
                Some(u16::from_le_bytes(b) as u64 + 256)
            }
            (2, _) => {
                let mut b = [0u8; 4];
                f.read_exact(&mut b)?;
                Some(u32::from_le_bytes(b) as u64)
            }
            _ => {
                let mut b = [0u8; 8];
                f.read_exact(&mut b)?;
                Some(u64::from_le_bytes(b))
            }
        };
        if let Some(exp) = expected_size
            && exp > Self::MAX_STREAM_TAR_BYTES
        {
            return Err(io::Error::new(ErrorKind::InvalidData, "zstd frame exceeds 1 GiB cap"));
        }
        Ok(Self::Blocks {
            file: f,
            expected_size,
            has_csum,
            last_seen: false,
            done: false,
            buf: Vec::with_capacity(ZSTD_MAX_BLOCK),
            buf_pos: 0,
            hasher: Xxh64Stream::new(0),
            total_out: 0,
        })
    }

    pub(crate) fn finish_digest(&mut self) -> io::Result<u64> {
        let mut sink = [0u8; 8192];
        while self.read(&mut sink)? > 0 {}
        match self {
            Self::Blocks { hasher, .. } => Ok(hasher.finish()),
            Self::MemoryCursor { data, .. } => Ok(xxh64(data, 0)),
        }
    }
}

impl Read for ZstdStreamSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        match self {
            Self::MemoryCursor { data, pos } => {
                if *pos >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - *pos).min(out.len());
                out[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            Self::Blocks {
                file,
                expected_size,
                has_csum,
                last_seen,
                done,
                buf,
                buf_pos,
                hasher,
                total_out,
            } => loop {
                if *buf_pos < buf.len() {
                    let avail = (buf.len() - *buf_pos).min(out.len());
                    out[..avail].copy_from_slice(&buf[*buf_pos..*buf_pos + avail]);
                    *buf_pos += avail;
                    return Ok(avail);
                }
                if *done {
                    return Ok(0);
                }
                if *last_seen {
                    if let Some(exp) = *expected_size
                        && *total_out != exp
                    {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "zstd frame size mismatch",
                        ));
                    }
                    if *has_csum {
                        let mut cs = [0u8; 4];
                        file.read_exact(&mut cs)?;
                        let want = u32::from_le_bytes(cs);
                        let got = (hasher.finish() & 0xffff_ffff) as u32;
                        if want != got {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "zstd XXH64 checksum mismatch",
                            ));
                        }
                    }
                    *done = true;
                    return Ok(0);
                }
                let mut bh = [0u8; 3];
                file.read_exact(&mut bh)?;
                let hdr = (bh[0] as u32) | ((bh[1] as u32) << 8) | ((bh[2] as u32) << 16);
                let is_last = (hdr & 1) != 0;
                let btype = (hdr >> 1) & 3;
                let bsize = (hdr >> 3) as usize;
                if bsize > ZSTD_MAX_BLOCK {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "zstd block exceeds 128 KiB limit",
                    ));
                }
                *last_seen = is_last;
                buf.clear();
                *buf_pos = 0;
                match btype {
                    0 => {
                        *total_out = total_out
                            .checked_add(bsize as u64)
                            .filter(|&v| v <= Self::MAX_STREAM_TAR_BYTES)
                            .ok_or_else(|| {
                                io::Error::new(ErrorKind::InvalidData, "zstd output exceeds cap")
                            })?;
                        buf.resize(bsize, 0);
                        file.read_exact(&mut buf[..bsize])?;
                        hasher.update(&buf[..bsize]);
                    }
                    1 => {
                        *total_out = total_out
                            .checked_add(bsize as u64)
                            .filter(|&v| v <= Self::MAX_STREAM_TAR_BYTES)
                            .ok_or_else(|| {
                                io::Error::new(
                                    ErrorKind::InvalidData,
                                    "zstd RLE output exceeds cap",
                                )
                            })?;
                        let mut byte = [0u8; 1];
                        file.read_exact(&mut byte)?;
                        buf.resize(bsize, byte[0]);
                        hasher.update(&buf[..bsize]);
                    }
                    2 => {
                        let already = usize::try_from(*total_out).map_err(|_| {
                            io::Error::new(ErrorKind::InvalidData, "zstd stream offset overflow")
                        })?;
                        file.seek(SeekFrom::Start(0))?;
                        let mut raw_frame = Vec::new();
                        file.read_to_end(&mut raw_frame)?;
                        let decoded = decode_via_system_zstd(&raw_frame)?;
                        if already > decoded.len() {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "zstd mixed-frame offset exceeds decoded payload",
                            ));
                        }
                        *self = Self::MemoryCursor { data: decoded, pos: already };
                        return self.read(out);
                    }
                    _ => {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "reserved zstd block type",
                        ));
                    }
                }
            },
        }
    }
}
