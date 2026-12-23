//! Small stored (uncompressed) ZIP writer and strict reader for DO export artifacts.
//!
//! The export artifact is a transport envelope, not a compression format:
//! entries are stored so corruption cannot hide inside a codec and the
//! writer has no external archive dependency. Files are streamed; the
//! writer never buffers an export in memory. ZIP32 is sufficient because
//! the transfer path caps artifacts well below 4 GiB, which this writer
//! verifies explicitly.

use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::Path;

const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const END_SIG: u32 = 0x0605_4b50;
const VERSION_NEEDED: u16 = 20;
const METHOD_STORE: u16 = 0;
const DOS_DATE_1980_01_01: u16 = 33;
const IO_CHUNK: usize = 1024 * 1024;

#[derive(Debug)]
pub struct ZipOutcome {
    pub bytes: u64,
    pub sha256: String,
}

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = crc32_table();

fn crc32(bytes: &[u8], mut crc: u32) -> u32 {
    for &b in bytes {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn valid_zip_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= u16::MAX as usize
        && name.is_ascii()
        && !name.starts_with('/')
        && !name.contains('\\')
        && !name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

struct DigestWriter<W: Write> {
    inner: W,
    sha: Sha256,
    bytes: u64,
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Write> DigestWriter<W> {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)?;
        self.sha.update(buf);
        self.bytes += buf.len() as u64;
        Ok(())
    }
}

fn le16(v: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn le32(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct EntryPlan {
    name: String,
    path: std::path::PathBuf,
    len: u64,
    crc: u32,
}

fn checksum_file(path: &Path, check: &mut dyn FnMut() -> io::Result<()>) -> io::Result<(u64, u32)> {
    let mut f = std::fs::File::open(path)?;
    let mut crc = 0xffff_ffffu32;
    let mut len = 0u64;
    let mut buf = vec![0u8; IO_CHUNK];
    loop {
        check()?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        crc = crc32(&buf[..n], crc);
        len += n as u64;
    }
    Ok((len, crc ^ 0xffff_ffff))
}

/// Write `entries` as a stored ZIP at `out`, returning the archive size and
/// sha256. `out` is replaced atomically enough for this use: it is written
/// directly in a private staging directory that no concurrent reader knows.
pub fn write_zip(entries: &[(String, std::path::PathBuf)], out: &Path) -> io::Result<ZipOutcome> {
    write_zip_checked(entries, out, &mut || Ok(()))
}

/// Write a stored ZIP while invoking `check` between bounded I/O chunks.
/// Export callers use this to enforce their end-to-end deadline even while
/// multi-hundred-MiB inputs are being checksummed and copied.
pub fn write_zip_checked(
    entries: &[(String, std::path::PathBuf)],
    out: &Path,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<ZipOutcome> {
    if entries.is_empty() || entries.len() > u16::MAX as usize {
        return Err(invalid("zip entry count out of range"));
    }
    let mut plans = Vec::with_capacity(entries.len());
    for (name, path) in entries {
        if !valid_zip_name(name) {
            return Err(invalid(format!("unsafe zip entry name {name:?}")));
        }
        let (len, crc) = checksum_file(path, check)?;
        if len > u32::MAX as u64 {
            return Err(invalid(format!("zip entry {name} exceeds ZIP32 size")));
        }
        plans.push(EntryPlan {
            name: name.clone(),
            path: path.clone(),
            len,
            crc,
        });
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(out)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let mut w = DigestWriter {
        inner: std::io::BufWriter::with_capacity(IO_CHUNK, file),
        sha: Sha256::new(),
        bytes: 0,
    };
    let mut central = Vec::new();
    for plan in &plans {
        let offset = w.bytes;
        if offset > u32::MAX as u64 {
            return Err(invalid("zip archive exceeds ZIP32 size"));
        }
        let mut hdr = Vec::with_capacity(30 + plan.name.len());
        le32(LOCAL_SIG, &mut hdr);
        le16(VERSION_NEEDED, &mut hdr);
        le16(0, &mut hdr); // flags
        le16(METHOD_STORE, &mut hdr);
        le16(0, &mut hdr); // time
        le16(DOS_DATE_1980_01_01, &mut hdr);
        le32(plan.crc, &mut hdr);
        le32(plan.len as u32, &mut hdr);
        le32(plan.len as u32, &mut hdr);
        le16(plan.name.len() as u16, &mut hdr);
        le16(0, &mut hdr); // extra len
        hdr.extend_from_slice(plan.name.as_bytes());
        w.write_all(&hdr)?;

        let mut input = std::fs::File::open(&plan.path)?;
        let mut remaining = plan.len;
        let mut buf = vec![0u8; IO_CHUNK];
        while remaining > 0 {
            check()?;
            let want = remaining.min(IO_CHUNK as u64) as usize;
            let n = input.read(&mut buf[..want])?;
            if n == 0 {
                return Err(invalid(format!("zip input {} truncated", plan.name)));
            }
            w.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        if input.metadata()?.len() != plan.len {
            return Err(invalid(format!("zip input {} changed size", plan.name)));
        }

        let mut cd = Vec::with_capacity(46 + plan.name.len());
        le32(CENTRAL_SIG, &mut cd);
        le16(VERSION_NEEDED, &mut cd); // version made by
        le16(VERSION_NEEDED, &mut cd);
        le16(0, &mut cd); // flags
        le16(METHOD_STORE, &mut cd);
        le16(0, &mut cd);
        le16(DOS_DATE_1980_01_01, &mut cd);
        le32(plan.crc, &mut cd);
        le32(plan.len as u32, &mut cd);
        le32(plan.len as u32, &mut cd);
        le16(plan.name.len() as u16, &mut cd);
        le16(0, &mut cd); // extra
        le16(0, &mut cd); // comment
        le16(0, &mut cd); // disk
        le16(0, &mut cd); // internal attrs
        le32(0, &mut cd); // external attrs
        le32(offset as u32, &mut cd);
        cd.extend_from_slice(plan.name.as_bytes());
        central.extend_from_slice(&cd);
    }

    let central_offset = w.bytes;
    if central_offset > u32::MAX as u64 || central.len() > u32::MAX as usize {
        return Err(invalid("zip central directory exceeds ZIP32 size"));
    }
    w.write_all(&central)?;
    let mut end = Vec::with_capacity(22);
    le32(END_SIG, &mut end);
    le16(0, &mut end);
    le16(0, &mut end);
    le16(plans.len() as u16, &mut end);
    le16(plans.len() as u16, &mut end);
    le32(central.len() as u32, &mut end);
    le32(central_offset as u32, &mut end);
    le16(0, &mut end);
    w.write_all(&end)?;
    w.flush()?;
    Ok(ZipOutcome {
        bytes: w.bytes,
        sha256: hex::encode(w.sha.finalize()),
    })
}

/// One stored file inside an export artifact. The data borrows directly from
/// the archive bytes; the reader performs no allocation proportional to the
/// entry payload.
#[derive(Debug, Clone, Copy)]
pub struct ZipEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn read_u16(bytes: &[u8], at: usize) -> io::Result<u16> {
    let raw = bytes
        .get(at..at + 2)
        .ok_or_else(|| invalid_data("truncated zip u16"))?;
    Ok(u16::from_le_bytes(raw.try_into().unwrap()))
}

fn read_u32(bytes: &[u8], at: usize) -> io::Result<u32> {
    let raw = bytes
        .get(at..at + 4)
        .ok_or_else(|| invalid_data("truncated zip u32"))?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

/// Read a ZIP written in the artifact profile: one disk, no compression, no
/// encryption, no data descriptors, no ZIP64, no extra fields. The central
/// directory and every local header must agree, entry names must be safe
/// relative ASCII paths, and each payload CRC is verified.
pub fn read_zip(bytes: &[u8]) -> io::Result<Vec<ZipEntry<'_>>> {
    if bytes.len() < 22 {
        return Err(invalid_data("zip archive too short"));
    }
    let scan_start = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let mut eocd = None;
    for pos in (scan_start..=bytes.len() - 22).rev() {
        if read_u32(bytes, pos)? == END_SIG {
            let comment_len = read_u16(bytes, pos + 20)? as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| invalid_data("zip end record missing"))?;
    if read_u16(bytes, eocd + 4)? != 0 || read_u16(bytes, eocd + 6)? != 0 {
        return Err(invalid_data("multi-disk zip unsupported"));
    }
    let count_disk = read_u16(bytes, eocd + 8)?;
    let count = read_u16(bytes, eocd + 10)?;
    if count != count_disk {
        return Err(invalid_data("zip entry count mismatch"));
    }
    let central_len = read_u32(bytes, eocd + 12)? as usize;
    let central_offset = read_u32(bytes, eocd + 16)? as usize;
    let central_end = central_offset
        .checked_add(central_len)
        .ok_or_else(|| invalid_data("zip central directory overflows"))?;
    if central_end > bytes.len() || central_end > eocd {
        return Err(invalid_data("zip central directory out of bounds"));
    }

    let mut entries = Vec::with_capacity(count as usize);
    let mut seen_names = std::collections::HashSet::with_capacity(count as usize);
    let mut pos = central_offset;
    for _ in 0..count {
        if read_u32(bytes, pos)? != CENTRAL_SIG {
            return Err(invalid_data("zip central entry bad magic"));
        }
        let flags = read_u16(bytes, pos + 8)?;
        let method = read_u16(bytes, pos + 10)?;
        if flags != 0 || method != METHOD_STORE {
            return Err(invalid_data("zip entry is not plain stored data"));
        }
        let crc = read_u32(bytes, pos + 16)?;
        let compressed = read_u32(bytes, pos + 20)? as usize;
        let uncompressed = read_u32(bytes, pos + 24)? as usize;
        if compressed != uncompressed {
            return Err(invalid_data("zip stored entry size mismatch"));
        }
        let name_len = read_u16(bytes, pos + 28)? as usize;
        let extra_len = read_u16(bytes, pos + 30)? as usize;
        let comment_len = read_u16(bytes, pos + 32)? as usize;
        let local_offset = read_u32(bytes, pos + 42)? as usize;
        let fixed_end = pos
            .checked_add(46)
            .ok_or_else(|| invalid_data("zip central entry overflows"))?;
        let name_end = fixed_end
            .checked_add(name_len)
            .ok_or_else(|| invalid_data("zip central name overflows"))?;
        let next = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| invalid_data("zip central entry length overflows"))?;
        if next > central_end {
            return Err(invalid_data("zip central entry out of bounds"));
        }
        let name = std::str::from_utf8(
            bytes
                .get(fixed_end..name_end)
                .ok_or_else(|| invalid_data("zip central name truncated"))?,
        )
        .map_err(|_| invalid_data("zip entry name is not utf8"))?;
        if !valid_zip_name(name) {
            return Err(invalid_data("unsafe zip entry name"));
        }
        if !seen_names.insert(name) {
            return Err(invalid_data("duplicate zip entry name"));
        }

        if read_u32(bytes, local_offset)? != LOCAL_SIG {
            return Err(invalid_data("zip local entry bad magic"));
        }
        if read_u16(bytes, local_offset + 6)? != flags
            || read_u16(bytes, local_offset + 8)? != METHOD_STORE
        {
            return Err(invalid_data("zip local/central method mismatch"));
        }
        if read_u32(bytes, local_offset + 14)? != crc
            || read_u32(bytes, local_offset + 18)? as usize != uncompressed
            || read_u32(bytes, local_offset + 22)? as usize != uncompressed
        {
            return Err(invalid_data("zip local/central size mismatch"));
        }
        let local_name_len = read_u16(bytes, local_offset + 26)? as usize;
        let local_extra_len = read_u16(bytes, local_offset + 28)? as usize;
        if local_name_len != name_len {
            return Err(invalid_data("zip local/central name mismatch"));
        }
        let local_name_start = local_offset + 30;
        let local_name_end = local_name_start
            .checked_add(local_name_len)
            .ok_or_else(|| invalid_data("zip local name overflows"))?;
        let data_start = local_name_end
            .checked_add(local_extra_len)
            .ok_or_else(|| invalid_data("zip local entry overflows"))?;
        let data_end = data_start
            .checked_add(uncompressed)
            .ok_or_else(|| invalid_data("zip entry data overflows"))?;
        if data_end > bytes.len() {
            return Err(invalid_data("zip entry data out of bounds"));
        }
        if bytes
            .get(local_name_start..local_name_end)
            .ok_or_else(|| invalid_data("zip local name truncated"))?
            != name.as_bytes()
        {
            return Err(invalid_data("zip local/central name bytes mismatch"));
        }
        let data = &bytes[data_start..data_end];
        if crc32(data, 0xffff_ffff) ^ 0xffff_ffff != crc {
            return Err(invalid_data("zip entry crc mismatch"));
        }
        entries.push(ZipEntry { name, data });
        pos = next;
    }
    if pos != central_end {
        return Err(invalid_data("zip central directory length mismatch"));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_vector() {
        assert_eq!(crc32(b"123456789", 0xffff_ffff) ^ 0xffff_ffff, 0xcbf4_3926);
    }

    #[test]
    fn writes_a_valid_stored_zip() {
        let dir = std::path::Path::new("target/tmp-do-export-zip");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let input = dir.join("main.sqlite");
        std::fs::write(&input, b"SQLite export bytes").unwrap();
        let meta = dir.join("INCOMPLETE.txt");
        std::fs::write(&meta, b"wal chain truncated\n").unwrap();
        let out = dir.join("artifact.zip");
        let outcome = write_zip(
            &[
                ("main.sqlite".to_string(), input.clone()),
                ("INCOMPLETE.txt".to_string(), meta),
            ],
            &out,
        )
        .unwrap();
        let body = std::fs::read(&out).unwrap();
        assert_eq!(outcome.bytes, body.len() as u64);
        assert_eq!(&body[..4], &LOCAL_SIG.to_le_bytes());
        assert!(body
            .windows(b"main.sqlite".len())
            .any(|w| w == b"main.sqlite"));
        assert!(body
            .windows(b"SQLite export bytes".len())
            .any(|w| w == b"SQLite export bytes"));
        assert_eq!(outcome.sha256, hex::encode(Sha256::digest(&body)));
        let entries = read_zip(&body).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "main.sqlite");
        assert_eq!(entries[0].data, b"SQLite export bytes");
        assert_eq!(entries[1].name, "INCOMPLETE.txt");
        assert_eq!(entries[1].data, b"wal chain truncated\n");
    }

    #[test]
    fn checked_writer_stops_between_io_chunks() {
        let dir = std::path::Path::new("target/tmp-do-export-zip-deadline");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let input = dir.join("main.sqlite");
        std::fs::write(&input, vec![7u8; IO_CHUNK + 1]).unwrap();
        let out = dir.join("artifact.zip");
        let mut calls = 0usize;
        let err = write_zip_checked(&[("main.sqlite".to_string(), input)], &out, &mut || {
            calls += 1;
            if calls > 1 {
                Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn reader_rejects_payload_corruption() {
        let dir = std::path::Path::new("target/tmp-do-export-zip-corrupt");
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let input = dir.join("main.sqlite");
        std::fs::write(&input, b"SQLite export bytes").unwrap();
        let out = dir.join("artifact.zip");
        write_zip(&[("main.sqlite".to_string(), input)], &out).unwrap();
        let mut body = std::fs::read(&out).unwrap();
        let at = body
            .windows(b"SQLite".len())
            .position(|w| w == b"SQLite")
            .unwrap();
        body[at] ^= 1;
        assert!(read_zip(&body).is_err());
    }
}
