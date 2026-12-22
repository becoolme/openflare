//! Small stored (uncompressed) ZIP writer for DO export artifacts.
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

fn checksum_file(path: &Path) -> io::Result<(u64, u32)> {
    let mut f = std::fs::File::open(path)?;
    let mut crc = 0xffff_ffffu32;
    let mut len = 0u64;
    let mut buf = vec![0u8; IO_CHUNK];
    loop {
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
    if entries.is_empty() || entries.len() > u16::MAX as usize {
        return Err(invalid("zip entry count out of range"));
    }
    let mut plans = Vec::with_capacity(entries.len());
    for (name, path) in entries {
        if !valid_zip_name(name) {
            return Err(invalid(format!("unsafe zip entry name {name:?}")));
        }
        let (len, crc) = checksum_file(path)?;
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

    let file = std::fs::File::create(out)?;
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
    }
}
