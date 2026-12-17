//! Minimal ustar writer for the secret-file archive PUT (regular files only,
//! flat names). Hand-written to avoid a dependency for ~40 lines.

pub struct TarFile<'a> {
    pub name: &'a str,
    pub contents: &'a [u8],
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

fn octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    field[..width].copy_from_slice(&text.as_bytes()[text.len() - width..]);
    field[width] = 0;
}

pub fn build(files: &[TarFile<'_>]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for file in files {
        if file.name.is_empty() || file.name.len() > 99 || file.name.contains('/') {
            return Err(format!("tar entry name {:?} not allowed", file.name));
        }
        let mut header = [0u8; 512];
        header[..file.name.len()].copy_from_slice(file.name.as_bytes());
        octal(&mut header[100..108], u64::from(file.mode));
        octal(&mut header[108..116], u64::from(file.uid));
        octal(&mut header[116..124], u64::from(file.gid));
        octal(&mut header[124..136], file.contents.len() as u64);
        octal(&mut header[136..148], 0);
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let text = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(text.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(file.contents);
        let pad = (512 - file.contents.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields_and_padding() {
        let tar = build(&[TarFile {
            name: "DB_URL",
            contents: b"postgres://x",
            mode: 0o400,
            uid: 1000,
            gid: 1000,
        }])
        .unwrap();
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[..6], b"DB_URL");
        assert_eq!(&tar[100..107], b"0000400");
        assert_eq!(&tar[108..115], b"0001750");
        assert_eq!(&tar[124..135], b"00000000014");
        assert_eq!(&tar[512..524], b"postgres://x");
        let mut check = tar[..512].to_vec();
        check[148..156].copy_from_slice(b"        ");
        let sum: u32 = check.iter().map(|b| u32::from(*b)).sum();
        assert_eq!(&tar[148..154], format!("{sum:06o}").as_bytes());
        assert!(build(&[TarFile {
            name: "../x",
            contents: b"",
            mode: 0,
            uid: 0,
            gid: 0
        }])
        .is_err());
    }
}
