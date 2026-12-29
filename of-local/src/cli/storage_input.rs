use std::io::Read;

fn bounded(reader: impl Read, mib: usize, label: &str) -> Result<Vec<u8>, String> {
    let limit = mib * 1024 * 1024;
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{label} must be at most {mib} MiB"));
    }
    Ok(bytes)
}

pub(super) fn read(path: Option<&str>, mib: usize, label: &str) -> Result<Vec<u8>, String> {
    match path {
        None | Some("-") => bounded(std::io::stdin().lock(), mib, label),
        Some(path) => bounded(
            std::fs::File::open(path).map_err(|e| format!("read {label} file '{path}': {e}"))?,
            mib,
            label,
        ),
    }
}

pub(super) fn text(path: Option<&str>, mib: usize, label: &str) -> Result<String, String> {
    String::from_utf8(read(path, mib, label)?).map_err(|_| format!("{label} must be UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::cell_ops::{scoped_cell_op_body, PLANE_JSON_BODY_MAX_BYTES as MAX};
    #[test]
    fn stops_without_eof_and_counts_bytes() {
        struct Short(usize);
        impl Read for Short {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let n = out.len().min(37);
                self.0 += n;
                assert!(self.0 <= MAX + 1);
                out[..n].fill(0);
                Ok(n)
            }
        }
        let mut stream = Short(0);
        assert!(bounded(&mut stream, 1, "kv").is_err());
        assert_eq!(stream.0, MAX + 1);
        let full = "é".repeat(MAX / 2);
        assert_eq!(bounded(full.as_bytes(), 1, "kv").unwrap().len(), MAX);
        assert!(bounded(full.as_bytes().chain(&b"!"[..]), 1, "kv").is_err());
    }

    #[test]
    fn serialized_limit_includes_escapes_metadata_and_envelope() {
        let request = |n| serde_json::json!({"key":"éλ","value":format!("\n{}", "x".repeat(n)), "metadata":{"a":"✨"}});
        let overhead =
            serde_json::to_vec(&scoped_cell_op_body("KV_PUT", request(0), MAX, "kv").unwrap())
                .unwrap()
                .len();
        assert!(scoped_cell_op_body("KV_PUT", request(MAX - overhead), MAX, "kv").is_ok());
        assert!(scoped_cell_op_body("KV_PUT", request(MAX - overhead + 1), MAX, "kv").is_err());
        let entries = serde_json::json!({"entries":[{"key":"a","value":"a".repeat(MAX/2)},{"key":"b","value":"b".repeat(MAX/2)}]});
        assert!(scoped_cell_op_body("KV_BULK_PUT", entries, MAX, "kv").is_err());
    }
}
