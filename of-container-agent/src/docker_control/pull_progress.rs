use std::io;

const MAX_PULL_PROGRESS_LINE_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Parse one Docker pull progress object. Progress lines are JSON objects;
/// malformed output is itself an error so a registry failure cannot hide
/// behind a parse ambiguity.
fn pull_progress_line_error(raw_line: &[u8]) -> io::Result<Option<String>> {
    let line = std::str::from_utf8(raw_line)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker pull progress stream was not UTF-8",
            )
        })?
        .trim();
    if line.is_empty() {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Docker pull progress stream was malformed: {error}"),
        )
    })?;
    if !value.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Docker pull progress entry was not an object",
        ));
    }
    let detail = value
        .get("error")
        .and_then(serde_json::Value::as_str)
        .filter(|error| !error.trim().is_empty())
        .or_else(|| {
            value
                .get("errorDetail")
                .and_then(|detail| detail.get("message"))
                .and_then(serde_json::Value::as_str)
                .filter(|message| !message.trim().is_empty())
        });
    Ok(detail.map(str::to_string))
}

/// Incremental newline-delimited JSON scanner. Only one partial line is
/// retained, so verbose pull progress cannot impose a body-size cap on large
/// image pulls.
#[derive(Default)]
pub(super) struct PullProgressScanner {
    line: Vec<u8>,
    pub(super) error: Option<String>,
}

impl PullProgressScanner {
    pub(super) fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.error.is_some() {
            return Ok(());
        }
        let mut start = 0usize;
        for (index, byte) in bytes.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            self.line.extend_from_slice(&bytes[start..index]);
            if self.line.len() > MAX_PULL_PROGRESS_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker pull progress entry exceeded bounded size",
                ));
            }
            if let Some(error) = pull_progress_line_error(&self.line)? {
                self.error = Some(error);
            }
            self.line.clear();
            if self.error.is_some() {
                return Ok(());
            }
            start = index + 1;
        }
        self.line.extend_from_slice(&bytes[start..]);
        if self.line.len() > MAX_PULL_PROGRESS_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker pull progress entry exceeded bounded size",
            ));
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> io::Result<Option<String>> {
        if self.error.is_none() && !self.line.is_empty() {
            self.error = pull_progress_line_error(&self.line)?;
        }
        Ok(self.error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkDecodeState {
    Size,
    Data,
    Trailer,
}

/// Incremental decoder for the HTTP chunked framing Docker commonly uses for
/// pull progress. It bounds one chunk and one size/trailer line without
/// buffering the whole response.
pub(super) struct ChunkedProgressDecoder {
    buf: Vec<u8>,
    state: ChunkDecodeState,
    remaining: usize,
    pub(super) done: bool,
}

impl Default for ChunkedProgressDecoder {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            state: ChunkDecodeState::Size,
            remaining: 0,
            done: false,
        }
    }
}

impl ChunkedProgressDecoder {
    pub(super) fn push(
        &mut self,
        bytes: &[u8],
        scanner: &mut PullProgressScanner,
    ) -> io::Result<()> {
        self.buf.extend_from_slice(bytes);
        loop {
            if self.done {
                return Ok(());
            }
            match self.state {
                ChunkDecodeState::Size => {
                    let Some(line_end) = self.buf.windows(2).position(|window| window == b"\r\n")
                    else {
                        if self.buf.len() > MAX_CHUNK_LINE_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "chunk size line exceeded bounded size",
                            ));
                        }
                        return Ok(());
                    };
                    let line = std::str::from_utf8(&self.buf[..line_end]).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")
                    })?;
                    let size_text = line.split(';').next().unwrap_or_default().trim();
                    let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")
                    })?;
                    if size > MAX_CHUNK_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk exceeded bounded size",
                        ));
                    }
                    self.buf.drain(..line_end + 2);
                    if size == 0 {
                        self.state = ChunkDecodeState::Trailer;
                    } else {
                        self.remaining = size;
                        self.state = ChunkDecodeState::Data;
                    }
                }
                ChunkDecodeState::Data => {
                    let Some(needed) = self.remaining.checked_add(2) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk size overflow",
                        ));
                    };
                    if self.buf.len() < needed {
                        return Ok(());
                    }
                    if &self.buf[self.remaining..needed] != b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk missing terminating CRLF",
                        ));
                    }
                    let chunk = self.buf[..self.remaining].to_vec();
                    scanner.push(&chunk)?;
                    self.buf.drain(..needed);
                    self.remaining = 0;
                    self.state = ChunkDecodeState::Size;
                }
                ChunkDecodeState::Trailer => {
                    let Some(line_end) = self.buf.windows(2).position(|window| window == b"\r\n")
                    else {
                        if self.buf.len() > MAX_CHUNK_LINE_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "chunk trailer line exceeded bounded size",
                            ));
                        }
                        return Ok(());
                    };
                    self.buf.drain(..line_end + 2);
                    if line_end == 0 {
                        self.done = true;
                    }
                }
            }
        }
    }

    pub(super) fn finish(self) -> io::Result<()> {
        if self.done {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Docker chunked pull progress ended before its final chunk",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_progress_scanner_finds_terminal_errors_and_rejects_malformed_entries() {
        let mut scanner = PullProgressScanner::default();
        scanner.push(b"{\"status\":\"Pull").unwrap();
        scanner
            .push(b"ing\"}\n{\"errorDetail\":{\"message\":\"denied\"}}\n")
            .unwrap();
        assert_eq!(scanner.finish().unwrap(), Some("denied".to_string()));

        let mut malformed = PullProgressScanner::default();
        assert!(malformed.push(b"not json\n").is_err());
        let mut non_object = PullProgressScanner::default();
        assert!(non_object.push(b"[]\n").is_err());
        let mut success = PullProgressScanner::default();
        success.push(b"{\"status\":\"Done\"}\n").unwrap();
        assert_eq!(success.finish().unwrap(), None);
    }

    #[test]
    fn chunked_progress_decoder_accepts_split_framing() {
        let mut decoder = ChunkedProgressDecoder::default();
        let mut scanner = PullProgressScanner::default();
        for byte in b"2\r\n{}\r\n0\r\n\r\n" {
            decoder.push(&[*byte], &mut scanner).unwrap();
        }
        decoder.finish().unwrap();
        assert_eq!(scanner.finish().unwrap(), None);
    }
}
