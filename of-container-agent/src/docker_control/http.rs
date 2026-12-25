use std::io;

pub(super) fn parse_status(head: &[u8]) -> io::Result<u16> {
    let head = std::str::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response head was not UTF-8"))?;
    head.split(
        "
",
    )
    .next()
    .unwrap_or_default()
    .split_whitespace()
    .nth(1)
    .and_then(|part| part.parse::<u16>().ok())
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP response status"))
}

pub(super) fn parse_response_head(head_wire: &[u8]) -> io::Result<(u16, Option<usize>, bool)> {
    let head = std::str::from_utf8(head_wire)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response head was not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|part| part.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing HTTP response status")
        })?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed = value.trim().parse::<usize>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response content-length",
                )
            })?;
            if content_length
                .replace(parsed)
                .is_some_and(|old| old != parsed)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting response content-length headers",
                ));
            }
        } else if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported response transfer-encoding",
                ));
            }
            chunked = true;
        }
    }
    if chunked && content_length.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting response body framing",
        ));
    }
    Ok((status, content_length, chunked))
}

pub(super) fn parse_response(wire: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let head_end = wire
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated HTTP response head",
            )
        })?;
    let (status, content_length, chunked) = parse_response_head(&wire[..head_end])?;
    let body_wire = &wire[head_end..];
    if chunked {
        decode_chunked_body(body_wire).map(|body| (status, body))
    } else if let Some(length) = content_length {
        if body_wire.len() < length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short Docker control response body",
            ));
        }
        Ok((status, body_wire[..length].to_vec()))
    } else {
        Ok((status, body_wire.to_vec()))
    }
}

fn decode_chunked_body(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        let line_end = input[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| pos + offset)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "unterminated chunk size")
            })?;
        let line = std::str::from_utf8(&input[pos..line_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        pos = line_end + 2;
        if size == 0 {
            // Responses produced by Go's Docker API normally have no trailers,
            // but skip them correctly when present.
            loop {
                let trailer_end = input[pos..]
                    .windows(2)
                    .position(|window| window == b"\r\n")
                    .map(|offset| pos + offset)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "unterminated chunk trailer")
                    })?;
                if trailer_end == pos {
                    return Ok(body);
                }
                pos = trailer_end + 2;
            }
        }
        if input.len() < pos + size + 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short chunk body",
            ));
        }
        if &input[pos + size..pos + size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk missing terminating CRLF",
            ));
        }
        body.extend_from_slice(&input[pos..pos + size]);
        pos += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixed_length_response() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}ignored";
        let (status, body) = parse_response(wire).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
    }

    #[test]
    fn parses_chunked_response() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let (status, body) = parse_response(wire).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
    }

    #[test]
    fn rejects_conflicting_response_framing() {
        let wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse_response(wire).is_err());
    }
}
