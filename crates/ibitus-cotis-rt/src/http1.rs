// SPDX-License-Identifier: Apache-2.0
//! Strict, bounded async HTTP/1.1 response framing shared by System Cotes (`arond`, `pisasud`).
//!
//! Enforces RFC 9112 CRLF line endings, rejects obs-fold, non-`tchar` header names, conflicting
//! duplicate `Content-Length` headers, `Content-Length` combined with `Transfer-Encoding`,
//! unsupported transfer codings, trailing bytes past `Content-Length` or chunked terminators,
//! and bounded header/chunk/trailer/body sizes under both idle and total timeouts.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Maximum accepted HTTP/1.1 response header or chunked trailer size (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum accepted chunk size/extension line length (`1 KiB`).
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;

const READ_SCRATCH_BYTES: usize = 8_192;

/// Errors produced by strict bounded HTTP/1.1 exchange and framing helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Http1Error {
    /// Underlying stream or sink I/O failure.
    #[error("HTTP/1.1 I/O error: {0}")]
    Io(String),
    /// Per-operation idle timeout or overall transfer timeout expired.
    #[error("HTTP/1.1 timeout: {0}")]
    Timeout(String),
    /// Malformed status line, header syntax, chunked encoding, or smuggling pattern.
    #[error("HTTP/1.1 protocol error: {0}")]
    Protocol(String),
    /// Header, trailer, line, `Content-Length`, or body exceeded the configured bound.
    #[error("HTTP/1.1 limit exceeded: {0}")]
    LimitExceeded(String),
    /// Response status code did not match the caller's required status.
    #[error("HTTP/1.1 unexpected status {0}")]
    UnexpectedStatus(u16),
}

/// Validated HTTP/1.1 response status line and headers parsed before reading the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttp1Head {
    /// Numeric HTTP status code (`100..=599`).
    pub status_code: u16,
    /// Lowercased header map (last value wins for benign repeatable headers).
    pub headers: BTreeMap<String, String>,
    /// Validated `Content-Length` if present (duplicate values must match exactly).
    pub content_length: Option<u64>,
    /// `true` iff `Transfer-Encoding: chunked` was received without `Content-Length`.
    pub chunked: bool,
}

/// Complete buffered HTTP/1.1 response returned by [`exchange_http1_buffered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http1Response {
    /// Numeric HTTP status code (`100..=599`).
    pub status_code: u16,
    /// Lowercased header map.
    pub headers: BTreeMap<String, String>,
    /// Decoded response body bytes (empty when `allow_empty_body` is `true`).
    pub body: Vec<u8>,
}

/// Streaming destination for decoded HTTP/1.1 response body chunks.
pub enum Http1ChunkSink<'a, W> {
    /// Writes chunks directly to a synchronous [`Write`] implementor.
    Writer(&'a mut W),
    /// Sends owned chunks to an async bounded channel writer task.
    Channel(&'a mpsc::Sender<Vec<u8>>),
}

impl<W: Write> Http1ChunkSink<'_, W> {
    /// Delivers a non-empty body chunk to the sink.
    pub async fn push(&mut self, bytes: &[u8]) -> Result<(), Http1Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Writer(w) => w
                .write_all(bytes)
                .map_err(|e| Http1Error::Io(e.to_string())),
            Self::Channel(tx) => tx
                .send(bytes.to_vec())
                .await
                .map_err(|_| Http1Error::Io("streaming body writer terminated early".to_owned())),
        }
    }

    /// Flushes synchronous writer sinks; no-op for channel sinks.
    pub fn flush(&mut self) -> Result<(), Http1Error> {
        match self {
            Self::Writer(w) => w.flush().map_err(|e| Http1Error::Io(e.to_string())),
            Self::Channel(_) => Ok(()),
        }
    }
}

/// Returns the byte offset of the first `\r\n\r\n` header terminator in `buf`.
#[must_use]
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Returns `true` if `b` is a valid RFC 9110 HTTP token character (`tchar`).
#[must_use]
pub fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Strictly parses an HTTP/1.0 or HTTP/1.1 response status line and headers (without the trailing
/// `\r\n\r\n`).
pub fn parse_http1_head(raw: &str) -> Result<ParsedHttp1Head, Http1Error> {
    if raw.is_empty() {
        return Err(Http1Error::Protocol("missing HTTP status line".to_owned()));
    }
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes.get(pos) == Some(&b'\n') {
            return Err(Http1Error::Protocol(
                "HTTP response headers contain bare LF".to_owned(),
            ));
        }
        if bytes.get(pos) == Some(&b'\r') {
            if bytes.get(pos.saturating_add(1)) != Some(&b'\n') {
                return Err(Http1Error::Protocol(
                    "HTTP response headers contain bare CR".to_owned(),
                ));
            }
            pos = pos.saturating_add(2);
            continue;
        }
        pos = pos.saturating_add(1);
    }

    let mut lines = raw.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Http1Error::Protocol("missing HTTP status line".to_owned()))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| {
            Http1Error::Protocol(format!("malformed HTTP status line '{status_line}'"))
        })?;
    let code_str = rest
        .get(..3)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            Http1Error::Protocol(format!("malformed HTTP status code '{status_line}'"))
        })?;
    if !matches!(rest.as_bytes().get(3), None | Some(b' ')) {
        return Err(Http1Error::Protocol(format!(
            "malformed HTTP status line '{status_line}'"
        )));
    }
    let status_code = code_str
        .parse::<u16>()
        .ok()
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| Http1Error::Protocol(format!("invalid HTTP status code '{code_str}'")))?;

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(Http1Error::Protocol(
                "HTTP header obs-fold rejected".to_owned(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(Http1Error::Protocol(format!(
                "malformed HTTP header '{line}'"
            )));
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(Http1Error::Protocol(format!(
                "invalid HTTP header name '{name}'"
            )));
        }
        let key = name.to_ascii_lowercase();
        let trimmed_val = val.trim();
        if key == "content-length" {
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http1Error::Protocol(format!(
                    "invalid Content-Length '{trimmed_val}'"
                )));
            }
            let cl = trimmed_val.parse::<u64>().map_err(|_| {
                Http1Error::Protocol(format!("overflowing Content-Length '{trimmed_val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != cl
            {
                return Err(Http1Error::Protocol(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(cl);
        } else if key == "transfer-encoding" {
            if chunked {
                return Err(Http1Error::Protocol(
                    "duplicate Transfer-Encoding header".to_owned(),
                ));
            }
            if !trimmed_val.eq_ignore_ascii_case("chunked") {
                return Err(Http1Error::Protocol(format!(
                    "unsupported Transfer-Encoding '{trimmed_val}'"
                )));
            }
            chunked = true;
        }
        headers.insert(key, trimmed_val.to_owned());
    }
    if chunked && content_length.is_some() {
        return Err(Http1Error::Protocol(
            "HTTP response must not combine Transfer-Encoding and Content-Length".to_owned(),
        ));
    }
    Ok(ParsedHttp1Head {
        status_code,
        headers,
        content_length,
        chunked,
    })
}

async fn read_more<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
) -> Result<usize, Http1Error> {
    let mut scratch = [0u8; READ_SCRATCH_BYTES];
    let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
        .await
        .map_err(|_| Http1Error::Timeout("HTTP chunk read idle timeout".to_owned()))?
        .map_err(|e| Http1Error::Io(e.to_string()))?;
    if n > 0
        && let Some(s) = scratch.get(..n)
    {
        buf.extend_from_slice(s);
    }
    Ok(n)
}

/// Reads a single strict CRLF-terminated UTF-8 line (no bare CR or LF) up to `max_len` bytes.
pub async fn read_crlf_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_len: usize,
    idle_timeout: Duration,
) -> Result<String, Http1Error> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            if pos > max_len {
                return Err(Http1Error::LimitExceeded(
                    "HTTP line exceeded bound".to_owned(),
                ));
            }
            let raw_line: Vec<u8> = buf.drain(..pos).collect();
            buf.drain(..2);
            if raw_line.iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(Http1Error::Protocol(
                    "bare CR/LF rejected in chunked body".to_owned(),
                ));
            }
            return String::from_utf8(raw_line)
                .map_err(|_| Http1Error::Protocol("invalid UTF-8 in chunked framing".to_owned()));
        }
        if buf.len() > max_len {
            return Err(Http1Error::LimitExceeded(
                "HTTP line exceeded bound".to_owned(),
            ));
        }
        if read_more(stream, buf, idle_timeout).await? == 0 {
            return Err(Http1Error::Io(
                "unexpected EOF reading chunked line".to_owned(),
            ));
        }
    }
}

/// Streams a strict RFC 9112 chunked transfer-encoded body into `sink`, enforcing `max_bytes`,
/// trailer bounds (`MAX_HTTP_HEADER_BYTES`), and zero trailing bytes after the terminator.
pub async fn stream_chunked_body<S, W>(
    stream: &mut S,
    mut buf: Vec<u8>,
    max_bytes: u64,
    idle_timeout: Duration,
    sink: &mut Http1ChunkSink<'_, W>,
) -> Result<u64, Http1Error>
where
    S: AsyncRead + Unpin,
    W: Write,
{
    let mut written = 0u64;
    let mut trailer_bytes = 0usize;
    loop {
        let size_line =
            read_crlf_line(stream, &mut buf, MAX_CHUNK_LINE_BYTES, idle_timeout).await?;
        let hex = match size_line.split_once(';') {
            Some((h, ext)) => {
                if ext.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(Http1Error::Protocol(
                        "invalid chunk extension bytes".to_owned(),
                    ));
                }
                h
            }
            None => size_line.as_str(),
        };
        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Http1Error::Protocol(format!("invalid chunk size '{hex}'")));
        }
        let size = u64::from_str_radix(hex, 16)
            .map_err(|_| Http1Error::Protocol(format!("invalid chunk size '{hex}'")))?;
        if size == 0 {
            loop {
                let trailer =
                    read_crlf_line(stream, &mut buf, MAX_HTTP_HEADER_BYTES, idle_timeout).await?;
                if trailer.is_empty() {
                    if !buf.is_empty() {
                        return Err(Http1Error::Protocol(
                            "unexpected trailing bytes after chunked terminator".to_owned(),
                        ));
                    }
                    sink.flush()?;
                    return Ok(written);
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len().saturating_add(2));
                if trailer_bytes > MAX_HTTP_HEADER_BYTES {
                    return Err(Http1Error::LimitExceeded(
                        "HTTP chunked trailers exceeded 16 KiB".to_owned(),
                    ));
                }
            }
        }
        if written.saturating_add(size) > max_bytes {
            return Err(Http1Error::LimitExceeded(
                "chunked body exceeded max_bytes".to_owned(),
            ));
        }

        let mut remaining = size;
        while remaining > 0 {
            if buf.is_empty() && read_more(stream, &mut buf, idle_timeout).await? == 0 {
                return Err(Http1Error::Io("truncated chunk payload".to_owned()));
            }
            let take = usize::try_from(remaining.min(u64::try_from(buf.len()).unwrap_or(u64::MAX)))
                .unwrap_or(buf.len());
            let chunk: Vec<u8> = buf.drain(..take).collect();
            sink.push(&chunk).await?;
            let delta = u64::try_from(chunk.len()).unwrap_or(0);
            written = written.saturating_add(delta);
            remaining = remaining.saturating_sub(delta);
        }

        while buf.len() < 2 {
            if read_more(stream, &mut buf, idle_timeout).await? == 0 {
                return Err(Http1Error::Io(
                    "missing CRLF after chunk payload".to_owned(),
                ));
            }
        }
        if buf.get(..2) != Some(b"\r\n".as_slice()) {
            return Err(Http1Error::Protocol(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        buf.drain(..2);
    }
}

/// Decodes an in-memory RFC 9112 chunked body slice up to `max_bytes`.
pub async fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, Http1Error> {
    let mut cursor = std::io::Cursor::new(raw);
    let mut out = Vec::new();
    let mut sink = Http1ChunkSink::Writer(&mut out);
    stream_chunked_body(
        &mut cursor,
        Vec::new(),
        max_bytes,
        Duration::from_secs(5),
        &mut sink,
    )
    .await?;
    Ok(out)
}

async fn write_and_read_head<S>(
    stream: &mut S,
    req: &[u8],
    idle_timeout: Duration,
) -> Result<(ParsedHttp1Head, Vec<u8>), Http1Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(idle_timeout, stream.write_all(req))
        .await
        .map_err(|_| Http1Error::Timeout("HTTP request write idle timeout".to_owned()))?
        .map_err(|e| Http1Error::Io(e.to_string()))?;
    tokio::time::timeout(idle_timeout, stream.flush())
        .await
        .map_err(|_| Http1Error::Timeout("HTTP request flush idle timeout".to_owned()))?
        .map_err(|e| Http1Error::Io(e.to_string()))?;

    let mut buf = Vec::with_capacity(4_096);
    let mut scratch = [0u8; READ_SCRATCH_BYTES];
    let header_end = loop {
        let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
            .await
            .map_err(|_| Http1Error::Timeout("HTTP header read idle timeout".to_owned()))?
            .map_err(|e| Http1Error::Io(e.to_string()))?;
        if n == 0 {
            return Err(Http1Error::Io(
                "unexpected EOF before HTTP headers".to_owned(),
            ));
        }
        if let Some(s) = scratch.get(..n) {
            buf.extend_from_slice(s);
        }
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HTTP_HEADER_BYTES {
                return Err(Http1Error::LimitExceeded(
                    "HTTP response headers exceeded 16 KiB".to_owned(),
                ));
            }
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(Http1Error::LimitExceeded(
                "HTTP response headers exceeded 16 KiB".to_owned(),
            ));
        }
    };

    let header_bytes = buf
        .get(..header_end)
        .ok_or_else(|| Http1Error::Protocol("HTTP header slice error".to_owned()))?;
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| Http1Error::Protocol("non-UTF8 HTTP response headers".to_owned()))?;
    let parsed = parse_http1_head(header_str)?;
    let initial = buf.split_off(header_end.saturating_add(4));
    Ok((parsed, initial))
}

async fn drain_body_to_sink<S, W>(
    stream: &mut S,
    parsed: &ParsedHttp1Head,
    initial: Vec<u8>,
    max_bytes: u64,
    idle_timeout: Duration,
    sink: &mut Http1ChunkSink<'_, W>,
) -> Result<u64, Http1Error>
where
    S: AsyncRead + Unpin,
    W: Write,
{
    let mut scratch = [0u8; READ_SCRATCH_BYTES];
    if parsed.chunked {
        stream_chunked_body(stream, initial, max_bytes, idle_timeout, sink).await
    } else if let Some(expected_len) = parsed.content_length {
        if expected_len > max_bytes {
            return Err(Http1Error::LimitExceeded(
                "HTTP Content-Length exceeded max_bytes".to_owned(),
            ));
        }
        if u64::try_from(initial.len()).unwrap_or(u64::MAX) > expected_len {
            return Err(Http1Error::Protocol(
                "HTTP response contained unexpected trailing bytes past Content-Length".to_owned(),
            ));
        }
        let mut written = u64::try_from(initial.len()).unwrap_or(0);
        sink.push(&initial).await?;
        while written < expected_len {
            let remain = expected_len.saturating_sub(written);
            let cap = usize::try_from(remain.min(READ_SCRATCH_BYTES as u64))
                .unwrap_or(READ_SCRATCH_BYTES);
            let slice = scratch
                .get_mut(..cap)
                .ok_or_else(|| Http1Error::Io("scratch buffer bounds error".to_owned()))?;
            let n = tokio::time::timeout(idle_timeout, stream.read(slice))
                .await
                .map_err(|_| Http1Error::Timeout("HTTP body read idle timeout".to_owned()))?
                .map_err(|e| Http1Error::Io(e.to_string()))?;
            if n == 0 {
                return Err(Http1Error::Io(
                    "unexpected EOF before Content-Length satisfied".to_owned(),
                ));
            }
            let chunk = slice
                .get(..n)
                .ok_or_else(|| Http1Error::Io("read slice bounds error".to_owned()))?;
            sink.push(chunk).await?;
            written = written.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        sink.flush()?;
        Ok(written)
    } else {
        let mut written = u64::try_from(initial.len()).unwrap_or(u64::MAX);
        if written > max_bytes {
            return Err(Http1Error::LimitExceeded(
                "HTTP response body exceeded max_bytes".to_owned(),
            ));
        }
        sink.push(&initial).await?;
        loop {
            let n = tokio::time::timeout(idle_timeout, stream.read(&mut scratch))
                .await
                .map_err(|_| Http1Error::Timeout("HTTP body read idle timeout".to_owned()))?
                .map_err(|e| Http1Error::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            let next_total = written.saturating_add(u64::try_from(n).unwrap_or(0));
            if next_total > max_bytes {
                return Err(Http1Error::LimitExceeded(
                    "HTTP response body exceeded max_bytes".to_owned(),
                ));
            }
            let chunk = scratch
                .get(..n)
                .ok_or_else(|| Http1Error::Io("read slice bounds error".to_owned()))?;
            sink.push(chunk).await?;
            written = next_total;
        }
        sink.flush()?;
        Ok(written)
    }
}

/// Sends an HTTP/1.1 request, optionally enforces `expected_status`, and streams the decoded body
/// directly into `sink` under per-operation `idle_timeout` and overall `total_timeout`.
pub async fn exchange_http1_to_sink<S, W>(
    stream: &mut S,
    req: &[u8],
    expected_status: Option<u16>,
    max_bytes: u64,
    idle_timeout: Duration,
    total_timeout: Duration,
    sink: &mut Http1ChunkSink<'_, W>,
) -> Result<(ParsedHttp1Head, u64), Http1Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: Write,
{
    tokio::time::timeout(total_timeout, async {
        let (parsed, initial) = write_and_read_head(stream, req, idle_timeout).await?;
        if let Some(exp) = expected_status
            && parsed.status_code != exp
        {
            return Err(Http1Error::UnexpectedStatus(parsed.status_code));
        }
        let written =
            drain_body_to_sink(stream, &parsed, initial, max_bytes, idle_timeout, sink).await?;
        Ok((parsed, written))
    })
    .await
    .map_err(|_| Http1Error::Timeout("HTTP transfer exceeded total timeout".to_owned()))?
}

/// Sends an HTTP/1.1 request and buffers up to `max_bytes` of decoded response body (or skips the
/// body completely when `allow_empty_body` is `true`, e.g., for `HEAD`).
pub async fn exchange_http1_buffered<S>(
    stream: &mut S,
    req: &[u8],
    allow_empty_body: bool,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Http1Response, Http1Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        let (parsed, initial) = write_and_read_head(stream, req, timeout).await?;
        if allow_empty_body {
            if !initial.is_empty() {
                return Err(Http1Error::Protocol(
                    "unexpected body bytes on empty-body HTTP response".to_owned(),
                ));
            }
            return Ok(Http1Response {
                status_code: parsed.status_code,
                headers: parsed.headers,
                body: Vec::new(),
            });
        }
        let mut body = Vec::new();
        let mut sink = Http1ChunkSink::Writer(&mut body);
        drain_body_to_sink(stream, &parsed, initial, max_bytes, timeout, &mut sink).await?;
        Ok(Http1Response {
            status_code: parsed.status_code,
            headers: parsed.headers,
            body,
        })
    })
    .await
    .map_err(|_| Http1Error::Timeout("HTTP/1.1 exchange timed out".to_owned()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_strictly_and_rejects_smuggling() {
        let ok = parse_http1_head(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\nX-Test: val",
        )
        .unwrap();
        assert_eq!(ok.status_code, 200);
        assert_eq!(ok.content_length, Some(5));
        assert!(!ok.chunked);
        assert_eq!(ok.headers.get("x-test").map(String::as_str), Some("val"));

        let ok10 = parse_http1_head("HTTP/1.0 204\r\nReplay-Nonce: abc").unwrap();
        assert_eq!(ok10.status_code, 204);
        assert_eq!(
            ok10.headers.get("replay-nonce").map(String::as_str),
            Some("abc")
        );

        for bad in [
            "",
            "HTTP/1.1 bad\r\n",
            "HTTP/2 200 OK",
            "HTTP/1.1 99 bad",
            "HTTP/1.1 200OK",
            "HTTP/1.1 200 OK\nContent-Length: 0",
            "HTTP/1.1 200 OK\rContent-Length: 0",
            "HTTP/1.1 200 OK\r\n folded: 1",
            "HTTP/1.1 200 OK\r\nNoColon",
            "HTTP/1.1 200 OK\r\nBad Name: 1",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2",
            "HTTP/1.1 200 OK\r\nContent-Length: abc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
        ] {
            assert!(parse_http1_head(bad).is_err(), "should reject: {bad:?}");
        }
        assert!(is_http_tchar(b'A') && is_http_tchar(b'-') && !is_http_tchar(b' '));
        assert_eq!(find_header_end(b"a\r\n\r\nb"), Some(1));
    }

    #[tokio::test]
    async fn decodes_chunked_and_handles_embedded_terminator_and_errors() {
        let embedded = b"prefix\r\n0\r\n\r\nsuffix";
        let framed = format!("{:x}\r\n", embedded.len())
            .into_bytes()
            .into_iter()
            .chain(embedded.iter().copied())
            .chain(*b"\r\n0\r\nX-Check: ok\r\n\r\n")
            .collect::<Vec<_>>();
        assert_eq!(decode_chunked_body(&framed, 1024).await.unwrap(), embedded);
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", 32)
                .await
                .unwrap(),
            b"hello world"
        );
        for bad in [
            b"5\r\nhe".as_slice(),
            b"5".as_slice(),
            b"zz\r\n".as_slice(),
            b" 5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\r\nhelloxx0\r\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\n\r\njunk".as_slice(),
            b"5\r\nhello\r\n0\r\nX-Bad: 1\n\r\n".as_slice(),
            b"5;bad\x01ext\r\nhello\r\n0\r\n\r\n".as_slice(),
        ] {
            let max = if bad == b"5\r\nhello\r\n0\r\n\r\n".as_slice() {
                4
            } else {
                1024
            };
            assert!(
                decode_chunked_body(bad, max).await.is_err(),
                "should reject: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn exchanges_buffered_and_streaming_over_duplex() {
        let embedded = b"head\r\n0\r\n\r\ntail";
        let framed = format!("{:x}\r\n", embedded.len())
            .into_bytes()
            .into_iter()
            .chain(embedded.iter().copied())
            .chain(*b"\r\n0\r\n\r\n")
            .collect::<Vec<_>>();

        let (mut cli, mut srv) = tokio::io::duplex(4096);
        let framed_clone = framed.clone();
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            srv.write_all(&framed_clone[..10]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            srv.write_all(&framed_clone[10..]).await.unwrap();
            let _ = srv.shutdown().await;
        });
        let resp = exchange_http1_buffered(
            &mut cli,
            b"GET / HTTP/1.1\r\n\r\n",
            false,
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, embedded);
        t.await.unwrap();

        // Streaming channel sink + expected_status rejection.
        let (mut cli, mut srv) = tokio::io::duplex(1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nbye")
                .await
                .unwrap();
        });
        let (tx, _rx) = mpsc::channel(4);
        let mut sink = Http1ChunkSink::<std::io::Sink>::Channel(&tx);
        let err = exchange_http1_to_sink(
            &mut cli,
            b"GET / HTTP/1.1\r\n\r\n",
            Some(200),
            1024,
            Duration::from_secs(2),
            Duration::from_secs(2),
            &mut sink,
        )
        .await
        .unwrap_err();
        assert_eq!(err, Http1Error::UnexpectedStatus(404));
        t.await.unwrap();

        // HEAD allow_empty_body skips reading body.
        let (mut cli, mut srv) = tokio::io::duplex(1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 OK\r\nReplay-Nonce: n1\r\nContent-Length: 99\r\n\r\n")
                .await
                .unwrap();
        });
        let resp = exchange_http1_buffered(
            &mut cli,
            b"HEAD /nonce HTTP/1.1\r\n\r\n",
            true,
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(resp.body.is_empty());
        assert_eq!(
            resp.headers.get("replay-nonce").map(String::as_str),
            Some("n1")
        );
        t.await.unwrap();

        // EOF-delimited body and truncated Content-Length.
        let (mut cli, mut srv) = tokio::io::duplex(1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
                .await
                .unwrap();
            let _ = srv.shutdown().await;
        });
        let resp = exchange_http1_buffered(
            &mut cli,
            b"GET /eof HTTP/1.1\r\n\r\n",
            false,
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.body, b"hello");
        t.await.unwrap();

        let (mut cli, mut srv) = tokio::io::duplex(1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
                .await
                .unwrap();
            let _ = srv.shutdown().await;
        });
        assert!(
            exchange_http1_buffered(
                &mut cli,
                b"GET /trunc HTTP/1.1\r\n\r\n",
                false,
                1024,
                Duration::from_secs(2),
            )
            .await
            .is_err()
        );
        t.await.unwrap();

        let (mut cli, mut srv) = tokio::io::duplex(1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 OK\r\nReplay-Nonce: n1\r\n\r\nextra")
                .await
                .unwrap();
            let _ = srv.shutdown().await;
        });
        assert!(
            exchange_http1_buffered(
                &mut cli,
                b"HEAD /nonce HTTP/1.1\r\n\r\n",
                true,
                1024,
                Duration::from_secs(2),
            )
            .await
            .is_err()
        );
        t.await.unwrap();

        // Single large read containing >16 KiB header terminated by CRLFCRLF must fail closed.
        let (mut cli, mut srv) = tokio::io::duplex(32 * 1024);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv.read(&mut req).await;
            let mut big = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 256);
            big.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Pad: ");
            big.resize(MAX_HTTP_HEADER_BYTES + 64, b'a');
            big.extend_from_slice(b"\r\n\r\n");
            let _ = srv.write_all(&big).await;
            let _ = srv.shutdown().await;
        });
        assert!(matches!(
            exchange_http1_buffered(
                &mut cli,
                b"GET /big-hdr HTTP/1.1\r\n\r\n",
                false,
                1024,
                Duration::from_secs(2),
            )
            .await,
            Err(Http1Error::LimitExceeded(_))
        ));
        t.await.unwrap();
    }
}
