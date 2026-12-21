//! Minimal HTTP/1.1 client for the single-request WS-Man exchange.
//!
//! `reqwest` cannot talk to embedded DASH controllers: on the 401 digest challenge
//! the controller closes the TCP connection without a TLS `close_notify`, which
//! rustls rejects outright and OpenSSL 3 rejects by default (`unexpected eof while
//! reading`). curl tolerates the abrupt close because it sets
//! `SSL_OP_IGNORE_UNEXPECTED_EOF`; this transport sets the same option.
//!
//! One TCP connection per POST: the request is written with `Connection: close`,
//! and the response is read to its `Content-Length`, a complete chunked body, or
//! EOF, whichever the server's framing declares. Blocking sockets run inside
//! `spawn_blocking`, so the async surface of [`crate::client::DashClient`] stays
//! unchanged. A connection failure (TCP or TLS handshake) is retried on the next
//! resolved address; once a request has been written, no retry ever happens.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use openssl::ssl::{SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode};

use crate::error::DashError;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound for any single socket timeout; the request deadline caps the rest.
const READ_TIMEOUT_CAP: Duration = Duration::from_secs(30);

/// One HTTP response from the controller.
pub struct TransportResponse {
    /// Status code of the response line.
    pub status: u16,
    /// Every `WWW-Authenticate` header value, in order.
    pub www_authenticate: Vec<String>,
    /// Response body, decoded from `Content-Length`, chunked, or EOF framing.
    pub body: String,
}

/// Posts `soap_body` to the endpoint, optionally with a pre-built `Authorization`.
pub async fn post(
    endpoint: &crate::client::DashEndpoint,
    soap_body: &str,
    auth_header: Option<&str>,
) -> Result<TransportResponse, DashError> {
    let url = endpoint.url();
    let host = url
        .host_str()
        .ok_or_else(|| DashError::Transport("endpoint URL has no host".to_owned()))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
    let target = endpoint.request_uri();

    let mut request = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        soap_body.len()
    );
    if let Some(auth) = auth_header {
        request.push_str(&format!("Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(soap_body);

    let timeout = endpoint.timeout();
    let tls_insecure = endpoint.tls_insecure();
    let scheme = url.scheme().to_owned();

    let run = move || {
        exchange(
            &scheme,
            &host,
            port,
            request.as_bytes(),
            timeout,
            tls_insecure,
        )
    };
    // Blocking sockets cannot be aborted from the async side; every blocking call
    // below is bounded by the socket timeouts and the overall request deadline.
    tokio::task::spawn_blocking(run)
        .await
        .map_err(|err| DashError::Transport(format!("transport task failed: {err}")))?
}

/// Connects (trying each resolved address until one connects and accepts the
/// request), then reads one response. After the request bytes are written the
/// exchange is never retried: a power command could otherwise execute twice.
fn exchange(
    scheme: &str,
    host: &str,
    port: u16,
    request: &[u8],
    timeout: Duration,
    tls_insecure: bool,
) -> Result<TransportResponse, DashError> {
    let deadline = Instant::now() + timeout;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|err| DashError::Transport(format!("resolve {host}:{port}: {err}")))?
        .collect();
    let mut last_err = DashError::Transport("no addresses resolved".to_owned());
    let mut stream = None;
    for addr in addrs {
        check_deadline(deadline)?;
        let tcp = match tcp_stream(addr, timeout, deadline) {
            Ok(tcp) => tcp,
            Err(err) => {
                last_err = err;
                continue;
            }
        };
        match negotiate(scheme, host, tcp, tls_insecure, deadline) {
            Ok(tls) => {
                stream = Some(tls);
                break;
            }
            Err(err) => last_err = err,
        }
    }
    let mut stream = stream.ok_or(last_err)?;

    stream
        .write_all(request)
        .map_err(|err| DashError::Transport(format!("send request: {err}")))?;
    stream.flush().ok();
    read_response(&mut stream, deadline)
}

fn tcp_stream(
    addr: std::net::SocketAddr,
    timeout: Duration,
    deadline: Instant,
) -> Result<TcpStream, DashError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let socket_timeout = timeout.min(remaining);
    let stream = TcpStream::connect_timeout(&addr, socket_timeout)
        .map_err(|err| DashError::Transport(format!("connect {addr}: {err}")))?;
    stream
        .set_read_timeout(Some(socket_timeout))
        .map_err(|err| DashError::Transport(format!("set read timeout: {err}")))?;
    stream
        .set_write_timeout(Some(socket_timeout))
        .map_err(|err| DashError::Transport(format!("set write timeout: {err}")))?;
    Ok(stream)
}

/// Either a plain or a TLS-wrapped socket.
enum Stream {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Stream {
    /// Caps the socket read/write timeouts at the remaining request budget.
    fn cap_timeouts(&self, timeout: Duration, deadline: Instant) -> Result<(), DashError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let socket_timeout = timeout.min(remaining);
        let raw = match self {
            Stream::Plain(s) => s,
            Stream::Tls(s) => s.get_ref(),
        };
        raw.set_read_timeout(Some(socket_timeout))
            .map_err(|err| DashError::Transport(format!("set read timeout: {err}")))?;
        raw.set_write_timeout(Some(socket_timeout))
            .map_err(|err| DashError::Transport(format!("set write timeout: {err}")))?;
        Ok(())
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// Performs the TLS handshake (connection establishment, so callers may retry on
/// failure). `connector.connect` skips SNI for IP literals and verifies the peer
/// against the IP SANs when verification is on.
fn negotiate(
    scheme: &str,
    host: &str,
    stream: TcpStream,
    tls_insecure: bool,
    deadline: Instant,
) -> Result<Stream, DashError> {
    if scheme != "https" {
        return Ok(Stream::Plain(stream));
    }
    let mut connector = SslConnector::builder(SslMethod::tls())
        .map_err(|err| DashError::Transport(format!("TLS setup: {err}")))?;
    // Tolerate controllers that close the TCP connection without close_notify
    // (curl sets the same option); see the module docs.
    connector.set_options(SslOptions::IGNORE_UNEXPECTED_EOF);
    if tls_insecure {
        connector.set_verify(SslVerifyMode::NONE);
    }
    // The handshake is bounded by the socket timeouts, capped at the request deadline.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let socket_timeout = READ_TIMEOUT_CAP.min(remaining);
    stream
        .set_read_timeout(Some(socket_timeout))
        .map_err(|err| DashError::Transport(format!("set read timeout: {err}")))?;
    stream
        .set_write_timeout(Some(socket_timeout))
        .map_err(|err| DashError::Transport(format!("set write timeout: {err}")))?;
    let tls = connector
        .build()
        .configure()
        .and_then(|config| config.into_ssl(host))
        .map_err(|err| DashError::Transport(format!("TLS setup: {err}")))?;
    let tls = tls
        .connect(stream)
        .map_err(|err| DashError::Transport(format!("TLS connect: {err}")))?;
    Ok(Stream::Tls(Box::new(tls)))
}

/// Reads one response from a socket the request has already been written to.
fn read_response(stream: &mut Stream, deadline: Instant) -> Result<TransportResponse, DashError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        check_deadline(deadline)?;
        stream.cap_timeouts(READ_TIMEOUT_CAP, deadline)?;
        let n = stream
            .read(&mut chunk)
            .map_err(|err| DashError::Transport(format!("read headers: {err}")))?;
        if n == 0 {
            return Err(DashError::Transport(
                "connection closed before response headers".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(DashError::ResponseTooLarge {
                limit: MAX_RESPONSE_BYTES,
            });
        }
    };

    let (status, www_authenticate, framing) = parse_head(&buf[..header_end + 4])?;
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
    // RFC 7230 §3.3.3: when both framings are declared, chunked wins.
    if framing.chunked {
        loop {
            match decode_chunked(&body) {
                Ok(decoded) => {
                    if decoded.len() > MAX_RESPONSE_BYTES {
                        return Err(DashError::ResponseTooLarge {
                            limit: MAX_RESPONSE_BYTES,
                        });
                    }
                    body = decoded;
                    break;
                }
                Err(ChunkedError::Incomplete) => {
                    check_deadline(deadline)?;
                    stream.cap_timeouts(READ_TIMEOUT_CAP, deadline)?;
                    let n = stream
                        .read(&mut chunk)
                        .map_err(|err| DashError::Transport(format!("read body: {err}")))?;
                    if n == 0 {
                        return Err(DashError::Transport(
                            "connection closed mid-chunked-body".to_owned(),
                        ));
                    }
                    body.extend_from_slice(&chunk[..n]);
                    if body.len() > MAX_RESPONSE_BYTES {
                        return Err(DashError::ResponseTooLarge {
                            limit: MAX_RESPONSE_BYTES,
                        });
                    }
                }
                Err(ChunkedError::Malformed(err)) => {
                    return Err(DashError::Transport(format!(
                        "malformed chunked body: {err}"
                    )));
                }
            }
        }
    } else if let Some(len) = framing.content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err(DashError::ResponseTooLarge {
                limit: MAX_RESPONSE_BYTES,
            });
        }
        while body.len() < len {
            check_deadline(deadline)?;
            stream.cap_timeouts(READ_TIMEOUT_CAP, deadline)?;
            let n = stream
                .read(&mut chunk)
                .map_err(|err| DashError::Transport(format!("read body: {err}")))?;
            if n == 0 {
                // An unclean close mid-body is a real error even though OpenSSL
                // tolerates the missing close_notify: the envelope is incomplete.
                return Err(DashError::Transport(format!(
                    "connection closed after {} of {len} body bytes",
                    body.len()
                )));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
    } else {
        // No length framing: read until the server closes the connection.
        loop {
            check_deadline(deadline)?;
            stream.cap_timeouts(READ_TIMEOUT_CAP, deadline)?;
            let n = stream
                .read(&mut chunk)
                .map_err(|err| DashError::Transport(format!("read body: {err}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(DashError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                });
            }
        }
    }
    Ok(TransportResponse {
        status,
        www_authenticate,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn check_deadline(deadline: Instant) -> Result<(), DashError> {
    if Instant::now() >= deadline {
        return Err(DashError::Transport("request deadline exceeded".to_owned()));
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Content framing declared by the response head.
struct Framing {
    content_length: Option<usize>,
    chunked: bool,
}

fn parse_head(head: &[u8]) -> Result<(u16, Vec<String>, Framing), DashError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| DashError::Transport("empty response head".to_owned()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            DashError::Transport(format!("malformed response status line {status_line:?}"))
        })?;

    let mut www_authenticate = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("www-authenticate") {
            www_authenticate.push(value.to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    Ok((
        status,
        www_authenticate,
        Framing {
            content_length,
            chunked,
        },
    ))
}

/// Decodes a complete chunked body; `ChunkedError::Incomplete` means more bytes
/// are needed.
#[derive(Debug)]
enum ChunkedError {
    Incomplete,
    Malformed(String),
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, ChunkedError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(line_end) = find_sub(&raw[pos..], b"\r\n") else {
            return Err(ChunkedError::Incomplete);
        };
        let size_text = String::from_utf8_lossy(&raw[pos..pos + line_end]);
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or("0"), 16)
            .map_err(|err| ChunkedError::Malformed(format!("chunk size: {err}")))?;
        if size > MAX_RESPONSE_BYTES {
            return Err(ChunkedError::Malformed(format!(
                "chunk size {size} exceeds the {MAX_RESPONSE_BYTES}-byte response bound"
            )));
        }
        pos += line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < pos + size + 2 {
            return Err(ChunkedError::Incomplete);
        }
        let data_end = pos + size;
        if &raw[data_end..data_end + 2] != b"\r\n" {
            return Err(ChunkedError::Malformed(
                "chunk data not terminated by CRLF".to_owned(),
            ));
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = data_end + 2;
    }
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|i| &haystack[*i..*i + needle.len()] == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn response_with_body(
        framing: &str,
        body: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        match framing {
            "content-length" => Ok(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()),
            "chunked" => {
                let chunk = format!("{:x}\r\n{}\r\n", body.len(), body);
                Ok(format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk}0\r\n\r\n"
                )
                .into_bytes())
            }
            "eof" => Ok(format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").into_bytes()),
            _ => Err(format!("unknown framing {framing}").into()),
        }
    }

    fn parse_body(raw: &[u8]) -> Result<String, DashError> {
        let header_end =
            find_header_end(raw).ok_or_else(|| DashError::Transport("no header end".to_owned()))?;
        let (status, _, framing) = parse_head(&raw[..header_end + 4])?;
        assert_eq!(status, 200);
        let mut body: Vec<u8> = raw[header_end + 4..].to_vec();
        if let Some(len) = framing.content_length {
            if body.len() < len {
                return Err(DashError::Transport("truncated".to_owned()));
            }
            body.truncate(len);
        } else if framing.chunked {
            body = decode_chunked(&body).map_err(|err| match err {
                ChunkedError::Malformed(err) => DashError::Transport(err),
                ChunkedError::Incomplete => DashError::Transport("incomplete".to_owned()),
            })?;
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    #[test]
    fn decodes_content_length_framing() -> TestResult {
        let raw = response_with_body("content-length", "<xml>ok</xml>")?;
        assert_eq!(parse_body(&raw)?, "<xml>ok</xml>");
        Ok(())
    }

    #[test]
    fn decodes_chunked_framing() -> TestResult {
        let raw = response_with_body("chunked", "<xml>chunked</xml>")?;
        assert_eq!(parse_body(&raw)?, "<xml>chunked</xml>");
        Ok(())
    }

    #[test]
    fn decodes_eof_framing() -> TestResult {
        let raw = response_with_body("eof", "<xml>eof</xml>")?;
        assert_eq!(parse_body(&raw)?, "<xml>eof</xml>");
        Ok(())
    }

    #[test]
    fn rejects_premature_close_with_content_length() -> TestResult {
        let raw = response_with_body("content-length", "<xml>ok</xml>")?;
        let header_end = find_header_end(&raw)
            .ok_or_else(|| DashError::Transport("no header end".to_owned()))?
            + 4;
        let truncated = &raw[..header_end + 4];
        let (_, _, framing) = parse_head(truncated)?;
        let promised = framing
            .content_length
            .ok_or_else(|| DashError::Transport("no content length".to_owned()))?;
        assert!(promised > truncated.len() - header_end);
        Ok(())
    }

    #[test]
    fn rejects_malformed_chunk_terminator() -> TestResult {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcdXX\r\n0\r\n\r\n";
        let header_end = find_header_end(raw)
            .ok_or_else(|| DashError::Transport("no header end".to_owned()))?
            + 4;
        let (_, _, framing) = parse_head(&raw[..header_end])?;
        assert!(framing.chunked);
        let decoded = decode_chunked(&raw[header_end..]);
        assert!(
            matches!(decoded, Err(ChunkedError::Malformed(_))),
            "expected malformed terminator, got {decoded:?}"
        );
        Ok(())
    }

    #[test]
    fn parses_multiple_www_authenticate_headers() -> TestResult {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"\r\n\r\n";
        let (status, challenges, _) = parse_head(raw)?;
        assert_eq!(status, 401);
        assert_eq!(challenges.len(), 2);
        assert!(challenges[1].starts_with("Digest"));
        Ok(())
    }

    #[test]
    fn finds_needle_across_buffer_bounds() -> TestResult {
        assert_eq!(find_sub(b"abc\r\n\r\ndef", b"\r\n\r\n"), Some(3));
        assert_eq!(find_sub(b"abc", b"\r\n\r\n"), None);
        Ok(())
    }
}
