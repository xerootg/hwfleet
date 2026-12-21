//! Minimal HTTP/1.1 client for the single-request WS-Man exchange.
//!
//! `reqwest` cannot talk to embedded DASH controllers: on the 401 digest challenge
//! the controller closes the TCP connection without a TLS `close_notify`, which
//! rustls rejects outright and OpenSSL 3 rejects by default (`unexpected eof while
//! reading`). curl tolerates the abrupt close because it sets
//! `SSL_OP_IGNORE_UNEXPECTED_EOF`; this transport sets the same option.
//!
//! One TCP connection per POST: the request is written with `Connection: close`,
//! and the response is read to its `Content-Length` or to EOF, whichever comes
//! first. Blocking sockets run inside `spawn_blocking`, so the async surface of
//! [`crate::client::DashClient`] stays unchanged.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};

use openssl::ssl::{SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode};

use crate::error::DashError;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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
    let path = if url.path() == "/" {
        "/wsman".to_owned()
    } else {
        url.path().to_owned()
    };

    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n",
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
    // Blocking sockets cannot be aborted by `tokio::time::timeout`; the socket
    // read/write timeouts below bound every blocking call instead.
    tokio::task::spawn_blocking(run)
        .await
        .map_err(|err| DashError::Transport(format!("transport task failed: {err}")))?
}

/// Connects (trying each resolved address in turn), writes one request, and reads
/// the whole response.
fn exchange(
    scheme: &str,
    host: &str,
    port: u16,
    request: &[u8],
    timeout: std::time::Duration,
    tls_insecure: bool,
) -> Result<TransportResponse, DashError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|err| DashError::Transport(format!("resolve {host}:{port}: {err}")))?
        .collect();
    let mut last_err = "no addresses resolved".to_owned();
    for addr in addrs {
        let stream = match tcp_stream(addr, timeout) {
            Ok(stream) => stream,
            Err(err) => {
                last_err = err;
                continue;
            }
        };
        match respond(scheme, host, stream, request, tls_insecure) {
            Ok(response) => return Ok(response),
            Err(err) => last_err = err,
        }
    }
    Err(DashError::Transport(last_err))
}

fn tcp_stream(
    addr: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|err| format!("connect {addr}: {err}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("set read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("set write timeout: {err}"))?;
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

fn respond(
    scheme: &str,
    host: &str,
    stream: TcpStream,
    request: &[u8],
    tls_insecure: bool,
) -> Result<TransportResponse, String> {
    let mut stream = if scheme == "https" {
        let mut connector =
            SslConnector::builder(SslMethod::tls()).map_err(|err| format!("TLS setup: {err}"))?;
        // Tolerate controllers that close the TCP connection without close_notify
        // (curl sets the same option); see the module docs.
        connector.set_options(SslOptions::IGNORE_UNEXPECTED_EOF);
        if tls_insecure {
            connector.set_verify(SslVerifyMode::NONE);
        }
        let connector = connector.build();
        let tls = connector
            .connect(host, stream)
            .map_err(|err| format!("TLS connect: {err}"))?;
        Stream::Tls(Box::new(tls))
    } else {
        Stream::Plain(stream)
    };

    stream
        .write_all(request)
        .map_err(|err| format!("send request: {err}"))?;
    stream.flush().ok();

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("read headers: {err}"))?;
        if n == 0 {
            return Err("connection closed before response headers".to_owned());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(DashError::ResponseTooLarge {
                limit: MAX_RESPONSE_BYTES,
            }
            .to_string());
        }
    };

    let (status, www_authenticate, framing) = parse_head(&buf[..header_end + 4])?;
    let body_start = header_end + 4;
    let mut body: Vec<u8> = buf[body_start..].to_vec();
    if framing.content_length.is_some() || framing.chunked {
        // Read until the framing is satisfied; `read_to_end_of_stream` below covers
        // the plain close-framed case.
        loop {
            if framing.content_length.is_some_and(|len| body.len() >= len) {
                break;
            }
            if framing.chunked && chunked_complete(&body).is_ok() {
                break;
            }
            let n = stream
                .read(&mut chunk)
                .map_err(|err| format!("read body: {err}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(DashError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                }
                .to_string());
            }
        }
        if let Some(len) = framing.content_length {
            body.truncate(len);
        } else if framing.chunked {
            body = chunked_complete(&body)
                .map_err(|err| err.to_string())
                .unwrap_or_default();
        }
    } else {
        // No length framing: read until the server closes the connection.
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(DashError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                }
                .to_string());
            }
        }
    }

    Ok(TransportResponse {
        status,
        www_authenticate,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Content framing declared by the response head.
struct Framing {
    content_length: Option<usize>,
    chunked: bool,
}

fn parse_head(head: &[u8]) -> Result<(u16, Vec<String>, Framing), String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty response head".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed response status line {status_line:?}"))?;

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

/// Decodes a complete chunked body; `Err(Incomplete)` means more bytes are needed.
struct Incomplete;

fn chunked_complete(raw: &[u8]) -> Result<Vec<u8>, IncompleteOrError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(line_end) = find_sub(&raw[pos..], b"\r\n") else {
            return Err(IncompleteOrError::Incomplete(Incomplete));
        };
        let size_text = String::from_utf8_lossy(&raw[pos..pos + line_end]);
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or("0"), 16)
            .map_err(|err| IncompleteOrError::Err(format!("malformed chunk size: {err}")))?;
        pos += line_end + 2;
        if size == 0 {
            // Consume trailing CRLF of the last chunk if present.
            return Ok(std::mem::take(&mut out));
        }
        if raw.len() < pos + size + 2 {
            return Err(IncompleteOrError::Incomplete(Incomplete));
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
        if pos > raw.len() {
            return Err(IncompleteOrError::Incomplete(Incomplete));
        }
    }
}

enum IncompleteOrError {
    Incomplete(Incomplete),
    Err(String),
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|i| &haystack[*i..*i + needle.len()] == needle)
}

impl std::fmt::Display for IncompleteOrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IncompleteOrError::Err(err) => f.write_str(err),
            IncompleteOrError::Incomplete(_) => f.write_str("incomplete chunked body"),
        }
    }
}
