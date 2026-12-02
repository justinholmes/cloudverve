//! HTTP/1.1 receive path for replies that carry plaintext secrets.
//!
//! HTTP framing and body bytes live in bounded, zeroizing allocations. The
//! connection handles a single request, so it cannot replay a mutation.

mod connect;

use std::sync::Arc;

use reqwest::{header::HeaderValue, Method, StatusCode};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::lookup_host,
};
use tokio_rustls::TlsConnector;
use url::{Position, Url};
use zeroize::{Zeroize, Zeroizing};

use crate::{BaoError, ResponseBuffer, Result, TOKEN_HEADER};

const FRAMING_LIMIT: usize = 16 * 1024;
const HEADER_LIMIT: usize = 128;

pub(super) async fn request(
    method: &Method,
    url: &Url,
    token: Option<&HeaderValue>,
    body: Option<&[u8]>,
    tls: &Arc<rustls::ClientConfig>,
    limit: usize,
    wrap_ttl: Option<&'static str>,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>)> {
    if !matches!(url.scheme(), "https" | "http") {
        return Err(BaoError::InvalidPath);
    }
    let host = url
        .host_str()
        .ok_or(BaoError::InvalidPath)?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().ok_or(BaoError::InvalidPath)?;
    let addresses = lookup_host((host, port))
        .await
        .map_err(|_| BaoError::Transport)?
        .collect();
    let content_type = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let body = body.unwrap_or_default();
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n{content_type}Content-Length: {}\r\n",
        &url[Position::BeforePath..Position::AfterQuery],
        &url[Position::BeforeHost..Position::AfterPort],
        body.len(),
    );
    if let Some(ttl) = wrap_ttl {
        head.push_str("X-Vault-Wrap-TTL: ");
        head.push_str(ttl);
        head.push_str("\r\n");
    }
    if url.scheme() == "https" {
        let name = ServerName::try_from(host.to_owned()).map_err(|_| BaoError::InvalidPath)?;
        let connector = TlsConnector::from(tls.clone());
        let stream = connect::race(addresses, |address| {
            connect::tls(address, &connector, &name)
        })
        .await?;
        exchange(stream, &head, token, body, limit).await
    } else {
        // Only the loopback test client accepts a non-HTTPS address.
        let stream = connect::race(addresses, connect::tcp).await?;
        exchange(stream, &head, token, body, limit).await
    }
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    head: &str,
    token: Option<&HeaderValue>,
    body: &[u8],
    limit: usize,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>)> {
    {
        let token_size = token.map_or(0, |value| TOKEN_HEADER.len() + value.len() + 4);
        let mut headers = Zeroizing::new(Vec::with_capacity(head.len() + token_size + 2));
        headers.extend_from_slice(head.as_bytes());
        if let Some(token) = token {
            headers.extend_from_slice(TOKEN_HEADER.as_bytes());
            headers.extend_from_slice(b": ");
            headers.extend_from_slice(token.as_bytes());
            headers.extend_from_slice(b"\r\n");
        }
        headers.extend_from_slice(b"\r\n");
        stream
            .write_all(&headers)
            .await
            .map_err(|_| BaoError::Transport)?;
    }
    stream
        .write_all(body)
        .await
        .map_err(|_| BaoError::Transport)?;
    stream.flush().await.map_err(|_| BaoError::Transport)?;
    read_response(stream, limit).await
}

enum Framing {
    Length(u64),
    Chunked,
    CloseDelimited,
}

fn parse_head(bytes: &[u8]) -> Result<Option<(usize, StatusCode, Framing)>> {
    let mut headers = [httparse::EMPTY_HEADER; HEADER_LIMIT];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(size) = response.parse(bytes).map_err(|_| BaoError::Decode)?
    else {
        return Ok(None);
    };
    let status = StatusCode::from_u16(response.code.ok_or(BaoError::Decode)?)
        .map_err(|_| BaoError::Decode)?;
    let mut length = None;
    let mut chunked = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(header.value).map_err(|_| BaoError::Decode)?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(BaoError::Decode);
            }
            let value = value.parse().map_err(|_| BaoError::Decode)?;
            if length
                .replace(value)
                .is_some_and(|previous| previous != value)
            {
                return Err(BaoError::Decode);
            }
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !header.value.eq_ignore_ascii_case(b"chunked") {
                return Err(BaoError::Decode);
            }
            chunked = true;
        }
    }
    let framing = match (chunked, length) {
        (true, Some(_)) => return Err(BaoError::Decode),
        _ if status.is_informational()
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED =>
        {
            Framing::Length(0)
        }
        (true, None) => Framing::Chunked,
        (false, Some(length)) => Framing::Length(length),
        (false, None) => Framing::CloseDelimited,
    };
    Ok(Some((size, status, framing)))
}

async fn read_response(
    stream: impl AsyncRead + Unpin,
    limit: usize,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>)> {
    let mut input = Input::new(stream);
    let (status, framing) = loop {
        if let Some((size, status, framing)) = parse_head(input.available())? {
            input.consume(size);
            if status == StatusCode::SWITCHING_PROTOCOLS {
                return Err(BaoError::Decode);
            }
            if !status.is_informational() {
                break (status, framing);
            }
        } else {
            input.require_more().await?;
        }
    };

    let length = match framing {
        Framing::Length(length) => Some(length),
        _ => None,
    };
    let mut body = ResponseBuffer::new(length, limit)?;
    match framing {
        Framing::Length(length) => input.read_body_bytes(&mut body, length).await?,
        Framing::CloseDelimited => loop {
            body.append(input.available())?;
            input.consume(input.available().len());
            if !input.fill().await? {
                break;
            }
        },
        Framing::Chunked => loop {
            let (size, length) = loop {
                match httparse::parse_chunk_size(input.available()).map_err(|_| BaoError::Decode)? {
                    httparse::Status::Complete(chunk) => break chunk,
                    httparse::Status::Partial => input.require_more().await?,
                }
            };
            input.consume(size);
            if length == 0 {
                // Read the trailer block through its terminating empty line.
                while input.read_line().await? != 2 {}
                break;
            }
            input.read_body_bytes(&mut body, length).await?;
            if input.read_line().await? != 2 {
                return Err(BaoError::Decode);
            }
        },
    }
    Ok((status, body.bytes))
}

struct Input<R> {
    stream: R,
    bytes: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> Input<R> {
    fn new(stream: R) -> Self {
        Self {
            stream,
            bytes: Zeroizing::new(vec![0; FRAMING_LIMIT]),
            start: 0,
            end: 0,
        }
    }

    fn available(&self) -> &[u8] {
        &self.bytes[self.start..self.end]
    }

    fn consume(&mut self, length: usize) {
        let new_start = self.start + length;
        self.bytes[self.start..new_start].zeroize();
        self.start = new_start;
    }

    async fn fill(&mut self) -> Result<bool> {
        if self.start != 0 {
            self.bytes.copy_within(self.start..self.end, 0);
            let remaining = self.end - self.start;
            self.bytes[remaining..self.end].zeroize();
            self.start = 0;
            self.end = remaining;
        }
        if self.end == self.bytes.len() {
            return Err(BaoError::Decode);
        }
        let read = self
            .stream
            .read(&mut self.bytes[self.end..])
            .await
            .map_err(|_| BaoError::Transport)?;
        self.end += read;
        Ok(read != 0)
    }

    async fn require_more(&mut self) -> Result<()> {
        self.fill().await?.then_some(()).ok_or(BaoError::Transport)
    }

    async fn read_body_bytes(&mut self, body: &mut ResponseBuffer, length: u64) -> Result<()> {
        let start = body.bytes.len();
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= body.limit - start)
            .ok_or(BaoError::ResponseTooLarge)?;
        let buffered = self.available().len().min(length);
        body.bytes.resize(start + length, 0);
        body.bytes[start..start + buffered].copy_from_slice(&self.available()[..buffered]);
        self.consume(buffered);
        self.stream
            .read_exact(&mut body.bytes[start + buffered..])
            .await
            .map_err(|_| BaoError::Transport)?;
        Ok(())
    }

    async fn read_line(&mut self) -> Result<usize> {
        loop {
            if let Some(end) = self
                .available()
                .windows(2)
                .position(|window| window == b"\r\n")
            {
                let length = end + 2;
                self.consume(length);
                return Ok(length);
            }
            self.require_more().await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchanges_a_secret_response_on_a_stream() {
        let (client, mut server) = tokio::io::duplex(9);
        let head = "POST /v1/transit/decrypt/example HTTP/1.1\r\nContent-Length: 2\r\n";
        let token = HeaderValue::from_static("test-token");
        let respond = async {
            let expected = format!("{head}{TOKEN_HEADER}: test-token\r\n\r\n{{}}");
            let mut received = vec![0; expected.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected.as_bytes());
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply")
                .await
                .unwrap();
        };
        let (response, ()) = tokio::join!(exchange(client, head, Some(&token), b"{}", 5), respond);
        let (status, body) = response.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_slice(), b"reply");
    }

    #[tokio::test]
    async fn streams_fragmented_chunked_body() {
        let (input, mut output) = tokio::io::duplex(9);
        let send = async move {
            for fragment in [
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n".as_slice(),
                b"abcd\r\n1\r\ne\r\n0\r\nTrailer: yes\r\n\r\n",
            ] {
                output.write_all(fragment).await.unwrap();
            }
        };
        let (response, ()) = tokio::join!(read_response(input, 5), send);
        let (status, body) = response.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_slice(), b"abcde");
        assert_eq!(body.capacity(), 5);
    }

    #[tokio::test]
    async fn bounds_known_chunked_and_close_delimited_responses() {
        for message in [
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\n\r\nsecret".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nsecret",
        ] {
            let (status, body) = read_response(message, 6).await.unwrap();
            assert!(status.is_success() || status == StatusCode::BAD_REQUEST);
            assert_eq!(body.as_slice(), b"secret");
            assert_eq!(body.capacity(), 6);
            assert_eq!(
                read_response(message, 5).await.unwrap_err(),
                BaoError::ResponseTooLarge
            );
        }
    }

    #[tokio::test]
    async fn rejects_truncated_or_ambiguous_secret_responses() {
        assert_eq!(
            read_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsec".as_slice(),
                6
            )
            .await
            .unwrap_err(),
            BaoError::Transport
        );
        assert_eq!(
            read_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n"
                    .as_slice(),
                6
            )
            .await
            .unwrap_err(),
            BaoError::Decode
        );
    }
}
