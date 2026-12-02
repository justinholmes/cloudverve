//! Confirm that the server processed data sent after client authentication
//! before exposing a physical connection to the gRPC transport.

use std::{
    io::{self, Cursor},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use rustls::{
    pki_types::ServerName,
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
    ClientConfig, SignatureAlgorithm, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{client::TlsStream, TlsConnector};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const ACK: u8 = 1;
const MAX_FRAME: usize = 16_384;
const MAX_SERVER_PREFACE: usize = 64 * 1024;

pub(super) async fn connect<I>(
    mut config: Arc<ClientConfig>,
    credential: &CertifiedKey,
    name: ServerName<'static>,
    stream: I,
) -> io::Result<ConfirmedH2<TlsStream<I>>>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let signed = Arc::new(AtomicBool::new(false));
    let mut credential = credential.clone();
    credential.key = Arc::new(TrackedKey {
        key: credential.key,
        signed: signed.clone(),
    });
    Arc::make_mut(&mut config).client_auth_cert_resolver =
        Arc::new(SingleCertAndKey::from(credential));
    let tls = TlsConnector::from(config).connect(name, stream).await?;
    if !signed.load(Ordering::Relaxed) {
        return Err(io::Error::other(
            "fabric peer did not request client authentication",
        ));
    }
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::other("fabric peer did not negotiate HTTP/2"));
    }
    ConfirmedH2::confirm(tls).await
}

#[derive(Debug)]
struct TrackedKey {
    key: Arc<dyn SigningKey>,
    signed: Arc<AtomicBool>,
}

impl SigningKey for TrackedKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.key.choose_scheme(offered)?;
        Some(Box::new(TrackedSigner {
            signer,
            signed: self.signed.clone(),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

#[derive(Debug)]
struct TrackedSigner {
    signer: Box<dyn Signer>,
    signed: Arc<AtomicBool>,
}

impl Signer for TrackedSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signature = self.signer.sign(message)?;
        self.signed.store(true, Ordering::Relaxed);
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.signer.scheme()
    }
}

/// The probe sends the HTTP/2 preface, an empty SETTINGS frame and a nonce PING.
/// Replay the server's preface for tonic and consume tonic's duplicate magic
/// bytes. Tonic sends its own SETTINGS and handles the connection from there.
pub(super) struct ConfirmedH2<I> {
    stream: I,
    server_preface: Cursor<Vec<u8>>,
    client_preface: usize,
}

impl<I: AsyncRead + AsyncWrite + Unpin> ConfirmedH2<I> {
    async fn confirm(mut stream: I) -> io::Result<Self> {
        let mut nonce = [0; 8];
        aws_lc_rs::rand::fill(&mut nonce).map_err(io::Error::other)?;

        // A response to this nonce requires the peer to read past the TLS
        // client CertificateVerify and Finished on this same connection.
        stream.write_all(PREFACE).await?;
        stream
            .write_all(&[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0])
            .await?;
        stream.write_all(&[0, 0, 8, PING, 0, 0, 0, 0, 0]).await?;
        stream.write_all(&nonce).await?;
        stream.flush().await?;

        let mut server_preface = Vec::new();
        let mut settings_ack = false;
        let mut ping_ack = false;
        let mut received = 0;
        while !settings_ack || !ping_ack {
            let mut header = [0; 9];
            stream.read_exact(&mut header).await?;
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            received += header.len() + length;
            if length > MAX_FRAME || received > MAX_SERVER_PREFACE {
                return Err(invalid_preface());
            }
            let kind = header[3];
            let ack = header[4] & ACK != 0;
            let stream_id =
                u32::from_be_bytes(header[5..9].try_into().expect("stream ID")) & 0x7fff_ffff;
            if server_preface.is_empty() && (kind != SETTINGS || ack || stream_id != 0) {
                return Err(invalid_preface());
            }

            match (kind, ack, stream_id, length) {
                (SETTINGS, true, 0, 0) if !settings_ack => settings_ack = true,
                (PING, true, 0, 8) if !ping_ack => {
                    let mut reply = [0; 8];
                    stream.read_exact(&mut reply).await?;
                    if reply != nonce {
                        return Err(invalid_preface());
                    }
                    ping_ack = true;
                }
                (SETTINGS | PING, true, _, _) => return Err(invalid_preface()),
                _ => {
                    server_preface.extend_from_slice(&header);
                    let start = server_preface.len();
                    server_preface.resize(start + length, 0);
                    stream.read_exact(&mut server_preface[start..]).await?;
                }
            }
        }
        Ok(Self {
            stream,
            server_preface: Cursor::new(server_preface),
            client_preface: 0,
        })
    }
}

fn invalid_preface() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid fabric HTTP/2 preface")
}

impl<I: AsyncRead + Unpin> AsyncRead for ConfirmedH2<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let io = self.get_mut();
        if io.server_preface.position() < io.server_preface.get_ref().len() as u64 {
            Pin::new(&mut io.server_preface).poll_read(cx, buf)
        } else {
            Pin::new(&mut io.stream).poll_read(cx, buf)
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for ConfirmedH2<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let io = self.get_mut();
        if io.client_preface < PREFACE.len() {
            let remaining = &PREFACE[io.client_preface..];
            let count = bytes.len().min(remaining.len());
            if bytes[..count] != remaining[..count] {
                return Poll::Ready(Err(invalid_preface()));
            }
            io.client_preface += count;
            return Poll::Ready(Ok(count));
        }
        Pin::new(&mut io.stream).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn confirmation_requires_the_same_connection_to_echo_the_nonce() {
        let (client, mut peer) = tokio::io::duplex(256);
        let (result, ()) = tokio::join!(ConfirmedH2::confirm(client), async {
            let mut probe = [0; PREFACE.len() + 9 + 9 + 8];
            peer.read_exact(&mut probe).await.unwrap();
            assert_eq!(&probe[..PREFACE.len()], PREFACE);
            let mut reply = probe[probe.len() - 8..].to_vec();
            reply[0] ^= 1;

            peer.write_all(&[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            peer.write_all(&[0, 0, 0, SETTINGS, ACK, 0, 0, 0, 0])
                .await
                .unwrap();
            peer.write_all(&[0, 0, 8, PING, ACK, 0, 0, 0, 0])
                .await
                .unwrap();
            peer.write_all(&reply).await.unwrap();
        });
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
    }
}
