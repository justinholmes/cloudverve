use std::{future::Future, net::SocketAddr, time::Duration};

use futures_util::{stream::FuturesUnordered, StreamExt};
use rustls::pki_types::ServerName;
use tokio::{
    net::TcpStream,
    time::{sleep_until, Instant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};

use crate::{BaoError, Result};

const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

pub(super) async fn tcp(address: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(|_| BaoError::Transport)?;
    stream.set_nodelay(true).map_err(|_| BaoError::Transport)?;
    Ok(stream)
}

pub(super) async fn tls(
    address: SocketAddr,
    connector: &TlsConnector,
    name: &ServerName<'static>,
) -> Result<TlsStream<TcpStream>> {
    connector
        .connect(name.clone(), tcp(address).await?)
        .await
        .map_err(|_| BaoError::Transport)
}

/// Race connections in interleaved resolver order under the caller's request timeout.
/// The attempts run in this future, so returning or timing out drops the losers.
pub(super) async fn race<T, F>(
    addresses: Vec<SocketAddr>,
    mut connect: impl FnMut(SocketAddr) -> F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let mut addresses = interleave(addresses).peekable();
    let first = addresses.next().ok_or(BaoError::Transport)?;
    let mut attempts = FuturesUnordered::new();
    attempts.push(connect(first));
    let mut next_start = Instant::now() + ATTEMPT_DELAY;
    loop {
        if attempts.is_empty() && addresses.peek().is_none() {
            return Err(BaoError::Transport);
        }
        tokio::select! {
            result = attempts.next(), if !attempts.is_empty() => {
                if let Some(Ok(stream)) = result {
                    return Ok(stream);
                }
            }
            () = sleep_until(next_start), if addresses.peek().is_some() => {
                let address = addresses.next().expect("another address was available");
                attempts.push(connect(address));
                next_start = Instant::now() + ATTEMPT_DELAY;
            }
        }
    }
}

fn interleave(addresses: Vec<SocketAddr>) -> impl Iterator<Item = SocketAddr> {
    let ipv6_first = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == ipv6_first);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    std::iter::from_fn(move || {
        let next = first.next().or_else(|| second.next());
        std::mem::swap(&mut first, &mut second);
        next
    })
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::pending};

    use tokio::time::{sleep, timeout};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn reachable_second_family_wins_while_first_address_is_blackholed() {
        struct Cancel<'a>(&'a Cell<bool>);
        impl Drop for Cancel<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        // The test resolver returns two IPv6 addresses before IPv4. Simulate a
        // silent drop for the non-routable address, independent of host routing.
        let blackhole: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let other_v6 = "[2001:db8::2]:443".parse().unwrap();
        let reachable = "127.0.0.1:443".parse().unwrap();
        let resolved = vec![blackhole, other_v6, reachable];
        let cancelled = &Cell::new(false);
        let started = Instant::now();
        let budget = Duration::from_secs(2);
        let winner = timeout(
            budget,
            race(resolved, |address| async move {
                match address {
                    addr if addr == blackhole => {
                        let _cancel = Cancel(cancelled);
                        pending().await
                    }
                    addr if addr == reachable => {
                        assert_eq!(started.elapsed(), ATTEMPT_DELAY);
                        // A connection wins only after its handshake completes.
                        sleep(Duration::from_millis(10)).await;
                        Ok(addr)
                    }
                    _ => panic!("the second IPv6 address must follow IPv4"),
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, reachable);
        assert_eq!(started.elapsed(), Duration::from_millis(260));
        assert!(cancelled.get());
    }

    #[test]
    fn interleaves_families_and_keeps_each_familys_resolver_order() {
        let a = "192.0.2.1:443".parse().unwrap();
        let b = "192.0.2.2:443".parse().unwrap();
        let c = "192.0.2.3:443".parse().unwrap();
        let x = "[2001:db8::1]:443".parse().unwrap();
        let y = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(
            interleave(vec![a, b, x, c, y]).collect::<Vec<_>>(),
            [a, x, b, y, c]
        );
    }
}
