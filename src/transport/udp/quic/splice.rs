//! Verbatim UDP relay to the camouflage origin — the QUIC analogue of the TCP
//! REALITY fallback splice (`crate::handshake::server::relay_fallback`).
//!
//! When a UDP flow reaching the QUIC listener is NOT a provably-authenticated
//! ParallaX client (a probe, garbage, a non-v1 / non-Initial packet, or — once the
//! Initial marker lands — an unauthenticated ClientHello), its datagrams are
//! forwarded **byte-for-byte** to the real origin's UDP/443 and the origin's
//! replies are sent back to the client through the listening socket. The active
//! prober therefore completes its handshake against the TRUE origin (real cert,
//! real H3 SETTINGS, real behaviour) and ParallaX emits no QUIC bytes of its own —
//! exactly the property the TCP plane already has, with zero per-origin config.
//!
//! This module is the relay ENGINE only; the decide-to-splice fork lives in the
//! endpoint driver ([`super::endpoint`]). The relay is origin-agnostic and never
//! parses, decrypts, or reframes QUIC — it preserves datagram boundaries verbatim,
//! so it cannot itself become a fingerprint distinct from a transparent forwarder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

static SPLICE_MEMORY_SLOTS: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(256)));

struct SpliceReservation {
    _fds: crate::transport::fd_budget::ExtraFdReservation<'static>,
    _memory: OwnedSemaphorePermit,
}

/// Receive-buffer size for the origin→client pump: the largest possible UDP
/// datagram payload (65535 minus the 8-byte UDP header), mirroring
/// [`crate::config::MAX_UDP_PAYLOAD_BYTES`]. The client→origin direction forwards
/// each datagram verbatim with no relay-imposed cap (on Linux a single inbound
/// datagram of up to 64 KiB reaches [`SpliceFlow::forward`] through the endpoint's
/// GRO gather buffer), so the pump must be equally generous: sizing it to the
/// endpoint's recv cap silently truncated larger origin datagrams, corrupting the
/// relayed flow and making the relay a non-transparent forwarder (finding #35).
const MAX_RELAY_PAYLOAD: usize = crate::config::MAX_UDP_PAYLOAD_BYTES as usize;

/// One spliced flow: a connected UDP socket toward the origin plus the background
/// task pumping origin→client replies back through the listening socket. Dropping
/// it aborts the pump and closes the upstream socket (the relay ends).
pub(crate) struct SpliceFlow {
    /// Connected, non-blocking std socket toward the origin, for synchronous
    /// client→origin sends from the driver's `on_datagram`. A direct non-blocking
    /// syscall avoids tokio's cached-readiness `try_send`, which can spuriously
    /// report `WouldBlock` on a freshly registered socket and silently drop the
    /// first forwarded datagram.
    send_sock: std::net::UdpSocket,
    pump: tokio::task::JoinHandle<()>,
    _fds: Arc<SpliceReservation>,
}

impl Drop for SpliceFlow {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

impl SpliceFlow {
    /// Open a relay for `client` toward `origin`, forwarding the client's first
    /// datagram (`first`) now and pumping origin replies back to `client` via
    /// `listen` (the QUIC listener socket, so replies carry the address the client
    /// sent to). The upstream socket is `connect()`ed to `origin`, so only the
    /// origin's datagrams are received and a stray off-path sender cannot inject.
    ///
    /// Synchronous (no `.await`) so the endpoint driver's synchronous `on_datagram`
    /// fork can open a relay inline: a `connect()`ed UDP socket needs no network
    /// round-trip, and the first `send` only queues into the socket buffer. Must be
    /// called from within a Tokio runtime (the driver task) — `from_std` registers
    /// the recv half with the reactor and the pump is spawned there.
    pub(crate) fn open(
        listen: Arc<UdpSocket>,
        client: SocketAddr,
        origin: SocketAddr,
        first: &[u8],
    ) -> std::io::Result<SpliceFlow> {
        let fds = crate::transport::tcp::try_reserve_extra_fds(2)?.ok_or_else(|| {
            std::io::Error::other("UDP origin splice descriptor budget exhausted")
        })?;
        Self::open_reserved(listen, client, origin, first, fds)
    }

    fn open_reserved(
        listen: Arc<UdpSocket>,
        client: SocketAddr,
        origin: SocketAddr,
        first: &[u8],
        fds: crate::transport::fd_budget::ExtraFdReservation<'static>,
    ) -> std::io::Result<Self> {
        let memory = SPLICE_MEMORY_SLOTS
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::Error::other("UDP origin splice memory budget exhausted"))?;
        let fds = Arc::new(SpliceReservation {
            _fds: fds,
            _memory: memory,
        });
        let recv_std = std::net::UdpSocket::bind(upstream_bind_for(origin))?;
        recv_std.connect(origin)?;
        allow_fragmentation(&recv_std, origin.is_ipv6());
        // Non-blocking is required by `UdpSocket::from_std` and is shared with the
        // cloned send half (O_NONBLOCK is a per-open-file-description flag).
        recv_std.set_nonblocking(true)?;
        let send_sock = recv_std.try_clone()?;
        // Verbatim: exact bytes, single datagram, no coalesce/split/reframe.
        send_sock.send(first)?;
        let to_origin = Arc::new(UdpSocket::from_std(recv_std)?);
        let pump_fds = fds.clone();
        let pump = tokio::spawn(async move {
            pump_origin_to_client(to_origin, listen, client).await;
            drop(pump_fds);
        });
        Ok(SpliceFlow {
            send_sock,
            pump,
            _fds: fds,
        })
    }

    /// Forward a subsequent client→origin datagram verbatim (non-blocking). A
    /// `WouldBlock` (origin socket buffer full) drops this datagram, which is benign
    /// for a relay — the client's QUIC stack treats it as ordinary packet loss.
    pub(crate) fn forward(&self, data: &[u8]) -> std::io::Result<()> {
        match self.send_sock.send(data) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Pump origin→client: every datagram the origin sends is relayed back to the
/// client through the listening socket verbatim, until the upstream socket errors
/// or the flow is dropped. The buffer holds the largest possible UDP datagram
/// ([`MAX_RELAY_PAYLOAD`]) so an origin datagram is never silently truncated —
/// symmetric with the uncapped client→origin forward.
///
/// Sizing it down (and growing on demand) would cut the memory a `MAX_SPLICE_FLOWS`
/// flood can pin, but there is no portable way to tell a full buffer from a
/// truncated datagram, so the first over-sized datagram of every flow would have to
/// be dropped or relayed short — re-opening exactly the non-transparent forwarding
/// that finding #35 closed. The flood cost is hard-bounded by the flow cap and the
/// relay is 1:1, so transparency wins here.
async fn pump_origin_to_client(
    to_origin: Arc<UdpSocket>,
    listen: Arc<UdpSocket>,
    client: SocketAddr,
) {
    let mut buf = vec![0u8; MAX_RELAY_PAYLOAD];
    loop {
        match to_origin.recv(&mut buf).await {
            Ok(n) => {
                // A send failure to the client (gone / unreachable) ends the relay.
                if listen.send_to(&buf[..n], client).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// Let the kernel FRAGMENT an oversized relayed datagram instead of refusing it.
///
/// Linux turns on UDP path-MTU discovery by default (udp(7)): it sets DF and fails
/// a `send` larger than the known path MTU with `EMSGSIZE`. That breaks the relay's
/// verbatim contract for exactly the datagrams the origin splice exists to cover —
/// a prober's over-MTU datagram is fragmented in flight, reassembled by our kernel,
/// and must then be passed on. Refusing it would leave ParallaX silent where the
/// real origin answers, which is the distinguisher the splice removes. Asking for
/// fragmentation reproduces what the prober's own path already did.
///
/// Best-effort: on a kernel or platform without the option the relay still works
/// for every within-MTU datagram, which is all of normal QUIC.
#[cfg(target_os = "linux")]
fn allow_fragmentation(socket: &std::net::UdpSocket, is_ipv6: bool) {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let (level, optname, value) = if is_ipv6 {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DONT,
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
        )
    };
    let value: libc::c_int = value;
    // SAFETY: setsockopt with a pointer to a stack-local c_int of matching length on
    // a valid borrowed fd; it only mutates this socket's option state.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        );
    }
}

/// Non-Linux: UDP sends do not set DF by default, so the kernel already fragments.
#[cfg(not(target_os = "linux"))]
fn allow_fragmentation(_socket: &std::net::UdpSocket, _is_ipv6: bool) {}

/// Bind loopback origins explicitly: some macOS network configurations reject
/// sends from a wildcard-bound, connected IPv4 socket to loopback with
/// `EADDRNOTAVAIL`. Other origins retain wildcard binding and kernel source
/// address selection in the origin's address family.
fn upstream_bind_for(origin: SocketAddr) -> SocketAddr {
    let ip = match origin.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn descriptor_reservation_outlives_abort_until_socket_task_is_dropped() {
        use crate::concurrency::atomic::{AtomicUsize, Ordering};
        static BUDGET: crate::transport::fd_budget::ExtraFdBudget =
            crate::transport::fd_budget::ExtraFdBudget {
                limit: 2,
                used: AtomicUsize::new(0),
            };
        let budget = &BUDGET;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let flow = SpliceFlow::open_reserved(
            listen.clone(),
            listen.local_addr().unwrap(),
            origin.local_addr().unwrap(),
            b"first",
            budget.try_reserve(2).unwrap(),
        )
        .unwrap();
        assert!(budget.try_reserve(1).is_none());
        drop(flow);
        assert_eq!(
            budget.used.load(Ordering::Acquire),
            2,
            "abort has not yet dropped the receive task"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.used.load(Ordering::Acquire) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            budget.try_reserve(2).is_some(),
            "cancellation closes sockets and returns their permits"
        );
    }

    #[test]
    fn non_loopback_origins_keep_wildcard_binding() {
        for (origin, bind) in [
            ("192.0.2.1:443", "0.0.0.0:0"),
            ("[2001:db8::1]:443", "[::]:0"),
        ] {
            assert_eq!(
                upstream_bind_for(origin.parse().unwrap()),
                bind.parse().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn loopback_origins_relay_in_both_address_families() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(origin) = UdpSocket::bind(bind).await else {
                assert!(bind.starts_with('['), "IPv4 loopback must be available");
                eprintln!("no IPv6 loopback on this host; skipping that family");
                continue;
            };
            let origin_addr = origin.local_addr().unwrap();
            let listen = Arc::new(UdpSocket::bind(bind).await.unwrap());
            let listen_addr = listen.local_addr().unwrap();
            let client = UdpSocket::bind(bind).await.unwrap();
            let flow = SpliceFlow::open(
                listen,
                client.local_addr().unwrap(),
                origin_addr,
                b"loopback-request",
            )
            .unwrap();

            let mut buf = [0; 64];
            let (n, relay_addr) =
                tokio::time::timeout(Duration::from_secs(5), origin.recv_from(&mut buf))
                    .await
                    .expect("loopback origin receives first datagram")
                    .unwrap();
            assert_eq!(&buf[..n], b"loopback-request");
            assert_eq!(relay_addr.ip(), origin_addr.ip());
            origin.send_to(b"loopback-reply", relay_addr).await.unwrap();

            let (n, from) =
                tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                    .await
                    .expect("client receives loopback origin reply")
                    .unwrap();
            assert_eq!(&buf[..n], b"loopback-reply");
            assert_eq!(from, listen_addr);
            drop(flow);
        }
    }

    /// The relay forwards client→origin and origin→client datagrams byte-for-byte,
    /// with origin replies arriving at the client FROM the listener address (so the
    /// client's QUIC stack sees a consistent peer). This is the core "reach the true
    /// origin" property the splice provides.
    #[tokio::test]
    async fn splice_relays_verbatim_both_directions() {
        // Mock origin: echo one datagram back with a suffix (proves both directions).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; MAX_RELAY_PAYLOAD];
            let (n, from) = origin.recv_from(&mut b).await.unwrap();
            let mut reply = b[..n].to_vec();
            reply.extend_from_slice(b"-origin");
            origin.send_to(&reply, from).await.unwrap();
        });

        // The ParallaX QUIC listener socket and a client socket.
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listen_addr = listen.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        // Client sends its first datagram to the listener; the driver would read it,
        // classify it as splice-bound, and open a relay with it as `first`.
        client.send_to(b"hello", listen_addr).await.unwrap();
        let mut b = vec![0u8; MAX_RELAY_PAYLOAD];
        let (n, peer) = listen.recv_from(&mut b).await.unwrap();
        assert_eq!(peer, client_addr);
        let flow = SpliceFlow::open(listen.clone(), peer, origin_addr, &b[..n]).unwrap();

        // The origin's echo must arrive at the client, verbatim, from the listener.
        let mut rb = vec![0u8; MAX_RELAY_PAYLOAD];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut rb))
            .await
            .expect("client receives origin reply in time")
            .unwrap();
        assert_eq!(
            from, listen_addr,
            "reply must come from the listener address"
        );
        assert_eq!(
            &rb[..rn],
            b"hello-origin",
            "both directions relayed verbatim"
        );

        // A subsequent client→origin datagram also forwards verbatim.
        let origin2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin2_addr = origin2.local_addr().unwrap();
        let flow2 = SpliceFlow::open(listen.clone(), client_addr, origin2_addr, b"d0").unwrap();
        flow2.forward(b"d1").unwrap();
        let mut ob = vec![0u8; MAX_RELAY_PAYLOAD];
        let (on, _) = origin2.recv_from(&mut ob).await.unwrap();
        assert_eq!(&ob[..on], b"d0", "first datagram forwarded verbatim");
        let (on2, _) = tokio::time::timeout(Duration::from_secs(5), origin2.recv_from(&mut ob))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ob[..on2], b"d1", "subsequent datagram forwarded verbatim");

        drop(flow);
        drop(flow2);
    }

    /// An origin→client datagram larger than the endpoint's per-datagram recv cap
    /// (which used to size the pump buffer) must be relayed intact, not silently
    /// truncated: the client→origin forward imposes no relay-specific ceiling, so
    /// the pump must not either (finding #35).
    #[tokio::test]
    async fn pump_relays_origin_datagram_larger_than_recv_cap_intact() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let flow = SpliceFlow::open(listen.clone(), client_addr, origin_addr, b"first").unwrap();

        // Learn the relay's upstream address from the first forwarded datagram,
        // then reply with a patterned datagram well above the endpoint's default
        // recv cap (the old pump buffer size).
        let mut b = vec![0u8; MAX_RELAY_PAYLOAD];
        let (_, relay_addr) = origin.recv_from(&mut b).await.unwrap();
        let big: Vec<u8> = (0..2 * crate::config::DEFAULT_MAX_UDP_PAYLOAD_BYTES as usize)
            .map(|i| (i % 251) as u8)
            .collect();
        origin.send_to(&big, relay_addr).await.unwrap();

        let mut rb = vec![0u8; MAX_RELAY_PAYLOAD];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut rb))
            .await
            .expect("client receives large origin datagram in time")
            .unwrap();
        assert_eq!(rn, big.len(), "origin datagram must not be truncated");
        assert_eq!(&rb[..rn], &big[..], "origin datagram relayed intact");
        drop(flow);
    }

    /// Dropping a flow aborts its pump (no leaked task / socket).
    #[tokio::test]
    async fn dropping_flow_ends_the_relay() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let flow = SpliceFlow::open(listen, client, origin_addr, b"x").unwrap();
        let handle = flow.pump.abort_handle();
        drop(flow);
        // Give the runtime a tick to process the abort.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(handle.is_finished(), "pump task aborted on drop");
    }
}
