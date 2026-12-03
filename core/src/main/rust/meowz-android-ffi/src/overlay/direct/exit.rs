//! Network exit for identified apps intentionally outside the Clash policy.
//! Socket authorization runs before connecting, and is separate from the
//! underlay hook the proxy transports and ZeroTier themselves use.
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv6Addr};

pub(crate) fn physical_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && a != 0
                && a != 28
                && !(a == 172 && b == 19 && c == 0 && d <= 3)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return physical_destination(IpAddr::V4(v4));
            }
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_loopback()
                && v6.segments()[..3]
                    != Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0).segments()[..3]
        }
    }
}

pub(crate) async fn tcp(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    dst: SocketAddr,
    host: &crate::host::Host,
) -> std::io::Result<()> {
    use std::{io, os::fd::AsRawFd, time::Duration};
    use tokio::net::TcpSocket;
    if !physical_destination(dst.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "synthetic direct destination",
        ));
    }
    let socket = match dst {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    authorize(host, socket.as_raw_fd())?;
    let mut remote = tokio::time::timeout(Duration::from_secs(10), socket.connect(dst)).await??;
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}

const DIRECT_UDP_RECEIVE_CAPACITY: usize = u16::MAX as usize;

thread_local! {
    // Shared by flows on this runtime thread, rather than reserved per flow.
    static DIRECT_UDP_RECEIVE_SCRATCH: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(vec![0; DIRECT_UDP_RECEIVE_CAPACITY]);
}

fn poll_direct_udp_payload(
    cx: &mut std::task::Context<'_>,
    poll: impl FnOnce(
        &mut std::task::Context<'_>,
        &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>>,
) -> std::task::Poll<std::io::Result<Vec<u8>>> {
    DIRECT_UDP_RECEIVE_SCRATCH.with(|scratch| {
        let mut scratch = scratch.borrow_mut();
        let mut buf = tokio::io::ReadBuf::new(&mut scratch);
        // poll_recv cannot retain the ReadBuf on Pending. Copy on Ready so
        // neither the scratch nor its borrow crosses an await or task migration.
        poll(cx, &mut buf).map(|result| result.map(|()| buf.filled().to_vec()))
    })
}

pub(crate) mod udp {
    use super::*;
    use parking_lot::Mutex;
    use std::{collections::HashMap, io, os::fd::AsRawFd, time::Duration};
    use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};

    type Key = (SocketAddr, SocketAddr);
    use super::super::UdpDatagram;
    struct Flow {
        owner: Vec<String>,
        tx: mpsc::Sender<Vec<u8>>,
        task: JoinHandle<()>,
    }

    impl Drop for Flow {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    // The same physical socket must carry all datagrams in a flow, e.g. QUIC.
    // Bounded capacity, a short idle deadline and per-flow queues cap memory.
    #[derive(Default)]
    pub(crate) struct Flows(Mutex<HashMap<Key, Flow>>);

    impl Flows {
        pub fn transmit(
            &self,
            key: Key,
            owner: Vec<String>,
            data: Vec<u8>,
            reply: mpsc::Sender<UdpDatagram>,
            host: std::sync::Arc<crate::host::Host>,
        ) {
            if !physical_destination(key.1.ip()) {
                return;
            }
            let mut flows = self.0.lock();
            if let Some(flow) = flows
                .get(&key)
                .filter(|f| !f.task.is_finished() && f.owner == owner)
            {
                let _ = flow.tx.try_send(data);
                return;
            }
            flows.remove(&key);
            flows.retain(|_, flow| !flow.task.is_finished());
            if flows.len() >= 256 {
                return;
            }
            let (tx, rx) = mpsc::channel(16);
            let _ = tx.try_send(data);
            let task_owner = owner.clone();
            let task = tokio::spawn(async move {
                let _ = run(key, task_owner, rx, reply, host).await;
            });
            flows.insert(key, Flow { owner, tx, task });
        }
    }

    async fn run(
        key: Key,
        owner: Vec<String>,
        mut ingress: mpsc::Receiver<Vec<u8>>,
        reply: mpsc::Sender<UdpDatagram>,
        host: std::sync::Arc<crate::host::Host>,
    ) -> io::Result<()> {
        let socket = match key.1 {
            SocketAddr::V4(_) => UdpSocket::bind("0.0.0.0:0").await?,
            SocketAddr::V6(_) => UdpSocket::bind("[::]:0").await?,
        };
        authorize(&host, socket.as_raw_fd())?;
        socket.connect(key.1).await?;
        let ttl = Duration::from_secs(30);
        let idle = tokio::time::sleep(ttl);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                data = ingress.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    authorize(&host, socket.as_raw_fd())?;
                    socket.send(&data).await?;
                    idle.as_mut().reset(tokio::time::Instant::now() + ttl);
                }
                payload = std::future::poll_fn(|cx| {
                    poll_direct_udp_payload(cx, |cx, buf| socket.poll_recv(cx, buf))
                }) => {
                    let payload = payload?;
                    let mut current = super::super::lookup_packages(key.0, key.1).await;
                    current.sort_unstable();
                    current.dedup();
                    if current != owner {
                        return Ok(());
                    }
                    let _ = reply.try_send(UdpDatagram { payload, src: key.1, dst: key.0 });
                }
                () = &mut idle => return Ok(()),
            }
        }
    }
}

fn authorize(host: &crate::host::Host, fd: i32) -> std::io::Result<()> {
    if host.protect_socket(fd, true) {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "Android refused direct VPN egress",
    ))
}
