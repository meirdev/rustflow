use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;
use std::{fmt, io};

use futures_core::Stream;
use jiff::Timestamp;
use socket2::SockRef;
use tokio::io::ReadBuf;
use tokio::net::{ToSocketAddrs, UdpSocket};

use super::source::{Datagram, MAX_DATAGRAM, canonical};
use super::{
    Batch, NetflowProcessor, Processor, Raw, Read, SflowProcessor, item, queue_flows, read_batch,
    read_packet,
};
use crate::common_flow::CommonFlow;

pub type AsyncNetflowReader = AsyncReader<NetflowProcessor>;
pub type AsyncSflowReader = AsyncReader<SflowProcessor>;

pub struct AsyncReader<P> {
    socket: UdpSocket,
    buffer: Vec<u8>,
    processor: P,
    pending: VecDeque<CommonFlow>,
}

impl<P: fmt::Debug> fmt::Debug for AsyncReader<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncReader")
            .field("socket", &self.socket)
            .field("processor", &self.processor)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl<P: Processor + Default> AsyncReader<P> {
    pub async fn bind(address: impl ToSocketAddrs) -> io::Result<Self> {
        Ok(Self::new(UdpSocket::bind(address).await?, P::default()))
    }
}

impl<P: Processor> AsyncReader<P> {
    pub fn new(socket: UdpSocket, processor: P) -> Self {
        Self {
            socket,
            buffer: vec![0; MAX_DATAGRAM],
            processor,
            pending: VecDeque::new(),
        }
    }

    pub fn with_recv_buffer_size(self, size: usize) -> io::Result<Self> {
        SockRef::from(&self.socket).set_recv_buffer_size(size)?;
        Ok(self)
    }

    pub fn recv_buffer_size(&self) -> io::Result<usize> {
        SockRef::from(&self.socket).recv_buffer_size()
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    pub fn processor(&self) -> &P {
        &self.processor
    }

    pub fn processor_mut(&mut self) -> &mut P {
        &mut self.processor
    }

    pub async fn read_datagram(&mut self) -> io::Result<Read<Batch>> {
        poll_fn(|cx| self.poll_read_datagram(cx)).await
    }

    pub async fn read_raw(&mut self) -> io::Result<Read<Raw<P::Packet>>> {
        poll_fn(|cx| self.poll_read_raw(cx)).await
    }

    pub async fn read(&mut self) -> io::Result<Read<CommonFlow>> {
        poll_fn(|cx| self.poll_read(cx)).await
    }

    /// The flows alone: malformed datagrams are passed over.
    pub fn flows(mut self) -> impl Stream<Item = io::Result<CommonFlow>> {
        Reads(move |cx: &mut Context<'_>| poll_item(|| self.poll_read(cx)))
    }

    /// Every packet, and the malformed datagrams between them.
    pub fn raw(mut self) -> impl Stream<Item = io::Result<Read<Raw<P::Packet>>>> {
        Reads(move |cx: &mut Context<'_>| self.poll_read_raw(cx))
    }

    /// The packets alone: malformed datagrams are passed over.
    pub fn packets(mut self) -> impl Stream<Item = io::Result<Raw<P::Packet>>> {
        Reads(move |cx: &mut Context<'_>| poll_item(|| self.poll_read_raw(cx)))
    }

    fn poll_read_datagram(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Read<Batch>>> {
        let (length, from) = ready!(self.poll_recv(cx))?;
        let datagram = datagram(&self.buffer[..length], from);
        Poll::Ready(Ok(read_batch(&mut self.processor, datagram)))
    }

    fn poll_read_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Read<Raw<P::Packet>>>> {
        let (length, from) = ready!(self.poll_recv(cx))?;
        let datagram = datagram(&self.buffer[..length], from);
        Poll::Ready(Ok(read_packet(&mut self.processor, datagram)))
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Read<CommonFlow>>> {
        loop {
            if let Some(flow) = self.pending.pop_front() {
                return Poll::Ready(Ok(Read::Item(flow)));
            }
            let (length, from) = ready!(self.poll_recv(cx))?;
            let datagram = datagram(&self.buffer[..length], from);
            if let Some(malformed) = queue_flows(&mut self.processor, datagram, &mut self.pending) {
                return Poll::Ready(Ok(malformed));
            }
        }
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut buffer = ReadBuf::new(&mut self.buffer);
        let from = ready!(self.socket.poll_recv_from(cx, &mut buffer))?;
        Poll::Ready(Ok((buffer.filled().len(), canonical(from))))
    }
}

impl<P: Processor + Unpin> Stream for AsyncReader<P> {
    type Item = io::Result<Read<CommonFlow>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().poll_read(cx).map(Some)
    }
}

/// The stream of what a function polls. A socket has no end, and so neither
/// has the stream.
struct Reads<F>(F);

// The function is only ever called, never pinned.
impl<F> Unpin for Reads<F> {}

impl<T, F: FnMut(&mut Context<'_>) -> Poll<io::Result<T>>> Stream for Reads<F> {
    type Item = io::Result<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        (self.get_mut().0)(cx).map(Some)
    }
}

fn poll_item<T>(mut poll_read: impl FnMut() -> Poll<io::Result<Read<T>>>) -> Poll<io::Result<T>> {
    loop {
        if let Some(item) = item(ready!(poll_read())) {
            return Poll::Ready(item);
        }
    }
}

fn datagram(payload: &[u8], from: SocketAddr) -> Datagram<'_> {
    Datagram {
        payload,
        from,
        received: Timestamp::now(),
        now: Instant::now(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn an_ipv4_sender_to_a_dual_stack_socket_has_its_ipv4_address() {
        let mut reader = AsyncNetflowReader::bind("[::]:0").await.unwrap();
        let port = reader.socket().local_addr().unwrap().port();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender
            .send_to(b"flows", (Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();

        let read = timeout(Duration::from_secs(5), reader.read_datagram()).await;
        let Read::Malformed { from, .. } = read.unwrap().unwrap() else {
            panic!("it is no flow datagram");
        };
        assert_eq!(from, sender.local_addr().unwrap());
    }
}
