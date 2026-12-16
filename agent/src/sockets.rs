//! Device sockets on Linux, as `goipcontrol/remote_sim_listener.py` and
//! `goipcontrol/native_sim_relay.py` use asyncio streams.
//!
//! A `Socket` is one accepted TCP connection. Its connection thread reads it as a `Source`;
//! the relay writes to it from any thread as a `Port`. The descriptor is non-blocking:
//! bytes the kernel does not take at once wait in a user-space buffer, as in an asyncio
//! transport, and the reading thread flushes them while it waits for input. A second thread
//! that writes, closes or aborts the socket wakes the reading thread through a socket pair.
//!
//! TCP acknowledgement is the kernel's: bytes written, less the user-space buffer and the
//! send queue (`TIOCOUTQ`), while the connection is established (`Session.tcp_acknowledged`).
//! `abort` resets the connection when written bytes are unacknowledged (`expire_tcp_socket`).

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::listener::Sink;
use crate::plain_tcp::{Input, Source};
use crate::relay::Port;

/// `TCP_KEEPIDLE`, `TCP_KEEPINTVL` and `TCP_KEEPCNT` of a device connection (`keep_socket_alive`).
pub const KEEPALIVE: [(i32, i32); 3] = [(sys::TCP_KEEPIDLE, 45), (sys::TCP_KEEPINTVL, 15), (sys::TCP_KEEPCNT, 3)];
const READ_CHUNK: usize = 64 * 1024;

pub(crate) mod sys {
    use std::os::raw::{c_int, c_short, c_ulong, c_void};

    #[repr(C)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    #[repr(C)]
    struct Linger {
        onoff: c_int,
        seconds: c_int,
    }

    pub const POLLIN: c_short = 0x1;
    pub const POLLOUT: c_short = 0x4;
    const SOL_SOCKET: c_int = 1;
    const SO_KEEPALIVE: c_int = 9;
    const SO_LINGER: c_int = 13;
    const IPPROTO_TCP: c_int = 6;
    pub const TCP_KEEPIDLE: c_int = 4;
    pub const TCP_KEEPINTVL: c_int = 5;
    pub const TCP_KEEPCNT: c_int = 6;
    const TCP_INFO: c_int = 11;
    const TCP_ESTABLISHED: u8 = 1;
    /// `TIOCOUTQ`, which is `SIOCOUTQ` for a socket (asm-generic).
    const TIOCOUTQ: c_ulong = 0x5411;

    extern "C" {
        fn poll(fds: *mut PollFd, count: c_ulong, timeout: c_int) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, size: u32) -> c_int;
        fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, size: *mut u32) -> c_int;
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn bind(fd: c_int, address: *const SockAddrIn, size: u32) -> c_int;
        fn connect(fd: c_int, address: *const SockAddrIn, size: u32) -> c_int;
    }

    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: [u8; 2],
        address: [u8; 4],
        zero: [u8; 8],
    }

    impl SockAddrIn {
        fn new(address: std::net::SocketAddrV4) -> SockAddrIn {
            SockAddrIn {
                family: AF_INET,
                port: address.port().to_be_bytes(),
                address: address.ip().octets(),
                zero: [0; 8],
            }
        }
    }

    const AF_INET: u16 = 2;
    const SOCK_STREAM: c_int = 1;
    const SOCK_NONBLOCK: c_int = 0o4000;
    const SOCK_CLOEXEC: c_int = 0o2000000;
    const SO_ERROR: c_int = 4;
    const EINPROGRESS: i32 = 115;

    fn check(result: c_int) -> std::io::Result<c_int> {
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    /// Wait for the descriptors' events; an interrupted wait counts as a wakeup.
    pub fn wait(fds: &mut [PollFd], timeout_ms: c_int) -> std::io::Result<()> {
        // SAFETY: `fds` is a valid array of `pollfd` for the duration of the call.
        match check(unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout_ms) }) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(()),
            other => other.map(drop),
        }
    }

    fn set(fd: c_int, level: c_int, name: c_int, value: &[u8]) -> std::io::Result<()> {
        // SAFETY: `value` is readable for `value.len()` bytes.
        check(unsafe { setsockopt(fd, level, name, value.as_ptr().cast(), value.len() as u32) }).map(drop)
    }

    pub fn keepalive(fd: c_int, options: &[(c_int, c_int)]) -> std::io::Result<()> {
        set(fd, SOL_SOCKET, SO_KEEPALIVE, &1i32.to_ne_bytes())?;
        for &(name, value) in options {
            set(fd, IPPROTO_TCP, name, &value.to_ne_bytes())?;
        }
        Ok(())
    }

    /// Close with a reset, discarding unsent data (`SO_LINGER` on, zero seconds).
    pub fn reset_on_close(fd: c_int) -> std::io::Result<()> {
        let linger = Linger { onoff: 1, seconds: 0 };
        // SAFETY: `linger` is a plain C struct that outlives the call.
        let bytes = unsafe {
            std::slice::from_raw_parts((&linger as *const Linger).cast::<u8>(), std::mem::size_of::<Linger>())
        };
        set(fd, SOL_SOCKET, SO_LINGER, bytes)
    }

    /// A TCP connection to `target` from the local address `source`, within `timeout_ms`.
    /// The stream is non-blocking.
    pub fn connect_from(
        source: std::net::SocketAddrV4,
        target: std::net::SocketAddrV4,
        timeout_ms: c_int,
    ) -> std::io::Result<std::net::TcpStream> {
        use std::os::fd::{FromRawFd, OwnedFd};
        // SAFETY: plain system call; the descriptor is owned at once below.
        let fd = check(unsafe { socket(AF_INET as c_int, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) })?;
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let size = std::mem::size_of::<SockAddrIn>() as u32;
        // SAFETY: the address structs outlive the calls and `size` is their size.
        check(unsafe { bind(fd, &SockAddrIn::new(source), size) })?;
        if let Err(error) = check(unsafe { connect(fd, &SockAddrIn::new(target), size) }) {
            if error.raw_os_error() != Some(EINPROGRESS) {
                return Err(error);
            }
            let mut fds = [PollFd { fd, events: POLLOUT, revents: 0 }];
            wait(&mut fds, timeout_ms)?;
            if fds[0].revents == 0 {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let mut failure: c_int = 0;
            let mut length = std::mem::size_of::<c_int>() as u32;
            // SAFETY: SO_ERROR writes one `int` through the pointer.
            check(unsafe { getsockopt(fd, SOL_SOCKET, SO_ERROR, (&mut failure as *mut c_int).cast(), &mut length) })?;
            if failure != 0 {
                return Err(std::io::Error::from_raw_os_error(failure));
            }
        }
        Ok(std::net::TcpStream::from(owned))
    }

    /// Bytes in the send queue that the peer has not acknowledged, or None when the
    /// connection is not established or the kernel cannot tell.
    pub fn unacknowledged(fd: c_int) -> Option<u64> {
        let mut queued: c_int = 0;
        // SAFETY: TIOCOUTQ writes one `int` through the pointer.
        check(unsafe { ioctl(fd, TIOCOUTQ, &mut queued as *mut c_int) }).ok()?;
        let mut state = 0u8;
        let mut size = 1u32;
        // SAFETY: the kernel copies at most `size` bytes of `tcp_info`; its first byte is the state.
        check(unsafe { getsockopt(fd, IPPROTO_TCP, TCP_INFO, (&mut state as *mut u8).cast(), &mut size) }).ok()?;
        (state == TCP_ESTABLISHED && queued >= 0).then_some(queued as u64)
    }
}

/// Make the stream's close a reset that discards unsent data.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    sys::reset_on_close(stream.as_raw_fd())
}

/// A blocking TCP connection to `target` from the local address `source`, as a channel
/// dials its peer from its own tunnel address.
pub fn connect_from(source: SocketAddrV4, target: SocketAddrV4, timeout: Duration) -> io::Result<TcpStream> {
    let stream = sys::connect_from(source, target, timeout.as_millis().min(i32::MAX as u128) as i32)?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Seconds on the process's monotonic clock, as the listener and the relay count time.
pub fn now() -> f64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_secs_f64()
}

/// The close reason of a transport error, as `SimConnections.handle` maps exceptions.
fn failure_reason(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionReset => "tcp_peer_reset",
        io::ErrorKind::TimedOut => "tcp_transport_timeout",
        _ => "gateway_sim_disconnected",
    }
}

#[derive(Default)]
struct State {
    /// Accepted bytes the kernel has not taken yet.
    pending: Vec<u8>,
    written: u64,
    closing: bool,
    /// The close reason of a transport error.
    failure: Option<&'static str>,
}

struct Inner {
    stream: TcpStream,
    wake_reader: UnixStream,
    wake_writer: UnixStream,
    state: Mutex<State>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wake(&self) {
        // A full pair already holds a wakeup.
        let _ = (&self.wake_writer).write(&[1]);
    }

    fn fail(&self, state: &mut State, error: &io::Error) {
        state.failure.get_or_insert(failure_reason(error));
        state.closing = true;
        state.pending.clear();
        self.wake();
    }

    /// Hand buffered bytes to the kernel until it takes no more.
    fn flush(&self, state: &mut State) {
        let mut sent = 0;
        while sent < state.pending.len() {
            match (&self.stream).write(&state.pending[sent..]) {
                Ok(0) => break,
                Ok(size) => sent += size,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return self.fail(state, &error),
            }
        }
        state.pending.drain(..sent);
    }

    fn acknowledged(&self, state: &State, end: u64) -> Option<bool> {
        let queued = sys::unacknowledged(self.stream.as_raw_fd())?;
        Some(state.written.saturating_sub(state.pending.len() as u64).saturating_sub(queued) >= end)
    }
}

/// One accepted device connection; clones share it.
#[derive(Clone)]
pub struct Socket {
    inner: Arc<Inner>,
}

impl Socket {
    /// Take an accepted stream: non-blocking, `TCP_NODELAY` as asyncio sets it, and TCP
    /// keepalive. The Python listener turns keepalive on at registration; its 45 seconds
    /// cannot pass before the 5-second first registration deadline, so here it starts at once.
    pub fn new(stream: TcpStream) -> io::Result<Socket> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        sys::keepalive(stream.as_raw_fd(), &KEEPALIVE)?;
        let (wake_reader, wake_writer) = UnixStream::pair()?;
        wake_reader.set_nonblocking(true)?;
        wake_writer.set_nonblocking(true)?;
        Ok(Socket { inner: Arc::new(Inner { stream, wake_reader, wake_writer, state: Mutex::default() }) })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.inner.stream.as_raw_fd()
    }

    fn drain_wakeups(&self) {
        let mut buffer = [0u8; 64];
        while matches!((&self.inner.wake_reader).read(&mut buffer), Ok(size) if size > 0) {}
    }
}

impl Source for Socket {
    fn now(&self) -> f64 {
        now()
    }

    fn read(&mut self, max: usize, deadline: Option<f64>) -> Input {
        let mut buffer = vec![0u8; max.clamp(1, READ_CHUNK)];
        loop {
            let pending = {
                let mut state = self.inner.lock();
                if state.closing {
                    return Input::Eof;
                }
                if !state.pending.is_empty() {
                    self.inner.flush(&mut state);
                    if state.closing {
                        return Input::Eof;
                    }
                }
                !state.pending.is_empty()
            };
            match (&self.inner.stream).read(&mut buffer) {
                Ok(0) => return Input::Eof,
                Ok(size) => {
                    buffer.truncate(size);
                    return Input::Data(buffer);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let mut state = self.inner.lock();
                    self.inner.fail(&mut state, &error);
                    return Input::Eof;
                }
            }
            let timeout = match deadline {
                None => -1,
                Some(deadline) => {
                    let left = deadline - now();
                    if left <= 0.0 {
                        return Input::Timeout;
                    }
                    (left * 1000.0).ceil().min(i32::MAX as f64) as i32
                }
            };
            let stream_events = sys::POLLIN | if pending { sys::POLLOUT } else { 0 };
            let mut fds = [
                sys::PollFd { fd: self.inner.stream.as_raw_fd(), events: stream_events, revents: 0 },
                sys::PollFd { fd: self.inner.wake_reader.as_raw_fd(), events: sys::POLLIN, revents: 0 },
            ];
            if let Err(error) = sys::wait(&mut fds, timeout) {
                let mut state = self.inner.lock();
                self.inner.fail(&mut state, &error);
                return Input::Eof;
            }
            self.drain_wakeups();
        }
    }

    fn failure(&self) -> Option<&'static str> {
        self.inner.lock().failure
    }
}

impl Sink for Socket {
    fn write(&mut self, data: &[u8]) {
        let mut state = self.inner.lock();
        if state.closing || data.is_empty() {
            return;
        }
        state.written += data.len() as u64;
        let waiting = !state.pending.is_empty();
        state.pending.extend_from_slice(data);
        if !waiting {
            self.inner.flush(&mut state);
        }
        if !state.pending.is_empty() {
            self.inner.wake();
        }
    }

    /// Close after the bytes the kernel takes now; the reading thread sees the end of
    /// the stream, as a reader does after `writer.close()`.
    fn close(&mut self) {
        let mut state = self.inner.lock();
        if state.closing {
            return;
        }
        self.inner.flush(&mut state);
        state.closing = true;
        if state.pending.is_empty() {
            let _ = self.inner.stream.shutdown(Shutdown::Write);
        }
        state.pending.clear();
        self.inner.wake();
    }

    /// `expire_tcp_socket`: discard unacknowledged data instead of retransmitting it.
    fn abort(&mut self) {
        let mut state = self.inner.lock();
        if state.closing {
            return;
        }
        let written = state.written;
        if self.inner.acknowledged(&state, written) == Some(false) {
            let _ = sys::reset_on_close(self.inner.stream.as_raw_fd());
        }
        state.closing = true;
        state.pending.clear();
        self.inner.wake();
    }

    fn is_closing(&self) -> bool {
        self.inner.lock().closing
    }

    fn buffered(&self) -> usize {
        self.inner.lock().pending.len()
    }
}

impl Port for Socket {
    fn written(&self) -> u64 {
        self.inner.lock().written
    }

    fn acknowledged(&self, end: u64) -> Option<bool> {
        let state = self.inner.lock();
        self.inner.acknowledged(&state, end)
    }
}
