//! Local IPC transport: a Unix domain socket on Linux, a named pipe on Windows.

use crate::{Command, Event, MAX_MESSAGE_BYTES, Reply, Request, ServerMsg};
use std::collections::VecDeque;
use std::io;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};

#[cfg(unix)]
pub type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Overrides the daemon address for clients.
pub const SOCKET_ENV: &str = "OVPN_PAUSE_SOCKET";
#[cfg(unix)]
pub const DEFAULT_ADDRESS: &str = "/run/ovpn-pause/daemon.sock";
#[cfg(windows)]
pub const DEFAULT_ADDRESS: &str = r"\\.\pipe\ovpn-pause";

pub fn address() -> String {
    std::env::var(SOCKET_ENV).unwrap_or_else(|_| DEFAULT_ADDRESS.to_owned())
}

#[cfg(unix)]
async fn open(address: &str) -> io::Result<Stream> {
    Stream::connect(address).await
}

#[cfg(windows)]
async fn open(address: &str) -> io::Result<Stream> {
    const ERROR_PIPE_BUSY: i32 = 231;
    for _ in 0..40 {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(address) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            other => return other,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Read one newline-terminated message; `None` at end of stream.
///
/// `buf` keeps partial data between calls, which makes this safe to cancel.
pub async fn read_message<R: AsyncBufRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    let room = (MAX_MESSAGE_BYTES + 1).saturating_sub(buf.len()) as u64;
    (&mut *reader).take(room).read_until(b'\n', buf).await?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Some(std::mem::take(buf)));
    }
    if buf.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    Ok(None)
}

pub async fn write_message<W: AsyncWrite + Unpin, T: serde::Serialize>(writer: &mut W, message: &T) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    let result = writer.write_all(&bytes).await;
    zeroize::Zeroize::zeroize(&mut bytes); // may hold credentials
    result?;
    writer.flush().await
}

/// A client connection to the daemon.
pub struct Client {
    reader: BufReader<ReadHalf<Stream>>,
    writer: WriteHalf<Stream>,
    buf: Vec<u8>,
    next_id: u64,
    events: VecDeque<Event>,
}

impl Client {
    pub async fn connect(address: &str) -> io::Result<Self> {
        let (r, w) = tokio::io::split(open(address).await?);
        Ok(Self { reader: BufReader::new(r), writer: w, buf: Vec::new(), next_id: 1, events: VecDeque::new() })
    }

    /// Send a command without waiting; the reply arrives through [`Client::recv`].
    pub async fn send(&mut self, command: Command) -> io::Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        write_message(&mut self.writer, &Request { id, command }).await?;
        Ok(id)
    }

    /// Next message from the daemon. Cancel-safe.
    pub async fn recv(&mut self) -> io::Result<ServerMsg> {
        if let Some(event) = self.events.pop_front() {
            return Ok(ServerMsg::Event { event });
        }
        self.recv_raw().await
    }

    async fn recv_raw(&mut self) -> io::Result<ServerMsg> {
        match read_message(&mut self.reader, &mut self.buf).await? {
            Some(line) => Ok(serde_json::from_slice(&line)?),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Send a command and wait for its reply. Events that arrive meanwhile are
    /// kept for [`Client::recv`].
    pub async fn call(&mut self, command: Command) -> io::Result<Reply> {
        let want = self.send(command).await?;
        loop {
            match self.recv_raw().await? {
                ServerMsg::Reply { id, reply } if id == want => return Ok(reply),
                ServerMsg::Reply { .. } => {}
                ServerMsg::Event { event } => self.events.push_back(event),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_messages_are_rejected() {
        let big = vec![b'x'; MAX_MESSAGE_BYTES + 10];
        assert!(read_message(&mut BufReader::new(&big[..]), &mut Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn splits_on_newlines() {
        let mut r = BufReader::new(&b"a\nbc\n"[..]);
        let mut buf = Vec::new();
        assert_eq!(read_message(&mut r, &mut buf).await.unwrap().unwrap(), b"a");
        assert_eq!(read_message(&mut r, &mut buf).await.unwrap().unwrap(), b"bc");
        assert!(read_message(&mut r, &mut buf).await.unwrap().is_none());
    }
}
