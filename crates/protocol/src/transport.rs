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
pub const SOCKET_ENV: &str = "VPNSUITE_SOCKET";
#[cfg(unix)]
pub const DEFAULT_ADDRESS: &str = "/run/vpnsuite/daemon.sock";
#[cfg(windows)]
pub const DEFAULT_ADDRESS: &str = r"\\.\pipe\vpnsuite";

pub fn address() -> String {
    std::env::var(SOCKET_ENV).unwrap_or_else(|_| DEFAULT_ADDRESS.to_owned())
}

#[cfg(unix)]
async fn open(address: &str) -> io::Result<Stream> {
    Stream::connect(address).await
}

/// What a client may do with the pipe: read, write and look at its owner. This is
/// "generic read and write" without the right to create instances of the pipe.
#[cfg(windows)]
pub const CLIENT_ACCESS: u32 = 0x0012_019b;

#[cfg(windows)]
async fn open(address: &str) -> io::Result<Stream> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
    let mut options = std::fs::OpenOptions::new();
    // The server may learn who we are, but not act in our name.
    options.access_mode(CLIENT_ACCESS).custom_flags(FILE_FLAG_OVERLAPPED).security_qos_flags(SECURITY_IDENTIFICATION);
    for _ in 0..40 {
        match options.open(address) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed()) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            Err(e) => return Err(e),
            Ok(pipe) => {
                check_server(&pipe)?;
                // SAFETY: an open pipe in overlapped mode, handed over completely.
                return unsafe { Stream::from_raw_handle(pipe.into_raw_handle()) };
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// While the service is not running, any program could create the pipe and wait
/// for passwords. It cannot make the pipe belong to the system or to
/// administrators, though.
#[cfg(windows)]
fn check_server(pipe: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the pipe is open. The owner points into the descriptor, which is
    // ours to free afterwards.
    let trusted = unsafe {
        let code = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code.cast_signed()));
        }
        let trusted = [WinLocalSystemSid, WinBuiltinAdministratorsSid].iter().any(|k| IsWellKnownSid(owner, *k) != 0);
        LocalFree(descriptor);
        trusted
    };
    if trusted { Ok(()) } else { Err(io::Error::other("another program poses as the VPN Suite service")) }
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
                // The daemon could not read the request, as an older one cannot
                // read a newer command: it does not know its id then.
                ServerMsg::Reply { id: 0, reply: Reply::Error(e) } => return Ok(Reply::Error(e)),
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

    #[cfg(unix)]
    #[tokio::test]
    async fn a_request_the_daemon_cannot_read_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut reader = BufReader::new(reader);
            read_message(&mut reader, &mut Vec::new()).await.unwrap().unwrap();
            let reply = ServerMsg::Reply { id: 0, reply: Reply::Error("malformed request".into()) };
            write_message(&mut writer, &reply).await.unwrap();
            (reader, writer) // open until the client has read
        });
        let mut client = Client::connect(path.to_str().unwrap()).await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), client.call(Command::Status)).await;
        assert!(matches!(reply, Ok(Ok(Reply::Error(_)))));
        drop(daemon.await.unwrap());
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
