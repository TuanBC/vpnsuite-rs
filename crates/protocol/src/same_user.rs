//! Who is at the other end of a socket or pipe that belongs to one user.
//!
//! The app hands the paths of opened files to the copy that already runs. Where it
//! looks for that copy is a name that another user of the computer may have taken
//! first, so nothing is sent before the other end is known to be this user.

/// Whether the process at the other end of `stream` runs as `uid`. For a client,
/// that is the user who was listening.
#[cfg(target_os = "linux")]
pub fn peer_is(stream: &std::os::unix::net::UnixStream, uid: u32) -> bool {
    use std::os::fd::AsRawFd;
    let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the socket is open, and the buffer is as large as stated.
    let code = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &mut size)
    };
    code == 0 && peer.uid == uid
}

/// Other systems are not supported: nobody is trusted there.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn peer_is(_: &std::os::unix::net::UnixStream, _: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn peer_is_me(stream: &std::os::unix::net::UnixStream) -> bool {
    // SAFETY: takes nothing and cannot fail.
    peer_is(stream, unsafe { libc::geteuid() })
}

#[cfg(windows)]
pub(crate) use pipe::owner;
#[cfg(windows)]
pub use pipe::{create_own_pipe, open_own_pipe, own_pipe_name};

#[cfg(windows)]
mod pipe {
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// `sid` must be valid.
    unsafe fn sid_text(sid: PSID) -> io::Result<String> {
        let mut text = null_mut();
        // SAFETY: the caller guarantees the SID; the text is ours to free.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a string that ends in zero, valid until it is freed below.
        unsafe {
            let length = (0..).take_while(|i| *text.add(*i) != 0).count();
            let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
            LocalFree(text.cast());
            Ok(result)
        }
    }

    /// The user this process runs as.
    fn user_sid() -> io::Result<String> {
        let mut token = null_mut();
        // SAFETY: a handle to this process needs no closing; the token is checked.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, and closed by its owner.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut buffer = [0u64; 32]; // a TOKEN_USER with the largest SID, aligned
        let mut size = size_of_val(&buffer) as u32;
        // SAFETY: the buffer is as large as stated.
        let ok = unsafe {
            GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), size, &mut size)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the buffer starts with a TOKEN_USER whose SID lies inside it.
        unsafe { sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    }

    /// Ask `look` about the owner of an open pipe.
    pub(crate) fn owner<T>(pipe: &impl AsRawHandle, look: impl FnOnce(PSID) -> T) -> io::Result<T> {
        let (mut owner, mut descriptor) = (null_mut(), null_mut());
        // SAFETY: the pipe is open. The owner points into the descriptor, which is
        // ours to free afterwards.
        unsafe {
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
            let result = look(owner);
            LocalFree(descriptor);
            Ok(result)
        }
    }

    /// A pipe name of `program` that no other user of the computer shares. They
    /// can still learn it and take it: see [`open_own_pipe`].
    pub fn own_pipe_name(program: &str) -> io::Result<String> {
        Ok(format!(r"\\.\pipe\{program}-{}", user_sid()?))
    }

    /// An instance of a pipe that only this user and the system can use, and that
    /// says it belongs to this user. With `first`, fails if the name is taken.
    pub fn create_own_pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
        let user = user_sid()?;
        // The owner is named: an elevated process would otherwise leave it to
        // "Administrators".
        create_pipe(name, first, &format!("O:{user}D:P(A;;GA;;;{user})(A;;GA;;;SY)"))
    }

    fn create_pipe(name: &str, first: bool, sddl: &str) -> io::Result<NamedPipeServer> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero; the result is ours to free.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let mut options = ServerOptions::new();
        options.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: a valid SECURITY_ATTRIBUTES that outlives the call.
        let pipe = unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) };
        // SAFETY: allocated above and no longer used.
        unsafe { LocalFree(descriptor) };
        pipe
    }

    /// Connect to a pipe that this user made. One that belongs to anybody else, or
    /// does not let us in, is `PermissionDenied`, and nothing has been sent to it.
    pub fn open_own_pipe(name: &str) -> io::Result<std::fs::File> {
        // The server may learn who we are, but not act in our name.
        let pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)?;
        let user = user_sid()?;
        // SAFETY: `owner` passes a valid SID.
        let theirs = owner(&pipe, |sid| unsafe { sid_text(sid) })??;
        if theirs == user { Ok(pipe) } else { Err(io::ErrorKind::PermissionDenied.into()) }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::transport::Client;

        fn name(test: &str) -> String {
            own_pipe_name(&format!("vpnsuite-test-{test}-{}", std::process::id())).unwrap()
        }

        #[tokio::test]
        async fn our_own_pipe_is_trusted() {
            let name = name("own");
            assert!(name.contains("-S-1-"));
            let _server = create_own_pipe(&name, true).unwrap();
            open_own_pipe(&name).unwrap();
        }

        /// Wine 9 ignores this, so there the test fails.
        #[tokio::test]
        async fn a_taken_name_is_refused() {
            let name = name("taken");
            let _first = create_own_pipe(&name, true).unwrap();
            assert!(create_own_pipe(&name, true).is_err());
        }

        /// A second user cannot be had here. "Administrators" stands in as another
        /// owner, which needs administrator rights, like the tests of the service.
        #[tokio::test]
        async fn somebody_elses_pipe_is_not_trusted() {
            let name = name("foreign");
            let _server = create_pipe(&name, true, "O:BAD:P(A;;GA;;;WD)").unwrap();
            assert_eq!(open_own_pipe(&name).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }

        /// The other way round: the client of the service takes no pipe that an
        /// ordinary user owns, as one made while the service is not running.
        #[tokio::test]
        async fn a_user_cannot_pose_as_the_service() {
            let name = name("service");
            let _server = create_own_pipe(&name, true).unwrap();
            let refused = Client::connect(&name).await.err().unwrap();
            assert!(refused.to_string().contains("poses as"), "{refused}");
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn the_other_end_is_told_apart_by_user() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(peer_is_me(&a));
        // SAFETY: takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        assert!(!peer_is(&a, me.wrapping_add(1)));
    }
}
