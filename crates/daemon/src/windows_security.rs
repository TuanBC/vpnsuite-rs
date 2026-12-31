//! Security descriptors, user ids and the data directory.

use anyhow::{Context, Result, bail};
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupGetMembers,
};
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

/// Full control for the system and administrators, nothing for others. Applies
/// to everything inside, and nothing is inherited from above.
const PRIVATE: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code.cast_signed())) }
}

/// Memory that the system allocated for us.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only built from pointers that must be freed this way, or null.
        unsafe { LocalFree(self.0) };
    }
}

/// A security descriptor made from its text form (SDDL).
pub struct Descriptor(Local);

// SAFETY: a read-only block of memory without any tie to a thread.
unsafe impl Send for Descriptor {}

impl Descriptor {
    pub fn parse(sddl: &str) -> Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the text ends in zero; the result is ours to free.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error()).context("invalid security descriptor");
        }
        Ok(Self(Local(descriptor)))
    }

    /// Valid for as long as `self`.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }
}

/// A user or group id in its binary form.
pub struct Sid(Local);

impl Sid {
    pub fn parse(text: &str) -> Result<Self> {
        let mut sid = null_mut();
        // SAFETY: the text ends in zero; the result is ours to free.
        if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error()).context("invalid user id");
        }
        Ok(Self(Local(sid)))
    }

    /// Valid for as long as `self`.
    pub fn as_ptr(&self) -> PSID {
        self.0.0
    }
}

/// `sid` must be valid.
unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    let mut text = null_mut();
    // SAFETY: the caller guarantees the SID; the text is ours to free.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return None;
    }
    let owned = Local(text.cast());
    // SAFETY: a string that ends in zero, valid until `owned` is dropped.
    let units = unsafe { std::slice::from_raw_parts(text, (0..).take_while(|i| *text.add(*i) != 0).count()) };
    let result = String::from_utf16(units).ok();
    drop(owned);
    result
}

/// The SID of a group on this computer.
pub fn local_group(name: &str) -> Option<String> {
    let mut sid = vec![0u32; 17]; // SECURITY_MAX_SID_SIZE is 68 bytes
    let (mut sid_size, mut domain_size, mut kind) = (68, 256, 0);
    let mut domain = [0u16; 256];
    // SAFETY: the buffers are as large as their sizes say.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            wide(name).as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        )
    };
    // SAFETY: the call succeeded, so the buffer holds a SID.
    (ok != 0 && kind == SidTypeAlias).then(|| unsafe { sid_to_string(sid.as_mut_ptr().cast()) })?
}

/// The accounts that are in a group on this computer.
///
/// Someone who was just added does not have the group in their token until they
/// sign in again, but they do have their own SID.
pub fn local_group_members(name: &str) -> Vec<String> {
    let mut buffer = null_mut();
    let (mut read, mut total) = (0, 0);
    // SAFETY: level 0 returns an array of LOCALGROUP_MEMBERS_INFO_0, ours to free.
    let code = unsafe {
        NetLocalGroupGetMembers(
            null(),
            wide(name).as_ptr(),
            0,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            null_mut(),
        )
    };
    let mut members = Vec::new();
    if !buffer.is_null() {
        if code == 0 {
            // SAFETY: the call succeeded, so the buffer holds `read` entries with valid SIDs.
            unsafe {
                let entries = std::slice::from_raw_parts(buffer.cast::<LOCALGROUP_MEMBERS_INFO_0>(), read as usize);
                members.extend(entries.iter().filter_map(|e| sid_to_string(e.lgrmi0_sid)));
            }
        }
        // SAFETY: allocated by the call above.
        unsafe { NetApiBufferFree(buffer.cast()) };
    }
    members
}

/// The user at the other end of a pipe.
pub fn pipe_client(pipe: &impl AsRawHandle) -> Option<String> {
    let mut pid = 0;
    // SAFETY: the pipe is open.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return None;
    }
    // SAFETY: plain calls; both handles are checked and closed by their owner.
    let token = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let process = OwnedHandle::from_raw_handle(process);
        let mut token = null_mut();
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        OwnedHandle::from_raw_handle(token)
    };
    let mut buffer = [0u64; 32]; // a pointer and a SID; u64 for the alignment
    let mut size = 0;
    // SAFETY: the buffer is as large as stated, and on success starts with a
    // TOKEN_USER whose SID lies inside the buffer.
    unsafe {
        let (data, length) = (buffer.as_mut_ptr().cast(), size_of_val(&buffer) as u32);
        if GetTokenInformation(token.as_raw_handle(), TokenUser, data, length, &mut size) == 0 {
            return None;
        }
        sid_to_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// Whether the directory belongs to the system or to administrators.
fn owned_by_administrators(path: &[u16]) -> Result<bool> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the path ends in zero. The owner points into the descriptor, which
    // is ours to free.
    unsafe {
        check(GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        ))?;
        let _descriptor = Local(descriptor);
        Ok([WinLocalSystemSid, WinBuiltinAdministratorsSid].iter().any(|kind| IsWellKnownSid(owner, *kind) != 0))
    }
}

/// Create the directory, or take over an existing one, so that only the system
/// and administrators can use it.
///
/// Every user may create directories in `%ProgramData%`. One that somebody else
/// prepared could hold a forged journal or lead elsewhere, so it is refused.
pub fn make_private(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let path = wide(dir);
    let descriptor = Descriptor::parse(PRIVATE)?;
    // SAFETY: the path ends in zero, and the attributes outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &descriptor.attributes()) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS.cast_signed()) {
        return Err(error.into());
    }
    let found = std::fs::symlink_metadata(dir)?;
    if !found.is_dir() || found.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is not an ordinary directory", dir.display());
    }
    if !owned_by_administrators(&path)? {
        bail!("{} was created by an ordinary user; delete it and start again", dir.display());
    }
    let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
    // SAFETY: the list points into the descriptor, which outlives both calls.
    unsafe {
        if GetSecurityDescriptorDacl(descriptor.0.0, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
            bail!("the security descriptor has no access list");
        }
        check(SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_and_groups() {
        assert!(Descriptor::parse(PRIVATE).is_ok());
        assert!(Descriptor::parse("nonsense").is_err());
        assert_eq!(local_group("no such group"), None);
    }

    /// Needs administrator rights, like the service.
    #[test]
    fn private_directories_can_be_taken_over_again() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("data");
        make_private(&dir).unwrap();
        std::fs::write(dir.join("x"), "x").unwrap();
        make_private(&dir).unwrap();
        assert!(owned_by_administrators(&wide(&dir)).unwrap());
        std::fs::write(parent.path().join("file"), "x").unwrap();
        assert!(make_private(&parent.path().join("file")).is_err());
    }
}
