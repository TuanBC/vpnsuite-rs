//! Looking at processes, so that only an engine of ours is ever stopped.

use super::*;

/// `None` if there is no such process.
pub(super) fn open_process(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> std::io::Result<Option<OwnedHandle>> {
    // SAFETY: plain call; the result is checked before use.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        // SAFETY: always safe to call.
        return match unsafe { GetLastError() } {
            ERROR_INVALID_PARAMETER => Ok(None),
            code => Err(std::io::Error::from_raw_os_error(code as i32)),
        };
    }
    // SAFETY: the handle is valid and belongs to nobody else.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// Creation time in units of 100 ns.
pub(super) fn creation_time(process: &OwnedHandle) -> std::io::Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the handle is open and all four results are writable.
    let ok = unsafe { GetProcessTimes(process.as_raw_handle(), &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

pub(super) fn image_name(process: &OwnedHandle) -> std::io::Result<String> {
    let mut path = vec![0u16; 32768]; // the longest path Windows supports
    let mut length = path.len() as u32;
    // SAFETY: the buffer is as long as stated.
    let ok = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length)
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&path[..length as usize]))
}

/// Whether the process ended within the given time.
pub(super) fn has_exited(process: &OwnedHandle, wait_ms: u32) -> bool {
    // SAFETY: the handle is open and allows waiting.
    unsafe { WaitForSingleObject(process.as_raw_handle(), wait_ms) == WAIT_OBJECT_0 }
}

impl ProcessRef {
    pub fn of(pid: u32) -> Option<Self> {
        let process = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()??;
        Some(Self { pid, started: creation_time(&process).ok()? })
    }
}
