//! Just enough of the registry.

use super::*;

/// An open registry key.
pub(super) struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// `None` if the key does not exist.
    pub(super) fn open(path: &str, access: REG_SAM_FLAGS) -> Result<Option<Key>> {
        let mut key = null_mut();
        // SAFETY: the path ends with a zero and `key` is writable.
        match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, utf16(path).as_ptr(), 0, access, &mut key) } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            code => Ok(check(code).map(|()| Some(Key(key))).with_context(|| format!("cannot open HKLM\\{path}"))?),
        }
    }

    pub(super) fn create(path: &str, options: REG_OPEN_CREATE_OPTIONS) -> Result<Key> {
        let mut key = null_mut();
        // SAFETY: strings end with a zero, optional pointers are null, `key` is writable.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                utf16(path).as_ptr(),
                0,
                null(),
                options,
                KEY_READ | KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            )
        })
        .with_context(|| format!("cannot create HKLM\\{path}"))?;
        Ok(Key(key))
    }

    pub(super) fn subkeys(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        loop {
            let mut name = [0u16; 256]; // key names have at most 255 characters
            let mut length = name.len() as u32;
            // SAFETY: the buffer is as long as stated; optional pointers are null.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    names.len() as u32,
                    name.as_mut_ptr(),
                    &mut length,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(names);
            }
            check(code).context("cannot list registry keys")?;
            names.push(text(&name));
        }
    }

    pub(super) fn is_empty(&self) -> Result<bool> {
        let (mut keys, mut values) = (0, 0);
        // SAFETY: the counters are writable and everything else is optional.
        check(unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                &mut keys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        })
        .context("cannot inspect a registry key")?;
        Ok(keys == 0 && values == 0)
    }

    /// `None` if the value does not exist.
    pub(super) fn get(&self, name: &str, kinds: REG_ROUTINE_FLAGS) -> Result<Option<Vec<u16>>> {
        let name16 = utf16(name);
        let mut data: Vec<u16> = vec![0; 256];
        loop {
            let mut size = (data.len() * 2) as u32;
            // SAFETY: the buffer has `size` bytes; the call terminates strings.
            let code = unsafe {
                RegGetValueW(self.0, null(), name16.as_ptr(), kinds, null_mut(), data.as_mut_ptr().cast(), &mut size)
            };
            match code {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                // The value can grow between two calls, so leave some room.
                ERROR_MORE_DATA => data.resize((size as usize).max(data.len() * 2), 0),
                code => {
                    check(code).with_context(|| format!("cannot read the registry value {name}"))?;
                    data.truncate(size.div_ceil(2) as usize);
                    return Ok(Some(data));
                }
            }
        }
    }

    pub(super) fn string(&self, name: &str) -> Result<String> {
        Ok(self.get(name, RRF_RT_REG_SZ)?.map(|d| text(&d)).unwrap_or_default())
    }

    pub(super) fn number(&self, name: &str) -> Result<Option<u32>> {
        let data = self.get(name, RRF_RT_REG_DWORD)?;
        Ok(data.filter(|d| d.len() == 2).map(|d| u32::from(d[0]) | u32::from(d[1]) << 16))
    }

    pub(super) fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u16]) -> Result<()> {
        let size = size_of_val(data) as u32;
        // SAFETY: `data` has `size` bytes, including the final zeros of strings.
        check(unsafe { RegSetValueExW(self.0, utf16(name).as_ptr(), 0, kind, data.as_ptr().cast(), size) })
            .with_context(|| format!("cannot write the registry value {name}"))
    }

    pub(super) fn set_number(&self, name: &str, value: u32) -> Result<()> {
        self.set(name, REG_DWORD, &[value as u16, (value >> 16) as u16])
    }
}

/// Fails if the key has subkeys. Succeeds when it is already gone.
pub(super) fn delete_key(path: &str) -> Result<()> {
    // SAFETY: the path ends with a zero.
    match unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, utf16(path).as_ptr()) } {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(()),
        code => check(code).with_context(|| format!("cannot delete HKLM\\{path}")),
    }
}
