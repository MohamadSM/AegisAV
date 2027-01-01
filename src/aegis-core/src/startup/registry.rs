use std::ffi::c_void;
use std::ptr;

type Hkey = *mut c_void;

const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002usize as Hkey;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const KEY_WOW64_64KEY: u32 = 0x0000_0100;
const KEY_WOW64_32KEY: u32 = 0x0000_0200;
pub const REG_KIND_SZ: u32 = 1;
pub const REG_KIND_EXPAND_SZ: u32 = 2;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_MORE_DATA: i32 = 234;
const ERROR_NO_MORE_ITEMS: i32 = 259;
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: Hkey,
        subkey: *const u16,
        options: u32,
        sam_desired: u32,
        result: *mut Hkey,
    ) -> i32;
    fn RegEnumValueW(
        hkey: Hkey,
        index: u32,
        value_name: *mut u16,
        value_name_len: *mut u32,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: Hkey,
        value_name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        data_len: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: Hkey, value_name: *const u16) -> i32;
    fn RegCloseKey(hkey: Hkey) -> i32;
}

fn wide(value: &str) -> Result<Vec<u16>, String> {
    if value.contains('\0') {
        return Err("Registry string contains an embedded NUL.".to_string());
    }
    Ok(value.encode_utf16().chain(std::iter::once(0)).collect())
}

/// Reads string values (REG_SZ / REG_EXPAND_SZ) from the Run key of HKCU or HKLM.
pub fn read_run_values(hkcu: bool, view32: bool) -> Result<Vec<(String, String, u32)>, String> {
    let hive = if hkcu {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    let subkey = wide(RUN_SUBKEY)?;
    let mut sam = KEY_READ;
    if !hkcu {
        sam |= if view32 {
            KEY_WOW64_32KEY
        } else {
            KEY_WOW64_64KEY
        };
    }
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: valid hive handle, NUL-terminated subkey, valid out-pointer.
    let rc = unsafe { RegOpenKeyExW(hive, subkey.as_ptr(), 0, sam, &mut key) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("Could not open the Run registry key (error {rc})."));
    }

    let mut out = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 512];
        let mut name_len: u32 = name_buf.len() as u32;
        let mut kind: u32 = 0;
        let mut data_buf = vec![0u8; 16 * 1024];
        let mut data_len: u32 = data_buf.len() as u32;
        // SAFETY: all buffers are valid for the durations of the call and lengths match their
        // documented units (UTF-16 code units for names, bytes for data).
        let rc = unsafe {
            RegEnumValueW(
                key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                &mut kind,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            index += 1;
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        index += 1;
        if kind != REG_KIND_SZ && kind != REG_KIND_EXPAND_SZ {
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let units = (data_len as usize / 2).min(data_buf.len() / 2);
        let mut data_units: Vec<u16> = (0..units)
            .map(|i| u16::from_le_bytes([data_buf[i * 2], data_buf[i * 2 + 1]]))
            .collect();
        while data_units.last() == Some(&0) {
            data_units.pop();
        }
        let value = String::from_utf16_lossy(&data_units);
        out.push((name, value, kind));
    }
    // SAFETY: key was opened successfully and is closed exactly once.
    unsafe { RegCloseKey(key) };
    out.sort_by_key(|a| a.0.to_lowercase());
    Ok(out)
}

/// Deletes one value from the HKCU Run key.
pub fn delete_hkcu_run_value(name: &str) -> Result<(), String> {
    let subkey = wide(RUN_SUBKEY)?;
    let value = wide(name)?;
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: valid hive handle, NUL-terminated subkey, valid out-pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "Could not open the HKCU Run key for writing (error {rc})."
        ));
    }
    // SAFETY: key is open with KEY_SET_VALUE and value is NUL-terminated.
    let rc = unsafe { RegDeleteValueW(key, value.as_ptr()) };
    // SAFETY: key was opened successfully.
    unsafe { RegCloseKey(key) };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "Could not delete the startup registry value (error {rc})."
        ))
    }
}

/// Writes one string value into the HKCU Run key (used to restore an isolated entry exactly).
pub fn write_hkcu_run_value(name: &str, value: &str, kind: u32) -> Result<(), String> {
    if value.contains('\0') {
        return Err("Registry value contains an embedded NUL.".to_string());
    }
    let subkey = wide(RUN_SUBKEY)?;
    let value_name = wide(name)?;
    let kind = if kind == REG_KIND_EXPAND_SZ {
        REG_KIND_EXPAND_SZ
    } else {
        REG_KIND_SZ
    };
    let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key: Hkey = ptr::null_mut();
    // SAFETY: valid hive handle, NUL-terminated subkey, valid out-pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "Could not open the HKCU Run key for writing (error {rc})."
        ));
    }
    // SAFETY: key is open with KEY_SET_VALUE; name and data buffers are valid for the call.
    let rc = unsafe {
        RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            kind,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    // SAFETY: key was opened successfully.
    unsafe { RegCloseKey(key) };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "Could not restore the startup registry value (error {rc})."
        ))
    }
}
