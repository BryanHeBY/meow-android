#![allow(non_camel_case_types, dead_code)]

use anyhow::{bail, Result};
use std::{
    ffi::{c_char, CStr},
    ptr,
};

include!(concat!(env!("OUT_DIR"), "/meowz_ffi.rs"));

pub const OK: meowz_status = MEOWZ_OK as _;
pub const TIMEOUT: meowz_status = MEOWZ_TIMEOUT as _;
pub const BUFFER_TOO_SMALL: meowz_status = MEOWZ_BUFFER_TOO_SMALL as _;
pub const EXPIRED: meowz_status = MEOWZ_EXPIRED as _;

pub fn input(input: &(impl AsRef<[u8]> + ?Sized)) -> meowz_bytes {
    let input = input.as_ref();
    meowz_bytes {
        data: input.as_ptr(),
        len: input.len(),
    }
}

pub fn status(code: meowz_status, operation: &str) -> Result<()> {
    if code == OK {
        return Ok(());
    }
    bail!("{operation} failed (MeowZ status {code})");
}

pub fn output(call: impl Fn(*mut c_char, usize, *mut usize) -> meowz_status) -> Result<String> {
    let mut capacity = 4096;
    loop {
        let mut out = vec![0u8; capacity];
        let mut required = 0;
        let code = call(out.as_mut_ptr().cast(), out.len(), &mut required);
        if (code == BUFFER_TOO_SMALL || code == OK)
            && required > capacity
            && required <= 8 * 1024 * 1024
        {
            capacity = required;
            continue;
        }
        status(code, "Read MeowZ result")?;
        return Ok(CStr::from_bytes_until_nul(&out)?.to_str()?.to_owned());
    }
}

pub struct Diagnostic([c_char; 4096]);
impl Default for Diagnostic {
    fn default() -> Self {
        Self([0; 4096])
    }
}

impl Diagnostic {
    pub fn call(
        &mut self,
        call: impl FnOnce(*mut c_char, usize, *mut usize) -> meowz_status,
    ) -> meowz_status {
        call(self.0.as_mut_ptr(), self.0.len(), ptr::null_mut())
    }

    pub fn message(&self) -> String {
        // The C ABI writes only NUL-terminated strings that fit.
        unsafe { CStr::from_ptr(self.0.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }
}
