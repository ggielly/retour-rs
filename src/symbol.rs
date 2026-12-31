//! Symbol resolution helpers for hooking exported functions by name.

use crate::error::{Error, Result};

#[cfg(windows)]
fn resolve(module: &str, symbol: &str) -> Result<*const ()> {
  use std::ffi::c_void;
  use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};

  let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
  let module_name = wide(module);
  let mut handle = unsafe { GetModuleHandleW(module_name.as_ptr()) };
  if handle.is_null() {
    handle = unsafe { LoadLibraryW(module_name.as_ptr()) };
  }
  if handle.is_null() {
    return Err(Error::ModuleNotFound);
  }

  let symbol = std::ffi::CString::new(symbol).map_err(|_| Error::FunctionNotFound)?;
  let address = unsafe { GetProcAddress(handle, symbol.as_ptr() as *const u8) };
  match address {
    Some(address) => Ok(address as *const c_void as *const ()),
    None => Err(Error::FunctionNotFound),
  }
}

#[cfg(unix)]
fn resolve(module: &str, symbol: &str) -> Result<*const ()> {
  let module = std::ffi::CString::new(module).map_err(|_| Error::ModuleNotFound)?;
  let symbol = std::ffi::CString::new(symbol).map_err(|_| Error::FunctionNotFound)?;
  unsafe {
    let handle = libc::dlopen(module.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
    if handle.is_null() {
      return Err(Error::ModuleNotFound);
    }
    let address = libc::dlsym(handle, symbol.as_ptr());
    if address.is_null() {
      libc::dlclose(handle);
      return Err(Error::FunctionNotFound);
    }
    Ok(address as *const ())
  }
}

#[cfg(not(any(windows, unix)))]
fn resolve(_module: &str, _symbol: &str) -> Result<*const ()> {
  Err(Error::ModuleNotFound)
}

/// Resolves an exported function by module and symbol name.
///
/// The returned address is the final target after following any entry jumps
/// or thunks, ready to be passed to [`crate::RawDetour::new`]. Modules that
/// are not loaded yet are loaded first.
pub fn resolve_symbol(module: &str, symbol: &str) -> Result<*const ()> {
  let address = resolve(module, symbol)?;
  unsafe { code_from_pointer(address) }
}

/// Follows entry jumps and thunks to the final target of a code pointer.
///
/// # Safety
///
/// `pointer` must point to readable, executable memory.
pub unsafe fn code_from_pointer(pointer: *const ()) -> Result<*const ()> {
  crate::arch::follow_entry_jumps_crate(pointer)
}
