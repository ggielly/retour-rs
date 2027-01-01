//! C ABI bindings for the core detour operations.

use crate::error::{Error, Result};
use crate::RawDetour;
use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};

thread_local! {
  static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

fn clear_error() {
  LAST_ERROR.with(|error| {
    *error.borrow_mut() = CString::new("").unwrap();
  });
}

fn set_error(error: &Error) {
  let message = error.to_string().replace('\0', " ");
  LAST_ERROR.with(|slot| {
    *slot.borrow_mut() = CString::new(message).unwrap_or_else(|_| CString::new("error").unwrap());
  });
}

fn record<T>(result: Result<T>) -> std::result::Result<T, c_int> {
  match result {
    Ok(value) => {
      clear_error();
      Ok(value)
    },
    Err(error) => {
      set_error(&error);
      Err(-1)
    },
  }
}

/// An opaque hook handle owned by the caller.
pub struct RetourHook {
  detour: RawDetour,
}

/// Returns the status of the last fallible call on this thread.
///
/// The returned string is valid until the next call on the same thread.
#[unsafe(no_mangle)]
pub extern "C" fn retour_last_error() -> *const c_char {
  LAST_ERROR.with(|error| error.borrow().as_ptr())
}

/// Creates a hook. The returned handle must be freed with `retour_remove_hook`.
///
/// # Safety
///
/// `target` and `detour` must be compatible function pointers for this
/// process; `detour` may not alias `target`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_create_hook(
  target: *const c_void,
  detour: *const c_void,
) -> *mut RetourHook {
  if target.is_null() || detour.is_null() {
    set_error(&Error::NotExecutable);
    return std::ptr::null_mut();
  }
  match record(RawDetour::new(target as *const (), detour as *const ())) {
    Ok(detour) => Box::into_raw(Box::new(RetourHook { detour })),
    Err(_) => std::ptr::null_mut(),
  }
}

/// Resolves `module`/`symbol` and creates a hook for that exported function.
///
/// # Safety
///
/// `module` and `symbol` must be valid NUL-terminated C strings, and `detour`
/// must be ABI-compatible with the resolved function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_create_hook_api(
  module: *const c_char,
  symbol: *const c_char,
  detour: *const c_void,
) -> *mut RetourHook {
  if module.is_null() || symbol.is_null() || detour.is_null() {
    set_error(&Error::NotExecutable);
    return std::ptr::null_mut();
  }
  let module = CStr::from_ptr(module).to_string_lossy();
  let symbol = CStr::from_ptr(symbol).to_string_lossy();
  match record(RawDetour::new_api(&module, &symbol, detour as *const ())) {
    Ok(detour) => Box::into_raw(Box::new(RetourHook { detour })),
    Err(_) => std::ptr::null_mut(),
  }
}

/// Enables a hook. Returns 0 on success, -1 on error.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_enable_hook(hook: *const RetourHook) -> c_int {
  let Some(hook) = hook.as_ref() else {
    set_error(&Error::NotInitialized);
    return -1;
  };
  match record(hook.detour.enable()) {
    Ok(()) => 0,
    Err(code) => code,
  }
}

/// Disables a hook. Returns 0 on success, -1 on error.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_disable_hook(hook: *const RetourHook) -> c_int {
  let Some(hook) = hook.as_ref() else {
    set_error(&Error::NotInitialized);
    return -1;
  };
  match record(hook.detour.disable()) {
    Ok(()) => 0,
    Err(code) => code,
  }
}

/// Returns non-zero when the hook is enabled.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_is_enabled(hook: *const RetourHook) -> c_int {
  match hook.as_ref() {
    Some(hook) => i32::from(hook.detour.is_enabled()),
    None => 0,
  }
}

/// Returns the hook trampoline address, or null for an invalid handle.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_trampoline(hook: *const RetourHook) -> *const c_void {
  match hook.as_ref() {
    Some(hook) => hook.detour.trampoline() as *const () as *const c_void,
    None => std::ptr::null(),
  }
}

/// Returns the resolved target address, or null for an invalid handle.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_target(hook: *const RetourHook) -> *const c_void {
  match hook.as_ref() {
    Some(hook) => hook.detour.target() as *const c_void,
    None => std::ptr::null(),
  }
}

/// Disables and frees a hook. Passing null is a no-op.
///
/// # Safety
///
/// `hook` must be a live handle returned by a create function and must not be
/// used again after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn retour_remove_hook(hook: *mut RetourHook) {
  if !hook.is_null() {
    drop(Box::from_raw(hook));
    clear_error();
  }
}

/// Enables all live hooks. Returns 0 on success, -1 on error.
#[unsafe(no_mangle)]
pub extern "C" fn retour_enable_all() -> c_int {
  match record(crate::enable_all()) {
    Ok(()) => 0,
    Err(code) => code,
  }
}

/// Disables all live hooks. Returns 0 on success, -1 on error.
#[unsafe(no_mangle)]
pub extern "C" fn retour_disable_all() -> c_int {
  match record(crate::disable_all()) {
    Ok(()) => 0,
    Err(code) => code,
  }
}
