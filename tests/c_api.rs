use std::ffi::{c_void, CStr, CString};
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

type FnAdd = extern "C" fn(i32, i32) -> i32;

#[inline(never)]
extern "C" fn add(x: i32, y: i32) -> i32 {
  unsafe { std::ptr::read_volatile(&x as *const i32) + std::ptr::read_volatile(&y as *const i32) }
}

#[inline(never)]
extern "C" fn detour(x: i32, y: i32) -> i32 {
  unsafe {
    let x = std::ptr::read_volatile(&x as *const i32);
    let y = std::ptr::read_volatile(&y as *const i32);
    (x ^ y) + 1
  }
}

#[test]
fn c_api_lifecycle() {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  unsafe {
    let hook = retour::c_api::retour_create_hook(
      add as *const () as *const c_void,
      detour as *const () as *const c_void,
    );
    assert!(!hook.is_null());
    assert_eq!(retour::c_api::retour_enable_hook(hook), 0);
    assert_ne!(retour::c_api::retour_is_enabled(hook), 0);
    assert_eq!(add(10, 5), (10 ^ 5) + 1);

    let trampoline: FnAdd = std::mem::transmute(retour::c_api::retour_trampoline(hook));
    assert_eq!(trampoline(10, 5), 15);
    assert!(!retour::c_api::retour_target(hook).is_null());

    assert_eq!(retour::c_api::retour_disable_hook(hook), 0);
    assert_eq!(retour::c_api::retour_is_enabled(hook), 0);
    assert_eq!(add(10, 5), 15);
    retour::c_api::retour_remove_hook(hook);
  }
}

#[test]
fn c_api_reports_errors_and_handles_invalid_handles() {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  unsafe {
    let hook =
      retour::c_api::retour_create_hook(std::ptr::null(), detour as *const () as *const c_void);
    assert!(hook.is_null());
    let message = CStr::from_ptr(retour::c_api::retour_last_error());
    assert!(!message.to_bytes().is_empty());

    assert_eq!(retour::c_api::retour_enable_hook(std::ptr::null()), -1);
    assert_eq!(retour::c_api::retour_disable_hook(std::ptr::null()), -1);
    assert!(retour::c_api::retour_trampoline(std::ptr::null()).is_null());
    retour::c_api::retour_remove_hook(std::ptr::null_mut());
  }
}

#[cfg(windows)]
#[test]
fn c_api_resolves_by_symbol() {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  #[inline(never)]
  extern "system" fn fake_getpid() -> u32 {
    77
  }
  unsafe {
    let module = CString::new("kernel32.dll").unwrap();
    let symbol = CString::new("GetCurrentProcessId").unwrap();
    let hook = retour::c_api::retour_create_hook_api(
      module.as_ptr(),
      symbol.as_ptr(),
      fake_getpid as *const () as *const c_void,
    );
    assert!(!hook.is_null());
    let expected = std::process::id();
    assert_eq!(retour::c_api::retour_enable_hook(hook), 0);
    assert_eq!(std::process::id(), 77);
    assert_eq!(retour::c_api::retour_disable_hook(hook), 0);
    assert_eq!(std::process::id(), expected);
    retour::c_api::retour_remove_hook(hook);
  }
}
