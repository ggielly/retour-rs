use retour::{resolve_symbol, Error, RawDetour, Result};

#[cfg(windows)]
const LIBC: &str = "kernel32.dll";
#[cfg(windows)]
const SYMBOL: &str = "GetCurrentProcessId";

#[cfg(target_os = "linux")]
const LIBC: &str = "libc.so.6";
#[cfg(target_os = "linux")]
const SYMBOL: &str = "getpid";

#[cfg(target_os = "macos")]
const LIBC: &str = "libc.dylib";
#[cfg(target_os = "macos")]
const SYMBOL: &str = "getpid";

#[cfg(any(windows, unix))]
#[test]
fn resolves_existing_symbol() -> Result<()> {
  let address = resolve_symbol(LIBC, SYMBOL)?;
  assert!(!address.is_null());
  Ok(())
}

#[cfg(windows)]
#[test]
fn hooks_function_resolved_by_name() -> Result<()> {
  #[inline(never)]
  extern "system" fn fake_getpid() -> u32 {
    4242
  }

  let expected = std::process::id();
  unsafe {
    let hook = RawDetour::new_api(
      "kernel32.dll",
      "GetCurrentProcessId",
      fake_getpid as *const (),
    )?;
    assert_eq!(std::process::id(), expected);
    hook.enable()?;
    assert_eq!(std::process::id(), 4242);
    hook.disable()?;
    assert_eq!(std::process::id(), expected);
  }
  Ok(())
}

#[cfg(any(windows, unix))]
#[test]
fn code_from_pointer_resolves_existing_symbol() -> Result<()> {
  let raw = resolve_symbol(LIBC, SYMBOL)?;
  let resolved = unsafe { retour::code_from_pointer(raw) }?;
  assert!(!resolved.is_null());
  Ok(())
}

#[cfg(windows)]
#[test]
fn exposes_resolved_target() -> Result<()> {
  #[inline(never)]
  extern "system" fn fake_getpid() -> u32 {
    1
  }
  unsafe {
    let hook = RawDetour::new_api(
      "kernel32.dll",
      "GetCurrentProcessId",
      fake_getpid as *const (),
    )?;
    assert_eq!(
      hook.target(),
      resolve_symbol("kernel32.dll", "GetCurrentProcessId")?
    );
  }
  Ok(())
}

#[cfg(any(windows, unix))]
#[test]
fn reports_missing_module_and_symbol() {
  assert!(matches!(
    resolve_symbol("definitely_missing_module_12345", "foo"),
    Err(Error::ModuleNotFound)
  ));
  assert!(matches!(
    resolve_symbol(LIBC, "definitely_missing_symbol_12345"),
    Err(Error::FunctionNotFound)
  ));
}
