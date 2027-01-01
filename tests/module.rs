#![cfg(windows)]

use retour::{
  code_from_pointer, enumerate_exports, enumerate_modules, find_module, resolve_symbol,
};

#[inline(never)]
fn anchor() {}

#[test]
fn enumerates_loaded_modules() -> retour::Result<()> {
  let modules = enumerate_modules()?;
  assert!(!modules.is_empty());
  assert!(modules
    .iter()
    .any(|module| !module.name.is_empty() && module.size > 0));

  let current = find_module(anchor as *const ()).expect("module containing anchor");
  assert!(current.name.to_ascii_lowercase().ends_with(".exe"));
  let address = anchor as *const () as usize;
  let base = current.base as usize;
  assert!(address >= base && address < base + current.size);
  Ok(())
}

#[test]
fn enumerates_kernel32_exports() -> retour::Result<()> {
  let exports = enumerate_exports("kernel32.dll")?;
  let export = exports
    .iter()
    .find(|export| export.name == "GetCurrentProcessId")
    .expect("GetCurrentProcessId export");
  let address = export.address.expect("non-forwarded export");
  let target = unsafe { code_from_pointer(address) }?;
  assert_eq!(
    target,
    resolve_symbol("kernel32.dll", "GetCurrentProcessId")?
  );
  assert!(export.ordinal > 0);
  Ok(())
}

#[test]
fn enumerates_kernel32_imports() -> retour::Result<()> {
  let imports = retour::enumerate_imports("kernel32.dll")?;
  assert!(!imports.is_empty());
  assert!(imports.iter().all(|import| !import.module.is_empty()));
  assert!(imports.iter().any(|import| !import.name.is_empty()));
  assert!(imports.iter().any(|import| import.address.is_some()));
  let resolved = imports
    .iter()
    .find(|import| !import.name.is_empty() && import.address.is_some())
    .expect("resolved named import");
  assert!(!resolved.module.is_empty());
  Ok(())
}

#[test]
fn reports_missing_module_for_exports() {
  assert!(matches!(
    enumerate_exports("definitely_missing_module_12345.dll"),
    Err(retour::Error::ModuleNotFound)
  ));
}

#[test]
fn reports_missing_module_for_imports() {
  assert!(matches!(
    retour::enumerate_imports("definitely_missing_module_12345.dll"),
    Err(retour::Error::ModuleNotFound)
  ));
}
