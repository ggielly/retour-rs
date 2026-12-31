//! Windows module and PE export introspection.

/// Information about a loaded module.
#[derive(Clone, Debug)]
pub struct ModuleInfo {
  /// Base file name of the module.
  pub name: String,
  /// Full path of the module.
  pub path: String,
  /// Load address of the module.
  pub base: *const u8,
  /// Size of the module in bytes.
  pub size: usize,
}

unsafe impl Send for ModuleInfo {}
unsafe impl Sync for ModuleInfo {}

/// Information about an exported symbol.
#[derive(Clone, Debug)]
pub struct ExportInfo {
  /// Exported name.
  pub name: String,
  /// Export ordinal.
  pub ordinal: u32,
  /// Resolved address, or `None` for a forwarded export.
  pub address: Option<*const ()>,
}

#[cfg(windows)]
mod imp {
  use super::{ExportInfo, ModuleInfo};
  use crate::error::{Error, Result};
  use std::ffi::{c_void, CStr};
  use std::{mem, ptr};
  use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    System::{
      Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
      },
      LibraryLoader::{GetModuleHandleW, LoadLibraryW},
    },
  };

  fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
  }

  pub fn enumerate_modules() -> Result<Vec<ModuleInfo>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
      return Err(Error::ModuleNotFound);
    }

    let mut entry: MODULEENTRY32W = unsafe { mem::zeroed() };
    entry.dwSize = mem::size_of::<MODULEENTRY32W>() as u32;
    let mut modules = Vec::new();
    let mut ok = unsafe { Module32FirstW(snapshot, &mut entry) } != 0;
    while ok {
      modules.push(ModuleInfo {
        name: from_wide(&entry.szModule),
        path: from_wide(&entry.szExePath),
        base: entry.modBaseAddr,
        size: entry.modBaseSize as usize,
      });
      ok = unsafe { Module32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    Ok(modules)
  }

  pub fn find_module(address: *const ()) -> Option<ModuleInfo> {
    let address = address as usize;
    enumerate_modules().ok()?.into_iter().find(|module| {
      let base = module.base as usize;
      address >= base && address < base.saturating_add(module.size)
    })
  }

  fn module_handle(module: &str) -> Result<*mut c_void> {
    let name = wide(module);
    let mut handle = unsafe { GetModuleHandleW(name.as_ptr()) };
    if handle.is_null() {
      handle = unsafe { LoadLibraryW(name.as_ptr()) };
    }
    if handle.is_null() {
      return Err(Error::ModuleNotFound);
    }
    Ok(handle)
  }

  unsafe fn read_u16(base: *const u8, offset: usize) -> u16 {
    ptr::read_unaligned(base.add(offset) as *const u16)
  }

  unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    ptr::read_unaligned(base.add(offset) as *const u32)
  }

  pub fn enumerate_exports(module: &str) -> Result<Vec<ExportInfo>> {
    let handle = module_handle(module)?;
    let base = handle as *const u8;
    unsafe {
      let pe = read_u32(base, 0x3c) as usize;
      if read_u32(base, pe) != 0x0000_4550 {
        return Err(Error::ModuleNotFound);
      }
      let optional = pe + 24;
      let magic = read_u16(base, optional) as u32;
      let data_directory = match magic {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return Err(Error::ModuleNotFound),
      };
      let export_rva = read_u32(base, data_directory) as usize;
      let export_size = read_u32(base, data_directory + 4) as usize;
      if export_rva == 0 {
        return Ok(Vec::new());
      }
      let directory = base.add(export_rva);
      let ordinal_base = read_u32(directory, 16);
      let function_count = read_u32(directory, 20) as usize;
      let name_count = read_u32(directory, 24) as usize;
      let functions = base.add(read_u32(directory, 28) as usize);
      let names = base.add(read_u32(directory, 32) as usize);
      let ordinals = base.add(read_u32(directory, 36) as usize);

      let mut exports = Vec::new();
      let mut seen = vec![false; function_count];
      for index in 0..name_count {
        let name_rva = read_u32(names, index * 4) as usize;
        let name = CStr::from_ptr(base.add(name_rva) as *const i8)
          .to_string_lossy()
          .into_owned();
        let ordinal_index = read_u16(ordinals, index * 2) as usize;
        if ordinal_index >= function_count || seen[ordinal_index] {
          continue;
        }
        seen[ordinal_index] = true;
        let function_rva = read_u32(functions, ordinal_index * 4) as usize;
        let forwarded =
          function_rva >= export_rva && function_rva < export_rva.saturating_add(export_size);
        exports.push(ExportInfo {
          name,
          ordinal: ordinal_base + ordinal_index as u32,
          address: if forwarded || function_rva == 0 {
            None
          } else {
            Some(base.add(function_rva) as *const ())
          },
        });
      }

      // Name-less exports are only reachable by ordinal.
      for (index, seen) in seen.iter().enumerate() {
        if *seen {
          continue;
        }
        let function_rva = read_u32(functions, index * 4) as usize;
        if function_rva == 0 {
          continue;
        }
        let forwarded =
          function_rva >= export_rva && function_rva < export_rva.saturating_add(export_size);
        exports.push(ExportInfo {
          name: String::new(),
          ordinal: ordinal_base + index as u32,
          address: if forwarded {
            None
          } else {
            Some(base.add(function_rva) as *const ())
          },
        });
      }
      Ok(exports)
    }
  }
}

#[cfg(not(windows))]
mod imp {
  use super::{ExportInfo, ModuleInfo};
  use crate::error::{Error, Result};

  // shortcut: PE module introspection is only implemented on Windows.
  pub fn enumerate_modules() -> Result<Vec<ModuleInfo>> {
    Ok(Vec::new())
  }

  pub fn find_module(_address: *const ()) -> Option<ModuleInfo> {
    None
  }

  pub fn enumerate_exports(_module: &str) -> Result<Vec<ExportInfo>> {
    Err(Error::ModuleNotFound)
  }
}

pub use imp::{enumerate_exports, enumerate_modules, find_module};
