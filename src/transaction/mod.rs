use crate::arch::{Detour, InstructionMapping, PreparedToggle, POOL};
use crate::error::{Error, Result};
#[cfg(feature = "static-detour")]
use crate::StaticDetour;
use crate::{Function, GenericDetour, RawDetour};
use std::ops::Range;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod os;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[path = "unsupported.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

/// A hook that can be enabled as part of a [`Transaction`].
#[doc(hidden)]
pub trait Transactional {
  #[doc(hidden)]
  fn __retour_detour_ptr(&self) -> Result<*const ()>;
}

impl Transactional for RawDetour {
  fn __retour_detour_ptr(&self) -> Result<*const ()> {
    Ok(self.inner() as *const Detour as *const ())
  }
}

impl<T: Function> Transactional for GenericDetour<T> {
  fn __retour_detour_ptr(&self) -> Result<*const ()> {
    Ok(self.inner() as *const Detour as *const ())
  }
}

#[cfg(feature = "static-detour")]
impl<T: Function> Transactional for StaticDetour<T> {
  fn __retour_detour_ptr(&self) -> Result<*const ()> {
    let detour = self.inner().ok_or(Error::NotInitialized)?;
    Ok(detour.inner() as *const Detour as *const ())
  }
}

/// A relocation range passed to the OS thread backend.
#[derive(Clone, Copy)]
pub(crate) struct ThreadPatch<'a> {
  pub area_start: usize,
  pub area_end: usize,
  pub target: usize,
  pub overwrite_len: usize,
  pub trampoline_base: usize,
  pub mappings: &'a [InstructionMapping],
}

/// Computes the new instruction pointer for a suspended thread.
///
/// Returns `Ok(None)` when the thread pointer is outside the patched bytes or
/// at offset zero (where it will execute the new jump after resuming).
pub(crate) fn relocated_ip(patches: &[ThreadPatch], ip: usize) -> Result<Option<usize>> {
  for patch in patches {
    if ip >= patch.area_start && ip < patch.area_end {
      if ip == patch.target {
        return Ok(None);
      }
      let offset = ip.wrapping_sub(patch.target);
      if ip >= patch.target && offset < patch.overwrite_len {
        for mapping in patch.mappings {
          if mapping.original_offset == offset {
            return Ok(Some(patch.trampoline_base + mapping.trampoline_offset));
          }
        }
      }
      // A thread is inside the patched bytes at a location that cannot be
      // relocated safely (e.g. the middle of an instruction or hot-patch
      // padding).
      return Err(Error::UnsupportedInstruction);
    }
  }
  Ok(None)
}

/// Atomically enables or disables a batch of detours.
///
/// All hooks are validated and prepared before any thread is suspended, the
/// other threads are suspended and relocated while the patches are written,
/// and if any step fails the target is left unmodified.
///
/// # Safety
///
/// Thread suspension is inherently best-effort: threads blocked in certain
/// system calls or holding excluded states may delay or prevent it, in which
/// case `commit` returns `Error::ThreadOperationFailed` without patching.
/// Saved contexts outside the suspended thread's active instruction pointer
/// and internal jumps back into the overwritten prologue are not covered, and
/// a prologue containing a call that returns into the patched bytes is
/// rejected.
pub struct Transaction<'a> {
  hooks: Vec<(&'a dyn Transactional, bool)>,
}

impl<'a> Transaction<'a> {
  /// Creates an empty transaction.
  pub fn new() -> Self {
    Transaction { hooks: Vec::new() }
  }

  /// Adds a hook to enable when the transaction commits.
  pub fn enable<H: Transactional>(mut self, hook: &'a H) -> Self {
    self.hooks.push((hook, true));
    self
  }

  /// Adds a hook to disable when the transaction commits.
  pub fn disable<H: Transactional>(mut self, hook: &'a H) -> Self {
    self.hooks.push((hook, false));
    self
  }

  /// Prepares, suspends other threads, and applies all collected toggles.
  ///
  /// # Safety
  ///
  /// The caller must ensure the hooks remain alive until the transaction
  /// commits and that no code outside the target prolog depends on the
  /// patched bytes while they are rewritten.
  pub unsafe fn commit(self) -> Result<()> {
    let mut detours: Vec<(&Detour, bool)> = Vec::new();
    for (hook, enabled) in self.hooks {
      let ptr = hook.__retour_detour_ptr()?;
      let detour = &*(ptr as *const Detour);
      if let Some(entry) = detours
        .iter_mut()
        .find(|(existing, _)| std::ptr::eq(*existing as *const Detour, detour as *const Detour))
      {
        entry.1 = enabled;
        continue;
      }
      detours.push((detour, enabled));
    }
    apply_toggles(detours)
  }
}

impl Default for Transaction<'_> {
  fn default() -> Self {
    Self::new()
  }
}

/// Enables every live detour in a single atomic transaction.
pub fn enable_all() -> Result<()> {
  enable_matching(None)
}

/// Disables every live detour in a single atomic transaction.
pub fn disable_all() -> Result<()> {
  disable_matching(None)
}

/// Enables every live detour with the given identifier in a single atomic
/// transaction.
pub fn enable_all_with_id(hook_id: usize) -> Result<()> {
  enable_matching(Some(hook_id))
}

/// Disables every live detour with the given identifier in a single atomic
/// transaction.
pub fn disable_all_with_id(hook_id: usize) -> Result<()> {
  disable_matching(Some(hook_id))
}

fn enable_matching(hook_id: Option<usize>) -> Result<()> {
  apply_matching(hook_id, true)
}

fn disable_matching(hook_id: Option<usize>) -> Result<()> {
  apply_matching(hook_id, false)
}

fn apply_matching(hook_id: Option<usize>, enabled: bool) -> Result<()> {
  crate::hooks::with_hooks(|hooks| {
    let detours: Vec<(&Detour, bool)> = hooks
      .iter()
      .map(|&hook| unsafe { &*(hook as *const Detour) })
      .filter(|detour| hook_id.is_none_or(|id| detour.hook_id() == id))
      .map(|detour| (detour, enabled))
      .collect();
    unsafe { apply_toggles(detours) }
  })
}

pub(crate) unsafe fn apply_toggles(mut detours: Vec<(&Detour, bool)>) -> Result<()> {
  let _pool = POOL.lock();

  detours.retain(|(detour, enabled)| detour.is_enabled() != *enabled);
  if detours.is_empty() {
    return Ok(());
  }

  let mut patches: Vec<(&Detour, PreparedToggle)> = Vec::with_capacity(detours.len());
  for (detour, enabled) in detours {
    let prepared = detour.prepare_toggle(enabled)?;
    for (_, existing) in &patches {
      if ranges_overlap(
        existing.area_ptr as usize,
        existing.area_len,
        prepared.area_ptr as usize,
        prepared.area_len,
      ) {
        return Err(Error::TargetModified);
      }
    }
    patches.push((detour, prepared));
  }

  let thread_patches: Vec<ThreadPatch<'_>> = patches
    .iter()
    .filter(|(_, patch)| patch.enabled)
    .map(|(_, patch)| ThreadPatch {
      area_start: patch.area_ptr as usize,
      area_end: patch.area_ptr as usize + patch.area_len,
      target: patch.target,
      overwrite_len: patch.overwrite_len,
      trampoline_base: patch.trampoline_base,
      mappings: &patch.mappings,
    })
    .collect();

  // Make all affected pages writable before stopping any thread.
  let mut ranges: Vec<Range<usize>> = patches
    .iter()
    .map(|(_, patch)| {
      let page = region::page::size();
      let start = (patch.area_ptr as usize) & !(page - 1);
      let end = (patch.area_ptr as usize + patch.area_len + page - 1) & !(page - 1);
      start..end
    })
    .collect();
  ranges.sort_by_key(|range| range.start);
  let mut merged: Vec<Range<usize>> = Vec::new();
  for range in ranges {
    if let Some(last) = merged.last_mut() {
      if range.start <= last.end {
        last.end = last.end.max(range.end);
        continue;
      }
    }
    merged.push(range);
  }
  let mut guards = Vec::with_capacity(merged.len());
  for range in merged {
    guards.push(region::protect_with_handle(
      range.start as *const u8,
      range.end - range.start,
      region::Protection::READ_WRITE_EXECUTE,
    )?);
  }

  let mut suspended = os::SuspendedThreads::suspend()?;

  // Re-validate while other threads cannot modify the target.
  for (_, patch) in &patches {
    let current = std::slice::from_raw_parts(patch.area_ptr, patch.area_len);
    if current != patch.expected.as_slice() {
      let _ = suspended.resume();
      return Err(Error::TargetModified);
    }
  }

  if let Err(error) = suspended.relocate(&thread_patches) {
    let _ = suspended.resume();
    return Err(error);
  }

  // No allocation or lock between here and resume.
  for (_, patch) in &patches {
    let target = std::slice::from_raw_parts_mut(patch.area_ptr, patch.area_len);
    target.copy_from_slice(patch.replacement.as_slice());
  }
  for (_, patch) in &patches {
    os::flush_instruction_cache(patch.area_ptr as *const u8, patch.area_len);
  }
  for (detour, patch) in &patches {
    detour.commit_toggle(patch.enabled);
  }

  let resume_result = suspended.resume();
  drop(guards);
  resume_result?;
  Ok(())
}

fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
  a_start < b_start + b_len && b_start < a_start + a_len
}

#[cfg(test)]
mod tests {
  use super::*;

  fn mapping(original_offset: usize, trampoline_offset: usize) -> InstructionMapping {
    InstructionMapping {
      original_offset,
      trampoline_offset,
      len: 5,
      is_call: false,
    }
  }

  #[test]
  fn relocated_ip_moves_to_trampoline() {
    let mappings = [mapping(0, 0), mapping(2, 7)];
    let patch = ThreadPatch {
      area_start: 0x1000 - 5,
      area_end: 0x1000 + 5,
      target: 0x1000,
      overwrite_len: 5,
      trampoline_base: 0x5000,
      mappings: &mappings,
    };
    assert_eq!(relocated_ip(&[patch], 0x1002).unwrap(), Some(0x5007));
    assert_eq!(relocated_ip(&[patch], 0x1000).unwrap(), None);
    assert_eq!(relocated_ip(&[patch], 0x1005).unwrap(), None);
    assert_eq!(relocated_ip(&[patch], 0x2000).unwrap(), None);
  }

  #[test]
  fn relocated_ip_rejects_unknown_offset() {
    let mappings = [mapping(0, 0)];
    let patch = ThreadPatch {
      area_start: 0x1000 - 5,
      area_end: 0x1000 + 5,
      target: 0x1000,
      overwrite_len: 5,
      trampoline_base: 0x5000,
      mappings: &mappings,
    };
    assert!(matches!(
      relocated_ip(&[patch], 0x1002),
      Err(Error::UnsupportedInstruction)
    ));
    assert!(matches!(
      relocated_ip(&[patch], 0x1000 - 5),
      Err(Error::UnsupportedInstruction)
    ));
  }

  #[test]
  fn relocated_ip_ignores_boundary_beyond_area() {
    let mappings = [mapping(0, 3)];
    let patch = ThreadPatch {
      area_start: 0x2000,
      area_end: 0x2005,
      target: 0x2000,
      overwrite_len: 5,
      trampoline_base: 0x6000,
      mappings: &mappings,
    };
    assert_eq!(relocated_ip(&[patch], 0x2000).unwrap(), None);
    assert_eq!(relocated_ip(&[patch], 0x2005).unwrap(), None);
  }
}
