use super::memory;
use crate::error::{Error, Result};
use crate::{alloc, arch, util};
use std::cell::UnsafeCell;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

/// An architecture-independent implementation of a base detour.
///
/// This class is never instantiated by itself, it merely exposes an API
/// available through it's descendants.
pub struct Detour {
  relay: Option<alloc::ExecutableMemory>,
  trampoline: Option<alloc::ExecutableMemory>,
  patcher: UnsafeCell<arch::Patcher>,
  enabled: AtomicBool,
}

impl Detour {
  pub unsafe fn new(target: *const (), detour: *const ()) -> Result<Self> {
    if target == detour {
      Err(Error::SameAddress)?;
    }

    // Lock this so OS operations are not performed in parallel
    let mut pool = memory::POOL.lock();

    if !util::is_executable_address(target)? || !util::is_executable_address(detour)? {
      Err(Error::NotExecutable)?;
    }

    let target = arch::follow_entry_jumps(target)?;
    if target == detour {
      return Err(Error::SameAddress);
    }

    // Create a trampoline generator for the target function
    let margin = arch::meta::prolog_margin(target);
    let trampoline = arch::Trampoline::new(target, margin)?;

    // A relay is used in case a normal branch cannot reach the destination
    let relay = if let Some(emitter) = arch::meta::relay_builder(target, detour)? {
      Some(memory::allocate_pic(&mut pool, &emitter, target)?)
    } else {
      None
    };

    // If a relay is supplied, use it instead of the detour address
    let detour = relay
      .as_ref()
      .map(|code| code.as_ptr() as *const ())
      .unwrap_or(detour);

    let patcher = match arch::Patcher::new(target, detour, trampoline.prolog_size()) {
      Ok(patcher) => patcher,
      Err(error) => {
        if let Some(relay) = &relay {
          pool.release(relay);
        }
        return Err(error);
      },
    };

    let trampoline = match memory::allocate_pic(&mut pool, trampoline.emitter(), target) {
      Ok(trampoline) => trampoline,
      Err(error) => {
        if let Some(relay) = &relay {
          pool.release(relay);
        }
        return Err(error);
      },
    };

    // No allocation may be dropped while the pool is locked.
    drop(pool);
    let allocator = memory::allocator();
    Ok(Detour {
      patcher: UnsafeCell::new(patcher),
      trampoline: Some(alloc::ExecutableMemory::new(allocator, trampoline)),
      enabled: AtomicBool::default(),
      relay: relay.map(|relay| alloc::ExecutableMemory::new(allocator, relay)),
    })
  }

  /// Enables the detour.
  pub unsafe fn enable(&self) -> Result<()> {
    self.toggle(true)
  }

  /// Disables the detour.
  pub unsafe fn disable(&self) -> Result<()> {
    self.toggle(false)
  }

  /// Returns whether the detour is enabled or not.
  pub fn is_enabled(&self) -> bool {
    self.enabled.load(Ordering::SeqCst)
  }

  /// Leaks the detour without disabling it or freeing its trampoline.
  ///
  /// Use this when calls may still be executing through the target or its
  /// trampoline after the handle would otherwise be dropped.
  pub fn leak(self) {
    std::mem::forget(self);
  }

  /// Returns a reference to the generated trampoline.
  pub fn trampoline(&self) -> &() {
    unsafe {
      (self
        .trampoline
        .as_ref()
        .expect("trampoline should not be null")
        .as_ptr() as *const ())
        .as_ref()
        .expect("trampoline should not be null")
    }
  }

  /// Enables or disables the detour.
  unsafe fn toggle(&self, enabled: bool) -> Result<()> {
    let _guard = memory::POOL.lock();

    if self.enabled.load(Ordering::SeqCst) == enabled {
      return Ok(());
    }

    // Runtime code is by default only read-execute
    let _handle = {
      let area = (*self.patcher.get()).area();
      region::protect_with_handle(
        area.as_ptr(),
        area.len(),
        region::Protection::READ_WRITE_EXECUTE,
      )
    }?;

    // Copy either the detour or the original bytes of the function
    (*self.patcher.get()).toggle(enabled)?;
    self.enabled.store(enabled, Ordering::SeqCst);
    Ok(())
  }
}

impl Drop for Detour {
  /// Disables the detour, if enabled.
  fn drop(&mut self) {
    if unsafe { self.disable() }.is_err() {
      // The target was modified (or could not be restored), so a trampoline
      // or relay may still be reachable from it. Leak them instead of freeing
      // memory that might still be executed.
      if let Some(relay) = self.relay.take() {
        std::mem::forget(relay);
      }
      if let Some(trampoline) = self.trampoline.take() {
        std::mem::forget(trampoline);
      }
    }
  }
}

impl fmt::Debug for Detour {
  /// Output whether the detour is enabled or not.
  fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
    write!(
      f,
      "Detour {{ enabled: {}, trampoline: {:p} }}",
      self.is_enabled(),
      self.trampoline() as *const ()
    )
  }
}

unsafe impl Send for Detour {}
unsafe impl Sync for Detour {}
