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
  pinned: AtomicBool,
  target: usize,
  hook_id: usize,
  mappings: Vec<arch::InstructionMapping>,
}

/// Precomputed state needed to toggle a detour in a transaction without
/// allocating while other threads are suspended.
pub(crate) struct PreparedToggle {
  pub enabled: bool,
  pub target: usize,
  pub area_ptr: *mut u8,
  pub area_len: usize,
  pub overwrite_len: usize,
  pub expected: Vec<u8>,
  pub replacement: Vec<u8>,
  pub trampoline_base: usize,
  pub mappings: Vec<arch::InstructionMapping>,
}

impl Detour {
  /// Creates a detour tagged with an identifier, used by the group helpers.
  ///
  /// # Safety
  ///
  /// Same requirements as [`Detour::new`].
  pub unsafe fn new_with_id(hook_id: usize, target: *const (), detour: *const ()) -> Result<Self> {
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
    let mappings = trampoline.mappings().to_vec();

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
      pinned: AtomicBool::default(),
      target: target as usize,
      hook_id,
      mappings,
      relay: relay.map(|relay| alloc::ExecutableMemory::new(allocator, relay)),
    })
  }

  /// Returns the trampoline base address.
  fn trampoline_base(&self) -> usize {
    self
      .trampoline
      .as_ref()
      .map(|trampoline| trampoline.as_ptr() as usize)
      .unwrap_or(0)
  }

  /// Validates and captures everything needed to toggle this detour later
  /// without allocating while threads are suspended.
  pub(crate) fn prepare_toggle(&self, enabled: bool) -> Result<PreparedToggle> {
    let patcher = unsafe { &*self.patcher.get() };
    let area = patcher.area();
    let (expected, replacement) = if enabled {
      (patcher.original_prolog(), patcher.detour_prolog())
    } else {
      (patcher.detour_prolog(), patcher.original_prolog())
    };
    if area != expected {
      return Err(Error::TargetModified);
    }

    let overwrite_len = patcher.overwrite_len();
    if enabled {
      for mapping in &self.mappings {
        if mapping.is_call && mapping.original_offset + mapping.len < overwrite_len {
          // Returning into the middle of the patched bytes cannot be made safe.
          return Err(Error::UnsupportedInstruction);
        }
      }
    }

    Ok(PreparedToggle {
      enabled,
      target: self.target,
      area_ptr: area.as_ptr() as *mut u8,
      area_len: area.len(),
      overwrite_len,
      expected: expected.to_vec(),
      replacement: replacement.to_vec(),
      trampoline_base: self.trampoline_base(),
      mappings: self.mappings.clone(),
    })
  }

  /// Marks a prepared toggle as committed. Must be called after the patch
  /// bytes have been written.
  pub(crate) unsafe fn commit_toggle(&self, enabled: bool) {
    if enabled {
      self.pinned.store(true, Ordering::SeqCst);
    }
    self.enabled.store(enabled, Ordering::SeqCst);
  }

  /// Enables the detour.
  ///
  /// Other threads are suspended, any instruction pointer inside the patched
  /// prologue is relocated to the trampoline, and then the patch is written
  /// before resuming them. This is equivalent to committing a single-hook
  /// [`Transaction`](crate::Transaction).
  pub unsafe fn enable(&self) -> Result<()> {
    self.toggle(true)
  }

  /// Disables the detour.
  ///
  /// Other threads are suspended while the original prologue is restored; the
  /// trampoline remains allocated once the detour has been enabled.
  pub unsafe fn disable(&self) -> Result<()> {
    self.toggle(false)
  }

  /// Returns whether the detour is enabled or not.
  pub fn is_enabled(&self) -> bool {
    self.enabled.load(Ordering::SeqCst)
  }

  /// Returns the resolved target address (after following entry jumps).
  pub fn target(&self) -> *const () {
    self.target as *const ()
  }

  /// Returns the identifier this detour was created with.
  pub fn hook_id(&self) -> usize {
    self.hook_id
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
    crate::transaction::apply_toggles(vec![(self, enabled)])
  }
}

impl Drop for Detour {
  /// Disables the detour, if enabled.
  fn drop(&mut self) {
    crate::hooks::unregister(self as *const Detour as usize);
    let restored = unsafe { self.disable() }.is_ok();
    if !restored || self.pinned.load(Ordering::SeqCst) {
      // A thread may still be inside (or may return to) the trampoline, and
      // a failed restore may leave the relay reachable. Leak them rather
      // than freeing memory that might still be executed.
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
