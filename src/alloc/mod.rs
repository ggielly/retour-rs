use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

mod proximity;
mod search;

pub(crate) use proximity::{Allocation, ProximityAllocator};

/// A thread-safe memory pool for allocating chunks close to addresses.
pub struct ThreadAllocator(Mutex<ProximityAllocator>);

impl ThreadAllocator {
  /// Creates a new proximity memory allocator.
  pub fn new(max_distance: usize) -> Self {
    ThreadAllocator(Mutex::new(ProximityAllocator::new(max_distance)))
  }

  /// Locks the allocator for a batch of operations.
  pub fn lock(&self) -> MutexGuard<'_, ProximityAllocator> {
    self.0.lock().unwrap_or_else(|error| error.into_inner())
  }
}

/// A handle for allocated proximity memory.
pub struct ExecutableMemory {
  allocator: &'static ThreadAllocator,
  data: Allocation,
}

impl ExecutableMemory {
  pub(crate) fn new(allocator: &'static ThreadAllocator, data: Allocation) -> Self {
    ExecutableMemory { allocator, data }
  }
}

impl Drop for ExecutableMemory {
  fn drop(&mut self) {
    // Release the associated memory map (if unique)
    self.allocator.lock().release(&self.data);
  }
}

impl Deref for ExecutableMemory {
  type Target = [u8];

  fn deref(&self) -> &Self::Target {
    self.data.deref()
  }
}

impl DerefMut for ExecutableMemory {
  fn deref_mut(&mut self) -> &mut Self::Target {
    self.data.deref_mut()
  }
}
