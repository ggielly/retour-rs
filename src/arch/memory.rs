use crate::{alloc, arch, error::Result, pic};
use std::sync::LazyLock;

/// Shared allocator for all detours.
pub static POOL: LazyLock<alloc::ThreadAllocator> =
  LazyLock::new(|| alloc::ThreadAllocator::new(arch::meta::DETOUR_RANGE));

/// Returns the shared allocator.
pub fn allocator() -> &'static alloc::ThreadAllocator {
  &POOL
}

/// Sets the maximum distance between a target and its trampoline or relay.
///
/// The default is 2 GiB, the reach of a relative 32-bit jump. Values larger
/// than 2 GiB are clamped, since a larger range cannot be encoded.
pub fn set_allocation_distance(distance: usize) {
  POOL
    .lock()
    .set_max_distance(distance.min(arch::meta::DETOUR_RANGE));
}

/// Returns the current maximum allocation distance.
pub fn allocation_distance() -> usize {
  POOL.lock().max_distance()
}

/// Keeps empty trampoline pools mapped for reuse instead of releasing them.
pub fn set_retain_pools(retain: bool) {
  POOL.lock().set_retain_pools(retain);
}

/// Allocates PIC code at the specified address.
pub fn allocate_pic(
  pool: &mut alloc::ProximityAllocator,
  emitter: &pic::CodeEmitter,
  origin: *const (),
) -> Result<alloc::Allocation> {
  // Allocate memory close to the origin
  let mut data = pool.allocate(origin, emitter.len())?;
  let code = match emitter.emit(data.as_ptr() as *const _) {
    Ok(code) => code,
    Err(error) => {
      pool.release(&data);
      return Err(error);
    },
  };
  data.copy_from_slice(code.as_slice());
  Ok(data)
}
