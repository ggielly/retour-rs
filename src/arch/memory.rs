use crate::{alloc, arch, error::Result, pic};
use std::sync::LazyLock;

/// Shared allocator for all detours.
pub static POOL: LazyLock<alloc::ThreadAllocator> =
  LazyLock::new(|| alloc::ThreadAllocator::new(arch::meta::DETOUR_RANGE));

/// Returns the shared allocator.
pub fn allocator() -> &'static alloc::ThreadAllocator {
  &POOL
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
