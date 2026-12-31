use std::ops::{Deref, DerefMut, Range};

use region::Protection;

use super::search as region_search;
use crate::error::{Error, Result};

const BLOCK_ALIGN: usize = 16;

/// A block allocated from a proximity memory pool.
pub struct Allocation {
  address: usize,
  len: usize,
}

impl Deref for Allocation {
  type Target = [u8];

  fn deref(&self) -> &Self::Target {
    unsafe { std::slice::from_raw_parts(self.address as *const u8, self.len) }
  }
}

impl DerefMut for Allocation {
  fn deref_mut(&mut self) -> &mut Self::Target {
    unsafe { std::slice::from_raw_parts_mut(self.address as *mut u8, self.len) }
  }
}

struct Block {
  offset: usize,
  len: usize,
}

struct Pool {
  memory: region::Allocation,
  blocks: Vec<Block>,
  free: Vec<Range<usize>>,
}

// The pool owns its memory mapping; it may be moved and dropped on any thread.
unsafe impl Send for Pool {}

impl Pool {
  fn base(&self) -> usize {
    self.memory.as_ptr::<u8>() as usize
  }

  fn contains(&self, address: usize) -> bool {
    let base = self.base();
    (base..base + self.memory.len()).contains(&address)
  }

  fn allocate(&mut self, size: usize) -> Option<Allocation> {
    let required = align_up(size.max(1), BLOCK_ALIGN)?;
    let index = self
      .free
      .iter()
      .position(|range| range.end - range.start >= required)?;
    let range = self.free.remove(index);
    let offset = range.start;
    if offset + required < range.end {
      self.free.push(offset + required..range.end);
    }
    self.blocks.push(Block {
      offset,
      len: required,
    });
    Some(Allocation {
      address: self.base() + offset,
      len: size,
    })
  }

  fn release(&mut self, address: usize) -> bool {
    let offset = match address.checked_sub(self.base()) {
      Some(offset) => offset,
      None => return false,
    };
    let index = match self.blocks.iter().position(|block| block.offset == offset) {
      Some(index) => index,
      None => return false,
    };
    let block = self.blocks.swap_remove(index);
    self.free.push(block.offset..block.offset + block.len);
    self.free.sort_by_key(|range| range.start);

    let mut merged: Vec<Range<usize>> = Vec::with_capacity(self.free.len());
    for range in self.free.drain(..) {
      if let Some(last) = merged.last_mut() {
        if last.end >= range.start {
          last.end = last.end.max(range.end);
          continue;
        }
      }
      merged.push(range);
    }
    self.free = merged;
    true
  }
}

/// Shared instance containing all pools
pub struct ProximityAllocator {
  max_distance: usize,
  retain_pools: bool,
  pools: Vec<Pool>,
}

impl ProximityAllocator {
  /// Creates a new proximity allocator.
  pub fn new(max_distance: usize) -> Self {
    ProximityAllocator {
      max_distance,
      retain_pools: false,
      pools: Vec::new(),
    }
  }

  /// Sets the maximum distance between a target and its trampoline or relay.
  pub fn set_max_distance(&mut self, max_distance: usize) {
    self.max_distance = max_distance;
  }

  /// Returns the maximum allocation distance.
  pub fn max_distance(&self) -> usize {
    self.max_distance
  }

  /// Keeps empty pools mapped for reuse instead of releasing them.
  pub fn set_retain_pools(&mut self, retain: bool) {
    self.retain_pools = retain;
  }

  /// Allocates a block in an eligible memory map.
  pub fn allocate(&mut self, origin: *const (), size: usize) -> Result<Allocation> {
    let origin = origin as usize;
    let memory_range =
      origin.saturating_sub(self.max_distance)..origin.saturating_add(self.max_distance);

    // Check if an existing pool can handle the allocation request
    for pool in &mut self.pools {
      let lower = pool.base();
      let upper = lower + pool.memory.len();
      if memory_range.contains(&lower) && memory_range.contains(&(upper - 1)) {
        if let Some(allocation) = pool.allocate(size) {
          return Ok(allocation);
        }
      }
    }

    // Allocate a new pool within the memory range
    let pool_size = align_up(size.max(1), region::page::size()).ok_or(Error::OutOfMemory)?;
    let mut pool = Self::allocate_pool(&memory_range, origin as *const (), pool_size)?;
    let allocation = pool.allocate(size).ok_or(Error::OutOfMemory)?;
    self.pools.push(pool);
    Ok(allocation)
  }

  /// Releases a previously allocated block, freeing its pool when empty.
  pub fn release(&mut self, value: &Allocation) {
    if let Some(index) = self
      .pools
      .iter()
      .position(|pool| pool.contains(value.address))
    {
      let empty = {
        let pool = &mut self.pools[index];
        if !pool.release(value.address) {
          return;
        }
        pool.blocks.is_empty()
      };
      if empty && !self.retain_pools {
        self.pools.remove(index);
      }
    }
  }

  /// Allocates a new pool close to `origin`.
  fn allocate_pool(range: &Range<usize>, origin: *const (), pool_size: usize) -> Result<Pool> {
    let after = region_search::after(origin, Some(range.clone()));
    let before = region_search::before(origin, Some(range.clone()));

    for candidate in after.chain(before) {
      let address = candidate?;
      let memory = match region::alloc_at(address, pool_size, Protection::READ_WRITE_EXECUTE) {
        Ok(memory) => memory,
        Err(_) => continue,
      };
      let len = memory.len();
      return Ok(Pool {
        memory,
        blocks: Vec::new(),
        free: std::iter::once(0..len).collect(),
      });
    }
    Err(Error::OutOfMemory)
  }
}

fn align_up(value: usize, align: usize) -> Option<usize> {
  Some(value.checked_add(align - 1)? & !(align - 1))
}

#[cfg(test)]
mod tests {
  use super::*;

  extern "C" fn origin_fn() {}

  fn origin() -> *const () {
    origin_fn as *const ()
  }

  fn allocator() -> ProximityAllocator {
    ProximityAllocator::new(0x7fff_ffff)
  }

  #[test]
  fn allocations_are_distinct_and_near_origin() -> Result<()> {
    let mut allocator = allocator();
    let first = allocator.allocate(origin(), 16)?;
    let second = allocator.allocate(origin(), 16)?;
    assert_ne!(first.as_ptr(), second.as_ptr());
    assert!((first.as_ptr() as usize).abs_diff(origin() as usize) < 0x7fff_ffff);
    assert!((second.as_ptr() as usize).abs_diff(origin() as usize) < 0x7fff_ffff);
    Ok(())
  }

  #[test]
  fn releasing_the_last_block_frees_the_pool() -> Result<()> {
    let mut allocator = allocator();
    let first = allocator.allocate(origin(), 16)?;
    let second = allocator.allocate(origin(), 16)?;
    assert_eq!(allocator.pools.len(), 1);

    allocator.release(&first);
    assert_eq!(allocator.pools.len(), 1);

    allocator.release(&second);
    assert_eq!(allocator.pools.len(), 0);
    Ok(())
  }

  #[test]
  fn retaining_pools_keeps_empty_regions_mapped() -> Result<()> {
    let mut allocator = allocator();
    allocator.set_retain_pools(true);
    let block = allocator.allocate(origin(), 16)?;
    let address = block.as_ptr();
    allocator.release(&block);
    assert_eq!(allocator.pools.len(), 1);

    let reused = allocator.allocate(origin(), 16)?;
    assert_eq!(reused.as_ptr(), address);
    allocator.release(&reused);
    Ok(())
  }

  #[test]
  fn max_distance_can_be_restricted() -> Result<()> {
    let mut allocator = ProximityAllocator::new(0x4000_0000);
    assert_eq!(allocator.max_distance(), 0x4000_0000);
    allocator.set_max_distance(0x1000_0000);
    assert_eq!(allocator.max_distance(), 0x1000_0000);
    let block = allocator.allocate(origin(), 16)?;
    assert!((block.as_ptr() as usize).abs_diff(origin() as usize) < 0x1000_0000);
    allocator.release(&block);
    Ok(())
  }
}
