use super::thunk;
use crate::error::{Error, Result};
use crate::{pic, util};
use std::{mem, slice};

pub struct Patcher {
  patch_area: *mut u8,
  patch_len: usize,
  overwrite_len: usize,
  original_prolog: Vec<u8>,
  detour_prolog: Vec<u8>,
}

impl Patcher {
  /// Creates a new detour patcher for an address.
  ///
  /// # Arguments
  ///
  /// * `target` - An address that should be hooked.
  /// * `detour` - An address that the target should be redirected to.
  /// * `prolog_size` - The available inline space for the hook.
  pub unsafe fn new(target: *const (), detour: *const (), prolog_size: usize) -> Result<Patcher> {
    // Calculate the patch area (i.e if a short or long jump should be used)
    let (patch_area, patch_len, overwrite_len) = Self::patch_area(target, prolog_size)?;
    let emitter = Self::hook_template(detour, patch_len);
    let original_prolog = slice::from_raw_parts(patch_area, patch_len).to_vec();

    Ok(Patcher {
      detour_prolog: emitter.emit(patch_area as *const ())?,
      original_prolog,
      patch_area,
      patch_len,
      overwrite_len,
    })
  }

  /// Returns the target's patch area.
  pub fn area(&self) -> &[u8] {
    unsafe { slice::from_raw_parts(self.patch_area, self.patch_len) }
  }

  /// Returns the original bytes of the patch area.
  pub fn original_prolog(&self) -> &[u8] {
    &self.original_prolog
  }

  /// Returns the bytes written when the detour is enabled.
  pub fn detour_prolog(&self) -> &[u8] {
    &self.detour_prolog
  }

  /// Returns the number of bytes overwritten at the target entry.
  pub fn overwrite_len(&self) -> usize {
    self.overwrite_len
  }

  /// Either patches or unpatches the function.
  ///
  /// Returns [`Error::TargetModified`] if the target bytes do not match the
  /// state expected by this patcher (for example when another detour was
  /// applied or removed on top of it).
  pub unsafe fn toggle(&mut self, enable: bool) -> Result<()> {
    let (expected, replacement) = if enable {
      (&self.original_prolog, &self.detour_prolog)
    } else {
      (&self.detour_prolog, &self.original_prolog)
    };
    let patch_area = slice::from_raw_parts_mut(self.patch_area, self.patch_len);
    if patch_area[..] != expected[..] {
      return Err(Error::TargetModified);
    }
    patch_area.copy_from_slice(replacement);
    Ok(())
  }

  /// Returns the patch area for a function, consisting of a long jump and
  /// possibly a short jump.
  unsafe fn patch_area(target: *const (), prolog_size: usize) -> Result<(*mut u8, usize, usize)> {
    let jump_rel08_size = mem::size_of::<thunk::x86::JumpShort>();
    let jump_rel32_size = mem::size_of::<thunk::x86::JumpRel>();

    // Check if there isn't enough space for a relative long jump
    if !Self::is_patchable(target, prolog_size, jump_rel32_size) {
      // ... check if a relative small jump fits instead
      if Self::is_patchable(target, prolog_size, jump_rel08_size) {
        // A small jump relies on there being a hot patch area above the
        // function, that consists of at least 5 bytes (a rel32 jump).
        let hot_patch = target as usize - jump_rel32_size;

        // Ensure that the hot patch area is executable before reading it.
        if !util::is_executable_address(hot_patch as *const ())? {
          Err(Error::NoPatchArea)?;
        }

        let hot_patch_area = slice::from_raw_parts(hot_patch as *const u8, jump_rel32_size);
        if !Self::is_code_padding(hot_patch_area) {
          Err(Error::NoPatchArea)?;
        }

        // The range is from the start of the hot patch to the end of the jump
        let patch_size = jump_rel32_size + jump_rel08_size;
        Ok((hot_patch as *mut u8, patch_size, jump_rel08_size))
      } else {
        Err(Error::NoPatchArea)
      }
    } else {
      // The range is from the start of the function to the end of the jump
      Ok((target as *mut u8, jump_rel32_size, jump_rel32_size))
    }
  }

  /// Creates a redirect code template for the targetted patch area.
  fn hook_template(detour: *const (), patch_len: usize) -> pic::CodeEmitter {
    let mut emitter = pic::CodeEmitter::new();

    // Both hot patch and normal detours use a relative long jump
    emitter.add_thunk(thunk::x86::jmp_rel32(detour as usize));

    // The hot patch relies on a small jump to get to the long jump
    let jump_rel32_size = mem::size_of::<thunk::x86::JumpRel>();
    let uses_hot_patch = patch_len > jump_rel32_size;

    if uses_hot_patch {
      let displacement = -(jump_rel32_size as i8);
      emitter.add_thunk(thunk::x86::jmp_rel8(displacement));
    }

    // Pad leftover bytes with nops
    while emitter.len() < patch_len {
      emitter.add_thunk(thunk::x86::nop());
    }

    emitter
  }

  /// Returns whether an address can be inline patched or not.
  unsafe fn is_patchable(target: *const (), prolog_size: usize, patch_size: usize) -> bool {
    if prolog_size >= patch_size {
      // If the whole patch fits it's good to go!
      return true;
    }

    // Otherwise the inline patch relies on padding after the prolog
    let slice = slice::from_raw_parts(
      (target as usize + prolog_size) as *const u8,
      patch_size - prolog_size,
    );

    Self::is_code_padding(slice)
  }

  /// Returns true if the slice only contains code padding.
  fn is_code_padding(buffer: &[u8]) -> bool {
    const PADDING: [u8; 2] = [0x90, 0xCC];
    buffer.iter().all(|code| PADDING.contains(code))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use region::Protection;

  #[test]
  fn hot_patch_area_is_checked_before_reading() -> Result<()> {
    let page = region::page::size();
    let memory = region::alloc(page * 2, Protection::READ_WRITE_EXECUTE)?;
    let base = memory.as_ptr::<u8>() as usize;
    unsafe {
      region::protect(base as *const u8, page, Protection::NONE)?;
      let target = (base + page) as *mut u8;
      let bytes = slice::from_raw_parts_mut(target, 16);
      // First instruction is 2 bytes; the next bytes are non-padding so a
      // rel32 jump does not fit, but a 2-byte prolog allows the hot-patch path.
      bytes[..5].copy_from_slice(&[0x90, 0x90, 0x01, 0x02, 0x03]);
      extern "C" fn dummy() {}
      let result = Patcher::new(target.cast(), dummy as *const (), 2);
      assert!(matches!(result, Err(Error::NoPatchArea)));
    }
    Ok(())
  }

  #[test]
  fn zero_bytes_are_not_treated_as_padding() {
    assert!(!Patcher::is_code_padding(&[0x00]));
    assert!(!Patcher::is_code_padding(&[0x90, 0x00]));
    assert!(Patcher::is_code_padding(&[0x90, 0xCC]));
  }

  #[cfg(target_arch = "x86_64")]
  #[test]
  fn out_of_range_detour_returns_error() -> Result<()> {
    let mut memory = region::alloc(64, Protection::READ_WRITE_EXECUTE)?;
    unsafe {
      let target = memory.as_mut_ptr::<u8>();
      slice::from_raw_parts_mut(target, 16).fill(0x90);
      let far = (target as usize).wrapping_add(0x1_0000_0000) as *const ();
      let result = Patcher::new(target.cast(), far, 5);
      assert!(matches!(result, Err(Error::OutOfMemory)));
    }
    Ok(())
  }
}
