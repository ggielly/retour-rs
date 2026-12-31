pub use self::disasm::follow_entry_jumps;
use self::disasm::*;
use crate::arch::x86::thunk;
use crate::error::{Error, Result};
use crate::pic;
use crate::util;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use std::{mem, slice};

// An x86-64 instruction may be at most 15 bytes in length.
// It consists of the following components in the given order, where the
// prefixes are at the least-significant (lowest) address in memory:
//    - Legacy prefixes (1-4 bytes, optional)
//    - Opcode with prefixes (1-4 bytes, required)
//    - ModR/M (1 byte, if required)
//    - SIB (1 byte, if required)
//    - Displacement (1, 2, 4 or 8 bytes, if required)
//    - Immediate (1, 2, 4 or 8 bytes, if required)
const MAX_SIZE_OF_X64_INSTRUCTION: usize = 15;

mod disasm;

/// A trampoline generator (x86/x64).
pub struct Trampoline {
  emitter: pic::CodeEmitter,
  prolog_size: usize,
  mappings: Vec<crate::arch::InstructionMapping>,
}

impl Trampoline {
  /// Constructs a new trampoline for an address.
  pub unsafe fn new(target: *const (), margin: usize) -> Result<Trampoline> {
    Builder::new(target, margin).build()
  }

  /// Returns a reference to the trampoline's code emitter.
  pub fn emitter(&self) -> &pic::CodeEmitter {
    &self.emitter
  }

  /// Returns the size of the prolog (i.e the amount of disassembled bytes).
  pub fn prolog_size(&self) -> usize {
    self.prolog_size
  }

  /// Returns the mapping from original prologue offsets to trampoline offsets.
  pub fn mappings(&self) -> &[crate::arch::InstructionMapping] {
    &self.mappings
  }
}

/// A trampoline builder.
struct Builder {
  /// Target destination for a potential internal branch.
  branch_address: Option<usize>,
  /// Total amount of bytes disassembled.
  total_bytes_disassembled: usize,
  /// The preferred minimum amount of bytes disassembled.
  margin: usize,
  /// Whether disassembling has finished or not.
  finished: bool,
  /// The target the trampoline is adapted for.
  target: *const (),
}

impl Builder {
  /// Returns a trampoline builder.
  pub fn new(target: *const (), margin: usize) -> Self {
    Builder {
      branch_address: None,
      total_bytes_disassembled: 0,
      finished: false,
      target,
      margin,
    }
  }

  /// Creates a trampoline with the supplied settings.
  ///
  /// # Safety
  ///
  /// target..target+margin+15 must be valid to read as a u8 slice or behavior
  /// may be undefined
  pub unsafe fn build(mut self) -> Result<Trampoline> {
    let mut emitter = pic::CodeEmitter::new();

    let target: *const u8 = self.target.cast();
    let region = region::query(target)?;

    if !region.protection().contains(region::Protection::EXECUTE) {
      return Err(Error::NotExecutable);
    }

    // Determine the maximum amount of bytes that can be safely read from the
    // region
    let region_end = region.as_range().end;
    let max_safe_len = region_end.saturating_sub(target as usize);

    if max_safe_len < mem::size_of::<u8>() {
      return Err(Error::NoPatchArea);
    }

    let requested_len = self.margin + MAX_SIZE_OF_X64_INSTRUCTION;
    let safe_len = std::cmp::min(requested_len, max_safe_len);

    let slice = unsafe { slice::from_raw_parts(std::hint::black_box(target), safe_len) };

    let mut decoder = Decoder::with_ip(
      (mem::size_of::<usize>() * 8) as u32,
      slice,
      self.target as u64,
      DecoderOptions::NONE,
    );
    let mut mappings = Vec::new();
    while decoder.can_decode() {
      let instruction = decoder.decode();
      if instruction.is_invalid() {
        break;
      }
      let original_offset = self.total_bytes_disassembled;
      let trampoline_offset = emitter.len();
      self.total_bytes_disassembled += instruction.len();
      let instr_offset = instruction.ip() as usize - (self.target as usize);
      let instruction_bytes = &slice[instr_offset..instr_offset + instruction.len()];
      let displacement_offset = decoder
        .get_constant_offsets(&instruction)
        .displacement_offset();
      let thunk = self.process_instruction(&instruction, instruction_bytes, displacement_offset)?;

      // If the trampoline displacement is larger than the target
      // function, all instructions will be displaced, and if there is
      // internal branching, it will end up at the wrong instructions.
      if self.is_instruction_in_branch(&instruction) && instruction.len() != thunk.len() {
        Err(Error::UnsupportedInstruction)?;
      } else {
        mappings.push(crate::arch::InstructionMapping {
          original_offset,
          trampoline_offset,
          len: instruction.len(),
          is_call: instruction.is_call(),
        });
        emitter.add_thunk(thunk);
      }

      // Determine whether enough bytes for the margin has been disassembled
      if self.total_bytes_disassembled >= self.margin && !self.finished {
        // Add a jump to the first instruction after the prolog
        emitter.add_thunk(thunk::jmp_trampoline(instruction.next_ip() as usize));
        self.finished = true;
      }

      if self.finished {
        break;
      }
    }

    if !self.finished {
      return Err(Error::NoPatchArea);
    }

    Ok(Trampoline {
      prolog_size: self.total_bytes_disassembled,
      emitter,
      mappings,
    })
  }

  /// Returns an instruction after analysing and potentially modifies it.
  unsafe fn process_instruction(
    &mut self,
    instruction: &Instruction,
    instruction_bytes: &[u8],
    displacement_offset: usize,
  ) -> Result<Box<dyn pic::Thunkable>> {
    if let Some(target) = instruction.rip_operand_target() {
      return self.handle_rip_relative_instruction(
        instruction,
        instruction_bytes,
        target as usize,
        displacement_offset,
      );
    } else if let Some(target) = instruction.relative_branch_target() {
      return self.handle_relative_branch(instruction, instruction_bytes, target as usize);
    } else if instruction.is_return() || instruction.is_unconditional_jump() {
      // In case the operand is not placed in a branch, the function
      // returns or jumps indirectly without returning (i.e it terminates here).
      self.finished = !self.is_instruction_in_branch(instruction);
    }

    // The instruction does not use any position-dependant operands,
    // therefore the bytes can be copied directly from source.
    Ok(Box::new(instruction_bytes.to_vec()))
  }

  /// Adjusts the offsets for RIP relative operands. They are only available
  /// in x64 processes. The operands offsets needs to be adjusted for their
  /// new position. An example would be:
  ///
  /// ```asm
  /// mov eax, [rip+0x10]   ; the displacement before relocation
  /// mov eax, [rip+0x4892] ; theoretical adjustment after relocation
  /// ```
  unsafe fn handle_rip_relative_instruction(
    &mut self,
    instruction: &Instruction,
    instruction_bytes: &[u8],
    target: usize,
    displacement_offset: usize,
  ) -> Result<Box<dyn pic::Thunkable>> {
    let displacement = target
      .wrapping_sub(instruction.ip() as usize)
      .wrapping_sub(instruction.len()) as isize;
    // If the instruction is an unconditional jump, processing stops here
    self.finished = instruction.is_unconditional_jump();

    // Nothing should be done if `displacement` is within the prolog.
    if (-(self.total_bytes_disassembled as isize)..0).contains(&displacement) {
      return Ok(Box::new(instruction_bytes.to_vec()));
    }

    // These need to be captured by the closure
    let instruction_address = instruction.ip() as isize;
    let instruction_bytes = instruction_bytes.to_vec();

    Ok(Box::new(pic::UnsafeThunk::new(
      move |offset| {
        let mut bytes = instruction_bytes.clone();

        // Calculate the new relative displacement for the operand. The
        // instruction is relative so the offset (i.e where the trampoline is
        // allocated), must be within a range of +/- 2GB.
        let adjusted_displacement = instruction_address
          .wrapping_sub(offset as isize)
          .wrapping_add(displacement);
        if !crate::arch::is_within_range(adjusted_displacement) {
          return Err(Error::OutOfMemory);
        }

        // Write the adjusted displacement offset to the operand at the
        // location reported by the decoder (correctly handles trailing
        // immediates such as the is4 byte of vblendvps).
        let as_bytes: [u8; 4] = (adjusted_displacement as u32).to_ne_bytes();
        bytes[displacement_offset..displacement_offset + as_bytes.len()].copy_from_slice(&as_bytes);
        Ok(bytes)
      },
      instruction.len(),
    )))
  }

  /// Processes relative branches (e.g `call`, `loop`, `jne`).
  unsafe fn handle_relative_branch(
    &mut self,
    instruction: &Instruction,
    instruction_bytes: &[u8],
    destination_address_abs: usize,
  ) -> Result<Box<dyn pic::Thunkable>> {
    if instruction.is_call() {
      // `call next` is used to push the current address (call/pop idiom).
      // The return address must stay the original one, not the trampoline's.
      if destination_address_abs == instruction.next_ip() as usize {
        return Ok(call_next_thunk(instruction.next_ip() as usize));
      }
      // Functions such as __x86.get_pc_thunk.* read the return address
      // pushed by the call. Relocating the call would give them the
      // trampoline's address instead, so refuse rather than silently break.
      if reads_return_address(destination_address_abs)? {
        return Err(Error::UnsupportedInstruction);
      }
      // Calls are not an issue since they return to the original address
      return Ok(thunk::call(destination_address_abs));
    }

    let prolog_range = (self.target as usize)..(self.target as usize + self.margin);

    // If the relative jump is internal, and short enough to
    // fit within the copied function prolog (i.e `margin`),
    // the jump instruction can be copied indiscriminately.
    if prolog_range.contains(&destination_address_abs) {
      // Keep track of the jump's destination address
      self.branch_address = Some(destination_address_abs);
      Ok(Box::new(instruction_bytes.to_vec()))
    } else if instruction.is_loop() {
      // Loops (e.g 'loopnz', 'jecxz') to the outside are not supported
      Err(Error::UnsupportedInstruction)
    } else if instruction.is_unconditional_jump() {
      // If the function is not in a branch, and it unconditionally jumps
      // a distance larger than the prolog, it's the same as if it terminates.
      self.finished = !self.is_instruction_in_branch(instruction);
      Ok(thunk::jmp(destination_address_abs))
    } else {
      // Conditional jumps (Jcc). The opcode is located right before the
      // displacement, after any instruction prefixes:
      //   short: 7x rel8; near: 0F 8x rel32
      let len = instruction_bytes.len();
      let condition = if len >= 6
        && instruction_bytes[len - 6] == 0x0F
        && (instruction_bytes[len - 5] & 0xF0) == 0x80
      {
        instruction_bytes[len - 5] & 0x0F
      } else if len >= 2 && (instruction_bytes[len - 2] & 0xF0) == 0x70 {
        instruction_bytes[len - 2] & 0x0F
      } else {
        return Err(Error::UnsupportedInstruction);
      };
      Ok(thunk::jcc(destination_address_abs, condition))
    }
  }

  /// Returns whether the current instruction is inside a branch or not.
  fn is_instruction_in_branch(&self, instruction: &Instruction) -> bool {
    self
      .branch_address
      .is_some_and(|offset| instruction.ip() < offset as u64)
  }
}

/// Pushes the original address on the stack, emulating `call next`.
fn call_next_thunk(next_ip: usize) -> Box<dyn pic::Thunkable> {
  let mut bytes = Vec::new();
  if cfg!(target_arch = "x86") || next_ip <= i32::MAX as usize {
    // push imm32 (sign extends to 64 bits on x64).
    bytes.push(0x68);
    bytes.extend_from_slice(&(next_ip as u32).to_le_bytes());
  } else {
    // push rax; mov rax, imm64; xchg [rsp], rax
    bytes.push(0x50);
    bytes.extend_from_slice(&[0x48, 0xB8]);
    bytes.extend_from_slice(&(next_ip as u64).to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0x87, 0x04, 0x24]);
  }
  Box::new(bytes)
}

/// Returns true for the common functions that read their return address:
/// `pop reg; ret` and `mov reg, [rsp]; ret` (i.e. __x86.get_pc_thunk.*).
unsafe fn reads_return_address(address: usize) -> Result<bool> {
  let read = |offset: usize| util::read_unaligned((address + offset) as *const u8);
  let mut offset = 0;
  if cfg!(target_arch = "x86_64") && (0x40..=0x4F).contains(&read(0)?) {
    offset = 1;
  }
  match read(offset)? {
    0x58..=0x5F => Ok(read(offset + 1)? == 0xC3),
    0x8B => {
      let modrm = read(offset + 1)?;
      if (modrm & 0xC7) != 0x04 {
        return Ok(false);
      }
      Ok(read(offset + 2)? == 0x24 && read(offset + 3)? == 0xC3)
    },
    _ => Ok(false),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::error::Error;
  use region::Protection;
  use std::slice;

  fn with_code(bytes: &[u8], f: impl FnOnce(*const u8)) {
    let mut allocation = region::alloc(64, Protection::READ_WRITE_EXECUTE).unwrap();
    unsafe {
      let memory = slice::from_raw_parts_mut(allocation.as_mut_ptr::<u8>(), 64);
      memory[..bytes.len()].copy_from_slice(bytes);
      f(memory.as_ptr());
    }
  }

  #[test]
  fn rejects_external_jrcxz() {
    with_code(&[0xE3, 0x20], |target| unsafe {
      let result = Trampoline::new(target.cast(), 5);
      assert!(matches!(result, Err(Error::UnsupportedInstruction)));
    });
  }
  #[test]
  fn prefixed_jcc_keeps_its_condition() {
    // xor eax, eax; 3E 75 06 (DS-prefixed jne +6); mov eax, 1; ret; mov eax, 2;
    // ret
    let bytes = [
      0x31, 0xC0, 0x3E, 0x75, 0x06, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xB8, 0x02, 0x00, 0x00,
      0x00, 0xC3,
    ];
    extern "C" fn dummy() -> i32 {
      0
    }
    with_code(&bytes, |target| unsafe {
      let hook = crate::RawDetour::new(target.cast(), dummy as *const ()).unwrap();
      let original: extern "C" fn() -> i32 = std::mem::transmute(hook.trampoline());
      assert_eq!(original(), 1);
    });
  }

  #[test]
  fn call_next_pushes_original_return_address() {
    // call $+5; pop rax/eax; ret
    let bytes = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3];
    extern "C" fn dummy() -> usize {
      0
    }
    with_code(&bytes, |target| unsafe {
      let hook = crate::RawDetour::new(target.cast(), dummy as *const ()).unwrap();
      let original: extern "C" fn() -> usize = std::mem::transmute(hook.trampoline());
      assert_eq!(original(), target as usize + 5);
    });
  }

  #[test]
  fn rejects_calls_to_return_address_readers() {
    let mut bytes = vec![0x90u8; 64];
    // call +0x20 (to offset 32): call rel32 = 32 - 5 = 27
    bytes[0..5].copy_from_slice(&[0xE8, 0x1B, 0x00, 0x00, 0x00]);
    // mov eax, [esp]; ret (__x86.get_pc_thunk.*)
    bytes[32..36].copy_from_slice(&[0x8B, 0x04, 0x24, 0xC3]);
    with_code(&bytes, |target| unsafe {
      let result = Trampoline::new(target.cast(), 5);
      assert!(matches!(result, Err(Error::UnsupportedInstruction)));
    });
  }

  #[test]
  fn mappings_track_trampoline_offsets_across_resized_thunks() {
    // call $+5 (5 bytes, emulated with a larger sequence on x64); nop
    let bytes = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x90, 0xC3];
    with_code(&bytes, |target| unsafe {
      let trampoline = Trampoline::new(target.cast(), 6).unwrap();
      let mappings = trampoline.mappings();
      assert_eq!(mappings.len(), 2);
      assert_eq!(mappings[0].original_offset, 0);
      assert_eq!(mappings[0].trampoline_offset, 0);
      assert!(mappings[0].is_call);
      assert_eq!(mappings[1].original_offset, 5);
      assert_eq!(mappings[1].len, 1);
      assert!(!mappings[1].is_call);

      let emitted = trampoline.emitter().emit(target.cast()).unwrap();
      // The NOP must be at the recorded trampoline offset, even when the
      // preceding call thunk is longer than the original instruction.
      assert_eq!(emitted[mappings[1].trampoline_offset], 0x90);
      assert!(mappings[1].trampoline_offset >= 5);
    });
  }

  #[test]
  fn trampoline_ends_with_rel32_jump() {
    with_code(&[0x90; 16], |target| unsafe {
      let trampoline = Trampoline::new(target.cast(), 5).unwrap();
      assert_eq!(trampoline.prolog_size(), 5);
      assert_eq!(trampoline.emitter().len(), 5 + 5);
    });
  }

  #[test]
  fn indirect_jmp_terminates_prolog() {
    // jmp rax/eax; nop; nop; nop
    with_code(&[0xFF, 0xE0, 0x90, 0x90, 0x90], |target| unsafe {
      let trampoline = Trampoline::new(target.cast(), 5).unwrap();
      assert_eq!(trampoline.prolog_size(), 2);
    });
  }

  #[cfg(target_arch = "x86_64")]
  #[test]
  fn rip_relative_with_is4_relocates_displacement() {
    // vblendvps xmm0, xmm1, [rip + 0x10], xmm2; ret
    let bytes = [
      0xC4, 0xE3, 0x71, 0x4A, 0x05, 0x10, 0x00, 0x00, 0x00, 0x20, 0xC3,
    ];
    with_code(&bytes, |target| unsafe {
      let expected = target as u64 + 10 + 0x10;
      let trampoline = Trampoline::new(target.cast(), 10).unwrap();
      let base = (target as usize + 0x1000) as *const ();
      let emitted = trampoline.emitter().emit(base).unwrap();
      let mut decoder = Decoder::with_ip(usize::BITS, &emitted, base as u64, DecoderOptions::NONE);
      let instruction = decoder.decode();
      assert_eq!(instruction.memory_displacement64(), expected);
    });
  }

  #[cfg(target_arch = "x86_64")]
  #[test]
  fn out_of_range_rip_relocation_returns_error_without_poisoning_pool() {
    let bytes = [
      0xC4, 0xE3, 0x71, 0x4A, 0x05, 0x10, 0x00, 0x00, 0x00, 0x20, 0xC3,
    ];
    with_code(&bytes, |target| unsafe {
      let trampoline = Trampoline::new(target.cast(), 10).unwrap();
      let far = (target as usize).wrapping_add(0x1_0000_0000) as *const ();
      assert!(matches!(
        trampoline.emitter().emit(far),
        Err(Error::OutOfMemory)
      ));
      // The global pool lock must not have been poisoned by a panic.
      let _guard = crate::arch::memory::POOL.lock();
    });
  }
}
