use super::ThreadPatch;
use crate::error::Result;

// shortcut: thread suspension is only implemented on Windows; on other
// platforms transactions apply patches without suspending other threads.
pub(crate) struct SuspendedThreads;

impl SuspendedThreads {
  pub(crate) unsafe fn suspend() -> Result<Self> {
    Ok(SuspendedThreads)
  }

  pub(crate) unsafe fn relocate(&mut self, _patches: &[ThreadPatch]) -> Result<()> {
    Ok(())
  }

  pub(crate) unsafe fn resume(self) -> Result<()> {
    Ok(())
  }
}

pub(crate) unsafe fn flush_instruction_cache(_ptr: *const u8, _len: usize) {}
