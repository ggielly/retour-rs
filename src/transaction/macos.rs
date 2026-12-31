use super::ThreadPatch;
use crate::error::{Error, Result};
use std::ffi::c_void;

// shortcut: macOS thread suspension is x86_64-only; other architectures fall
// back to applying patches without suspending threads.
#[cfg(not(target_arch = "x86_64"))]
mod imp {
  use super::ThreadPatch;
  use crate::error::Result;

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
}

#[cfg(target_arch = "x86_64")]
mod imp {
  use super::*;
  use std::mem::size_of;

  type KernReturn = i32;
  type MachPort = u32;
  type MachMsgSize = u32;
  type Task = MachPort;
  type Thread = MachPort;

  const KERN_SUCCESS: KernReturn = 0;
  const MAX_THREADS: usize = 1024;
  const THREAD_IDENTIFIER_INFO: i32 = 6;
  const X86_THREAD_STATE64: i32 = 4;
  const X86_THREAD_STATE64_COUNT: MachMsgSize = 42;

  #[repr(C)]
  struct ThreadIdentifierInfo {
    thread_id: u64,
    thread_handle: u64,
    dispatch_qaddr: u64,
  }

  #[repr(C)]
  struct ThreadState64 {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rsp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
    cs: u64,
    fs: u64,
    gs: u64,
  }

  impl ThreadState64 {
    fn zeroed() -> Self {
      ThreadState64 {
        rax: 0,
        rbx: 0,
        rcx: 0,
        rdx: 0,
        rdi: 0,
        rsi: 0,
        rbp: 0,
        rsp: 0,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rip: 0,
        rflags: 0,
        cs: 0,
        fs: 0,
        gs: 0,
      }
    }
  }

  extern "C" {
    static mach_task_self_: MachPort;
    fn task_threads(
      target_task: Task,
      thread_list: *mut *mut Thread,
      thread_count: *mut MachMsgSize,
    ) -> KernReturn;
    fn vm_deallocate(target_task: Task, address: usize, size: usize) -> KernReturn;
    fn mach_port_deallocate(task: Task, name: MachPort) -> KernReturn;
    fn thread_info(
      thread: Thread,
      flavor: i32,
      info: *mut i32,
      count: *mut MachMsgSize,
    ) -> KernReturn;
    fn thread_suspend(thread: Thread) -> KernReturn;
    fn thread_resume(thread: Thread) -> KernReturn;
    fn thread_get_state(
      thread: Thread,
      flavor: i32,
      state: *mut u32,
      count: *mut MachMsgSize,
    ) -> KernReturn;
    fn thread_set_state(
      thread: Thread,
      flavor: i32,
      state: *mut u32,
      count: MachMsgSize,
    ) -> KernReturn;
    fn pthread_threadid_np(thread: *mut c_void, thread_id: *mut u64) -> i32;
  }

  struct ThreadEntry {
    tid: u64,
    port: Thread,
    original_ip: usize,
    new_ip: Option<usize>,
    modified: bool,
  }

  pub(crate) struct SuspendedThreads {
    task: Task,
    threads: Vec<ThreadEntry>,
  }

  unsafe fn free_port_list(task: Task, list: *mut Thread, count: MachMsgSize) {
    if !list.is_null() {
      vm_deallocate(task, list as usize, count as usize * size_of::<Thread>());
    }
  }

  unsafe fn resume_and_free(task: Task, threads: &mut Vec<ThreadEntry>) -> Result<()> {
    let mut result = Ok(());
    for thread in threads.drain(..) {
      if thread_resume(thread.port) != KERN_SUCCESS {
        result = Err(Error::ThreadOperationFailed);
      }
      mach_port_deallocate(task, thread.port);
    }
    result
  }

  unsafe fn thread_identifier(port: Thread) -> Option<u64> {
    let mut info = ThreadIdentifierInfo {
      thread_id: 0,
      thread_handle: 0,
      dispatch_qaddr: 0,
    };
    let mut count = (size_of::<ThreadIdentifierInfo>() / size_of::<u32>()) as MachMsgSize;
    if thread_info(
      port,
      THREAD_IDENTIFIER_INFO,
      &mut info as *mut ThreadIdentifierInfo as *mut i32,
      &mut count,
    ) != KERN_SUCCESS
    {
      return None;
    }
    Some(info.thread_id)
  }

  impl SuspendedThreads {
    pub(crate) unsafe fn suspend() -> Result<Self> {
      let task = mach_task_self_;
      let current_tid = {
        let mut tid = 0u64;
        if pthread_threadid_np(std::ptr::null_mut(), &mut tid) != 0 {
          return Err(Error::ThreadOperationFailed);
        }
        tid
      };

      let mut threads: Vec<ThreadEntry> = Vec::with_capacity(MAX_THREADS);

      loop {
        let mut list: *mut Thread = std::ptr::null_mut();
        let mut count: MachMsgSize = 0;
        if task_threads(task, &mut list, &mut count) != KERN_SUCCESS {
          let _ = resume_and_free(task, &mut threads);
          return Err(Error::ThreadOperationFailed);
        }

        let ports = if list.is_null() {
          &[][..]
        } else {
          std::slice::from_raw_parts(list, count as usize)
        };

        let mut added = false;
        for &port in ports {
          let Some(tid) = thread_identifier(port) else {
            mach_port_deallocate(task, port);
            continue;
          };
          if tid == current_tid || threads.iter().any(|entry| entry.tid == tid) {
            mach_port_deallocate(task, port);
            continue;
          }
          if threads.len() >= MAX_THREADS {
            mach_port_deallocate(task, port);
            free_port_list(task, list, count);
            let _ = resume_and_free(task, &mut threads);
            return Err(Error::ThreadOperationFailed);
          }

          if thread_suspend(port) != KERN_SUCCESS {
            // The thread may have exited between enumeration and suspension.
            mach_port_deallocate(task, port);
            continue;
          }

          let mut state = ThreadState64::zeroed();
          let mut state_count = X86_THREAD_STATE64_COUNT;
          if thread_get_state(
            port,
            X86_THREAD_STATE64,
            &mut state as *mut ThreadState64 as *mut u32,
            &mut state_count,
          ) != KERN_SUCCESS
          {
            thread_resume(port);
            mach_port_deallocate(task, port);
            free_port_list(task, list, count);
            let _ = resume_and_free(task, &mut threads);
            return Err(Error::ThreadOperationFailed);
          }

          threads.push(ThreadEntry {
            tid,
            port,
            original_ip: state.rip as usize,
            new_ip: None,
            modified: false,
          });
          added = true;
        }
        free_port_list(task, list, count);

        if !added {
          break;
        }
        // Re-enumerate after suspending to make sure no thread was created
        // while the snapshot was being processed.
      }

      Ok(SuspendedThreads { task, threads })
    }

    pub(crate) unsafe fn relocate(&mut self, patches: &[ThreadPatch]) -> Result<()> {
      for thread in &mut self.threads {
        thread.new_ip = super::super::relocated_ip(patches, thread.original_ip)?;
      }

      for index in 0..self.threads.len() {
        let new_ip = match self.threads[index].new_ip {
          Some(new_ip) => new_ip,
          None => continue,
        };
        let port = self.threads[index].port;
        let mut state = ThreadState64::zeroed();
        let mut count = X86_THREAD_STATE64_COUNT;
        if thread_get_state(
          port,
          X86_THREAD_STATE64,
          &mut state as *mut ThreadState64 as *mut u32,
          &mut count,
        ) != KERN_SUCCESS
        {
          self.restore_modified(index);
          return Err(Error::ThreadOperationFailed);
        }
        state.rip = new_ip as u64;
        if thread_set_state(
          port,
          X86_THREAD_STATE64,
          &mut state as *mut ThreadState64 as *mut u32,
          X86_THREAD_STATE64_COUNT,
        ) != KERN_SUCCESS
        {
          self.restore_modified(index);
          return Err(Error::ThreadOperationFailed);
        }
        self.threads[index].modified = true;
      }
      Ok(())
    }

    unsafe fn restore_modified(&mut self, count: usize) {
      for thread in self.threads[..count].iter_mut() {
        if !thread.modified {
          continue;
        }
        let mut state = ThreadState64::zeroed();
        let mut state_count = X86_THREAD_STATE64_COUNT;
        if thread_get_state(
          thread.port,
          X86_THREAD_STATE64,
          &mut state as *mut ThreadState64 as *mut u32,
          &mut state_count,
        ) == KERN_SUCCESS
        {
          state.rip = thread.original_ip as u64;
          let _ = thread_set_state(
            thread.port,
            X86_THREAD_STATE64,
            &mut state as *mut ThreadState64 as *mut u32,
            X86_THREAD_STATE64_COUNT,
          );
        }
        thread.modified = false;
      }
    }

    pub(crate) unsafe fn resume(mut self) -> Result<()> {
      resume_and_free(self.task, &mut self.threads)
    }
  }
}

pub(crate) use imp::SuspendedThreads;

pub(crate) unsafe fn flush_instruction_cache(_ptr: *const u8, _len: usize) {}
