use super::ThreadPatch;
use crate::error::{Error, Result};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::{
  Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, HANDLE, INVALID_HANDLE_VALUE},
  System::{
    Diagnostics::{
      Debug::{FlushInstructionCache, GetThreadContext, SetThreadContext, CONTEXT},
      ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
      },
    },
    Threading::{
      GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread,
      SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
    },
  },
};

#[cfg(target_arch = "x86_64")]
const CONTEXT_CONTROL: u32 = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64;
#[cfg(target_arch = "x86")]
const CONTEXT_CONTROL: u32 = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_X86;

const MAX_THREADS: usize = 1024;

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

struct SuspendedThread {
  tid: u32,
  handle: HANDLE,
  original_ip: usize,
  new_ip: Option<usize>,
  modified: bool,
}

pub(crate) struct SuspendedThreads {
  threads: Vec<SuspendedThread>,
}

#[cfg(target_arch = "x86_64")]
fn context_ip(context: &CONTEXT) -> usize {
  context.Rip as usize
}

#[cfg(target_arch = "x86")]
fn context_ip(context: &CONTEXT) -> usize {
  context.Eip as usize
}

#[cfg(target_arch = "x86_64")]
fn set_context_ip(context: &mut CONTEXT, ip: usize) {
  context.Rip = ip as u64;
}

#[cfg(target_arch = "x86")]
fn set_context_ip(context: &mut CONTEXT, ip: usize) {
  context.Eip = ip as u32;
}

unsafe fn collect_tids(tids: &mut Vec<u32>) -> Result<()> {
  let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if snapshot == INVALID_HANDLE_VALUE {
    return Err(Error::ThreadOperationFailed);
  }

  let process_id = GetCurrentProcessId();
  let current_tid = GetCurrentThreadId();
  let mut entry: THREADENTRY32 = zeroed();
  entry.dwSize = size_of::<THREADENTRY32>() as u32;
  let mut success = Thread32First(snapshot, &mut entry) != 0;
  while success {
    if entry.th32OwnerProcessID == process_id
      && entry.th32ThreadID != current_tid
      && !tids.contains(&entry.th32ThreadID)
    {
      if tids.len() >= MAX_THREADS {
        CloseHandle(snapshot);
        return Err(Error::ThreadOperationFailed);
      }
      tids.push(entry.th32ThreadID);
    }
    success = Thread32Next(snapshot, &mut entry) != 0;
  }
  CloseHandle(snapshot);
  Ok(())
}

unsafe fn resume_threads(threads: &mut Vec<SuspendedThread>) -> Result<()> {
  let mut result = Ok(());
  for thread in threads.drain(..) {
    if ResumeThread(thread.handle) == u32::MAX {
      result = Err(Error::ThreadOperationFailed);
    }
    CloseHandle(thread.handle);
  }
  result
}

impl SuspendedThreads {
  /// Suspends every other thread in the current process, re-enumerating until
  /// no new thread appears.
  pub(crate) unsafe fn suspend() -> Result<Self> {
    let mut threads: Vec<SuspendedThread> = Vec::with_capacity(MAX_THREADS);
    let mut tids: Vec<u32> = Vec::with_capacity(MAX_THREADS);

    loop {
      tids.clear();
      if let Err(error) = collect_tids(&mut tids) {
        let _ = resume_threads(&mut threads);
        return Err(error);
      }

      let mut added = false;
      for &tid in &tids {
        if threads.iter().any(|thread| thread.tid == tid) {
          continue;
        }
        if threads.len() >= MAX_THREADS {
          let _ = resume_threads(&mut threads);
          return Err(Error::ThreadOperationFailed);
        }

        let handle = OpenThread(
          THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
          0,
          tid,
        );
        if handle.is_null() {
          if GetLastError() == ERROR_INVALID_PARAMETER {
            // Thread exited between enumeration and opening.
            continue;
          }
          let _ = resume_threads(&mut threads);
          return Err(Error::ThreadOperationFailed);
        }

        if SuspendThread(handle) == u32::MAX {
          CloseHandle(handle);
          let _ = resume_threads(&mut threads);
          return Err(Error::ThreadOperationFailed);
        }

        let mut context = AlignedContext(CONTEXT::default());
        context.0.ContextFlags = CONTEXT_CONTROL;
        if GetThreadContext(handle, &mut context.0) == 0 {
          ResumeThread(handle);
          CloseHandle(handle);
          let _ = resume_threads(&mut threads);
          return Err(Error::ThreadOperationFailed);
        }

        threads.push(SuspendedThread {
          tid,
          handle,
          original_ip: context_ip(&context.0),
          new_ip: None,
          modified: false,
        });
        added = true;
      }

      if !added {
        break;
      }
    }

    Ok(SuspendedThreads { threads })
  }

  /// Relocates instruction pointers that fall inside the patched bytes.
  pub(crate) unsafe fn relocate(&mut self, patches: &[ThreadPatch]) -> Result<()> {
    for thread in &mut self.threads {
      thread.new_ip = super::relocated_ip(patches, thread.original_ip)?;
    }

    for index in 0..self.threads.len() {
      let new_ip = match self.threads[index].new_ip {
        Some(new_ip) => new_ip,
        None => continue,
      };
      let handle = self.threads[index].handle;
      let mut context = AlignedContext(CONTEXT::default());
      context.0.ContextFlags = CONTEXT_CONTROL;
      if GetThreadContext(handle, &mut context.0) == 0 {
        self.restore_modified(index);
        return Err(Error::ThreadOperationFailed);
      }
      set_context_ip(&mut context.0, new_ip);
      if SetThreadContext(handle, &context.0) == 0 {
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
      let mut context = AlignedContext(CONTEXT::default());
      context.0.ContextFlags = CONTEXT_CONTROL;
      if GetThreadContext(thread.handle, &mut context.0) != 0 {
        set_context_ip(&mut context.0, thread.original_ip);
        let _ = SetThreadContext(thread.handle, &context.0);
      }
      thread.modified = false;
    }
  }

  /// Resumes all threads.
  pub(crate) unsafe fn resume(mut self) -> Result<()> {
    resume_threads(&mut self.threads)
  }
}

pub(crate) unsafe fn flush_instruction_cache(ptr: *const u8, len: usize) {
  FlushInstructionCache(GetCurrentProcess(), ptr as *const c_void, len);
}
