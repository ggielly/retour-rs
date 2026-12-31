use super::ThreadPatch;
use crate::error::{Error, Result};
use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAX_THREADS: usize = 1024;
const STATE_EMPTY: u8 = 0;
const STATE_PENDING: u8 = 1;
const STATE_PARKED: u8 = 2;
const STATE_RELEASED: u8 = 3;
const STATE_DONE: u8 = 4;

struct Entry {
  tid: AtomicI32,
  state: AtomicU8,
  ucontext: AtomicUsize,
  new_ip: AtomicUsize,
}

impl Entry {
  fn new() -> Self {
    Entry {
      tid: AtomicI32::new(0),
      state: AtomicU8::new(STATE_EMPTY),
      ucontext: AtomicUsize::new(0),
      new_ip: AtomicUsize::new(0),
    }
  }
}

static ENTRIES: OnceLock<Box<[Entry]>> = OnceLock::new();
static HANDLER_INSTALLED: OnceLock<()> = OnceLock::new();

fn entries() -> &'static [Entry] {
  ENTRIES.get_or_init(|| {
    (0..MAX_THREADS)
      .map(|_| Entry::new())
      .collect::<Vec<_>>()
      .into_boxed_slice()
  })
}

unsafe extern "C" fn signal_handler(
  _signal: c_int,
  _info: *mut libc::siginfo_t,
  ucontext: *mut c_void,
) {
  let tid = libc::syscall(libc::SYS_gettid) as i32;
  let Some(entries) = ENTRIES.get() else {
    return;
  };
  for entry in entries.iter() {
    if entry.tid.load(Ordering::Acquire) == tid {
      if entry.state.load(Ordering::Acquire) == STATE_PENDING {
        entry.ucontext.store(ucontext as usize, Ordering::Release);
        if entry
          .state
          .compare_exchange(
            STATE_PENDING,
            STATE_PARKED,
            Ordering::AcqRel,
            Ordering::Acquire,
          )
          .is_ok()
        {
          while entry.state.load(Ordering::Acquire) == STATE_PARKED {
            libc::sched_yield();
          }
          entry.state.store(STATE_DONE, Ordering::Release);
        }
      }
      return;
    }
  }
}

fn signal_number() -> c_int {
  libc::SIGRTMIN()
}

fn install_handler() -> Result<()> {
  HANDLER_INSTALLED.get_or_init(|| {
    unsafe {
      let mut action: libc::sigaction = std::mem::zeroed();
      action.sa_sigaction = signal_handler as usize;
      action.sa_flags = libc::SA_SIGINFO;
      libc::sigemptyset(&mut action.sa_mask);
      let signal = signal_number();
      if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
        // Mark as installed anyway; suspend will fail when sending signals if
        // needed. Better to report at signal setup time below.
      }
    }
  });
  let signal = signal_number();
  unsafe {
    let mut action: libc::sigaction = std::mem::zeroed();
    action.sa_sigaction = signal_handler as usize;
    action.sa_flags = libc::SA_SIGINFO;
    libc::sigemptyset(&mut action.sa_mask);
    if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
      return Err(Error::ThreadOperationFailed);
    }
  }
  Ok(())
}

fn parse_tid(name: &[u8]) -> Option<i32> {
  let mut value = 0i32;
  let mut digits = 0usize;
  for &byte in name {
    if byte == 0 {
      break;
    }
    if !byte.is_ascii_digit() {
      return None;
    }
    value = value.checked_mul(10)?.checked_add((byte - b'0') as i32)?;
    digits += 1;
  }
  (digits > 0).then_some(value)
}

/// Enumerates the current process's threads using raw syscalls so the
/// critical section does not allocate.
unsafe fn for_each_tid(mut f: impl FnMut(i32) -> Result<()>) -> Result<()> {
  let fd = libc::open(
    b"/proc/self/task\0".as_ptr() as *const libc::c_char,
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
  );
  if fd < 0 {
    return Err(Error::ThreadOperationFailed);
  }

  let mut buffer = [0u8; 4096];
  let result = loop {
    let count = libc::syscall(
      libc::SYS_getdents64,
      fd as libc::c_long,
      buffer.as_mut_ptr() as libc::c_long,
      buffer.len() as libc::c_long,
    );
    if count < 0 {
      let error = std::io::Error::last_os_error();
      if error.raw_os_error() == Some(libc::EINTR) {
        continue;
      }
      break Err(Error::ThreadOperationFailed);
    }
    if count == 0 {
      break Ok(());
    }

    let mut offset = 0usize;
    let count = count as usize;
    while offset + 19 <= count {
      let record_len =
        u16::from_ne_bytes([buffer[offset + 16], buffer[offset + 17]]) as usize;
      if record_len == 0 || offset + record_len > count {
        break;
      }
      let name = &buffer[offset + 19..offset + record_len];
      if let Some(tid) = parse_tid(name) {
        if let Err(error) = f(tid) {
          break 'outer: {
            break Err(error);
          }
        }
      }
      offset += record_len;
    }
  };

  libc::close(fd);
  result
}

fn current_tid() -> i32 {
  unsafe { libc::syscall(libc::SYS_gettid) as i32 }
}

fn clear_entries(entries: &[Entry]) {
  for entry in entries {
    entry.tid.store(0, Ordering::Release);
    entry.state.store(STATE_EMPTY, Ordering::Release);
    entry.ucontext.store(0, Ordering::Release);
    entry.new_ip.store(0, Ordering::Release);
  }
}

fn release_and_reset(entries: &[Entry]) {
  for entry in entries {
    let state = entry.state.load(Ordering::Acquire);
    if state == STATE_PARKED || state == STATE_PENDING {
      entry.state.store(STATE_RELEASED, Ordering::Release);
    }
  }
  for entry in entries {
    let tid = entry.tid.load(Ordering::Acquire);
    if tid == 0 {
      continue;
    }
    if entry.state.load(Ordering::Acquire) == STATE_PARKED {
      entry.state.store(STATE_RELEASED, Ordering::Release);
    }
  }
  // Give parked handlers a chance to observe RELEASED and finish before
  // clearing the entries. Timed-out pending signals are left to ignore the
  // entry (handler checks STATE_PENDING).
  let deadline = Instant::now() + Duration::from_millis(100);
  for entry in entries {
    let tid = entry.tid.load(Ordering::Acquire);
    if tid == 0 {
      continue;
    }
    while entry.state.load(Ordering::Acquire) == STATE_PARKED
      && Instant::now() < deadline
    {
      unsafe { libc::sched_yield() };
    }
  }
  clear_entries(entries);
}

pub(crate) struct SuspendedThreads;

impl SuspendedThreads {
  pub(crate) unsafe fn suspend() -> Result<Self> {
    entries();
    install_handler()?;
    let entries = ENTRIES.get().ok_or(Error::ThreadOperationFailed)?;
    clear_entries(entries);

    let pid = libc::getpid();
    let self_tid = current_tid();
    let signal = signal_number();
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut first_scan = true;

    loop {
      let mut added = false;
      let scan_result = for_each_tid(|tid| {
        if tid == self_tid {
          return Ok(());
        }
        if entries
          .iter()
          .any(|entry| entry.tid.load(Ordering::Acquire) == tid)
        {
          return Ok(());
        }
        let Some(slot) = entries.iter().find(|entry| {
          entry.tid.load(Ordering::Acquire) == 0
            && entry.state.load(Ordering::Acquire) == STATE_EMPTY
        }) else {
          return Err(Error::ThreadOperationFailed);
        };
        slot.tid.store(tid, Ordering::Release);
        slot.state.store(STATE_PENDING, Ordering::Release);
        let result = libc::syscall(
          libc::SYS_tgkill,
          pid as libc::c_long,
          tid as libc::c_long,
          signal as libc::c_long,
        );
        if result < 0 {
          let error = std::io::Error::last_os_error();
          slot.tid.store(0, Ordering::Release);
          slot.state.store(STATE_EMPTY, Ordering::Release);
          if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
          }
          return Err(Error::ThreadOperationFailed);
        }
        added = true;
        Ok(())
      });
      if let Err(error) = scan_result {
        release_and_reset(entries);
        return Err(error);
      }

      // Wait until every signalled thread is parked in the handler.
      loop {
        let mut pending = false;
        for entry in entries {
          if entry.tid.load(Ordering::Acquire) == 0 {
            continue;
          }
          match entry.state.load(Ordering::Acquire) {
            STATE_PENDING => pending = true,
            STATE_PARKED | STATE_RELEASED | STATE_DONE | STATE_EMPTY => {},
            _ => pending = true,
          }
        }
        if !pending {
          break;
        }
        if Instant::now() >= deadline {
          release_and_reset(entries);
          return Err(Error::ThreadOperationFailed);
        }
        libc::sched_yield();
      }

      // Re-scan after all threads are parked to ensure no thread appeared
      // between the previous scan and the last suspension.
      if !added && !first_scan {
        break;
      }
      first_scan = false;
      // A new scan may find newly created threads; loop and suspend them.
      let mut any_new = false;
      let scan_result = for_each_tid(|tid| {
        if tid != self_tid
          && !entries
            .iter()
            .any(|entry| entry.tid.load(Ordering::Acquire) == tid)
        {
          any_new = true;
        }
        Ok(())
      });
      if let Err(error) = scan_result {
        release_and_reset(entries);
        return Err(error);
      }
      if !added && !any_new {
        break;
      }
    }

    Ok(SuspendedThreads)
  }

  pub(crate) unsafe fn relocate(&mut self, patches: &[ThreadPatch]) -> Result<()> {
    let entries = ENTRIES.get().ok_or(Error::ThreadOperationFailed)?;

    // Validate all contexts before modifying any of them.
    for entry in entries {
      if entry.tid.load(Ordering::Acquire) == 0 {
        continue;
      }
      if entry.state.load(Ordering::Acquire) != STATE_PARKED {
        continue;
      }
      let context = entry.ucontext.load(Ordering::Acquire);
      if context == 0 {
        return Err(Error::ThreadOperationFailed);
      }
      let ip = read_ip(context as *const libc::ucontext_t);
      let new_ip = super::relocated_ip(patches, ip)?.unwrap_or(0);
      entry.new_ip.store(new_ip, Ordering::Release);
    }

    for entry in entries {
      let new_ip = entry.new_ip.load(Ordering::Acquire);
      if new_ip == 0 {
        continue;
      }
      let context = entry.ucontext.load(Ordering::Acquire) as *mut libc::ucontext_t;
      if context.is_null() {
        return Err(Error::ThreadOperationFailed);
      }
      write_ip(context, new_ip);
    }
    Ok(())
  }

  pub(crate) unsafe fn resume(self) -> Result<()> {
    let entries = ENTRIES.get().ok_or(Error::ThreadOperationFailed)?;
    for entry in entries {
      if entry.state.load(Ordering::Acquire) == STATE_PARKED {
        entry.state.store(STATE_RELEASED, Ordering::Release);
      }
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    for entry in entries {
      if entry.tid.load(Ordering::Acquire) == 0 {
        continue;
      }
      while entry.state.load(Ordering::Acquire) == STATE_PARKED
        && Instant::now() < deadline
      {
        libc::sched_yield();
      }
    }
    clear_entries(entries);
    Ok(())
  }
}

#[cfg(target_arch = "x86_64")]
unsafe fn read_ip(context: *const libc::ucontext_t) -> usize {
  (*context).uc_mcontext.gregs[libc::REG_RIP as usize] as usize
}

#[cfg(target_arch = "x86")]
unsafe fn read_ip(context: *const libc::ucontext_t) -> usize {
  (*context).uc_mcontext.gregs[libc::REG_EIP as usize] as usize
}

#[cfg(target_arch = "x86_64")]
unsafe fn write_ip(context: *mut libc::ucontext_t, ip: usize) {
  (*context).uc_mcontext.gregs[libc::REG_RIP as usize] = ip as _;
}

#[cfg(target_arch = "x86")]
unsafe fn write_ip(context: *mut libc::ucontext_t, ip: usize) {
  (*context).uc_mcontext.gregs[libc::REG_EIP as usize] = ip as _;
}

pub(crate) unsafe fn flush_instruction_cache(_ptr: *const u8, _len: usize) {}
