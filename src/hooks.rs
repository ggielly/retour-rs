//! Process-wide registry of live detours, used by the `*_all` helpers.

use std::sync::{LazyLock, Mutex};

static HOOKS: LazyLock<Mutex<Vec<usize>>> = LazyLock::new(|| Mutex::new(Vec::new()));

pub(crate) fn register(ptr: usize) {
  HOOKS
    .lock()
    .unwrap_or_else(|error| error.into_inner())
    .push(ptr);
}

pub(crate) fn unregister(ptr: usize) {
  let mut hooks = HOOKS.lock().unwrap_or_else(|error| error.into_inner());
  if let Some(index) = hooks.iter().position(|&hook| hook == ptr) {
    hooks.swap_remove(index);
  }
}

/// Runs `f` with the registry locked so live detours cannot be dropped while
/// their pointers are used.
pub(crate) fn with_hooks<R>(f: impl FnOnce(&[usize]) -> R) -> R {
  let hooks = HOOKS.lock().unwrap_or_else(|error| error.into_inner());
  f(&hooks)
}
