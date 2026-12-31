#![allow(dead_code)]

use retour::{disable_all_with_id, enable_all_with_id, GenericDetour, RawDetour, Result};
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

#[inline(never)]
extern "C" fn add(x: i32, y: i32) -> i32 {
  unsafe { std::ptr::read_volatile(&x as *const i32) + std::ptr::read_volatile(&y as *const i32) }
}

#[inline(never)]
extern "C" fn sub(x: i32, y: i32) -> i32 {
  unsafe { std::ptr::read_volatile(&x as *const i32) - std::ptr::read_volatile(&y as *const i32) }
}

#[inline(never)]
extern "C" fn detour(x: i32, y: i32) -> i32 {
  unsafe {
    let x = std::ptr::read_volatile(&x as *const i32);
    let y = std::ptr::read_volatile(&y as *const i32);
    (x ^ y) + 1
  }
}

#[test]
fn group_helpers_only_toggle_matching_id() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  unsafe {
    let first = RawDetour::new_with_id(7, add as *const (), detour as *const ())?;
    let second = RawDetour::new(sub as *const (), detour as *const ())?;
    assert_eq!(first.hook_id(), 7);
    assert_eq!(second.hook_id(), 0);

    enable_all_with_id(7)?;
    assert!(first.is_enabled());
    assert!(!second.is_enabled());
    assert_eq!(add(10, 5), (10 ^ 5) + 1);
    assert_eq!(sub(10, 5), 5);

    disable_all_with_id(7)?;
    assert!(!first.is_enabled());
    assert_eq!(add(10, 5), 15);

    enable_all_with_id(0)?;
    assert!(second.is_enabled());
    assert_eq!(sub(10, 5), (10 ^ 5) + 1);
    disable_all_with_id(0)?;

    // Unknown identifiers match no hook.
    enable_all_with_id(99)?;
    assert!(!first.is_enabled());
    assert!(!second.is_enabled());
  }
  Ok(())
}

#[test]
fn generic_detour_supports_identifier() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  type FnAdd = extern "C" fn(i32, i32) -> i32;
  unsafe {
    let hook = GenericDetour::<FnAdd>::new_with_id(42, add, detour as FnAdd)?;
    assert_eq!(hook.hook_id(), 42);
    enable_all_with_id(42)?;
    assert_eq!(add(2, 3), (2 ^ 3) + 1);
    disable_all_with_id(42)?;
    assert_eq!(add(2, 3), 5);
  }
  Ok(())
}
