#![allow(dead_code)]

use retour::{disable_all, enable_all, RawDetour, Result};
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
fn enable_and_disable_all_hooks() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  unsafe {
    let first = RawDetour::new(add as *const (), detour as *const ())?;
    let second = RawDetour::new(sub as *const (), detour as *const ())?;

    enable_all()?;
    assert!(first.is_enabled());
    assert!(second.is_enabled());
    assert_eq!(add(10, 5), (10 ^ 5) + 1);
    assert_eq!(sub(10, 5), (10 ^ 5) + 1);

    disable_all()?;
    assert!(!first.is_enabled());
    assert!(!second.is_enabled());
    assert_eq!(add(10, 5), 15);
    assert_eq!(sub(10, 5), 5);
  }
  Ok(())
}

#[test]
fn dropped_hooks_are_unregistered() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  unsafe {
    let first = RawDetour::new(add as *const (), detour as *const ())?;
    first.enable()?;
    drop(first);
    assert_eq!(add(10, 5), 15);

    let second = RawDetour::new(sub as *const (), detour as *const ())?;
    enable_all()?;
    assert!(second.is_enabled());
    disable_all()?;
    assert!(!second.is_enabled());
  }
  Ok(())
}
