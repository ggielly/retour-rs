#![allow(dead_code)]

use retour::{RawDetour, Result, Transaction};
use std::sync::Mutex;

// The transaction suspends the process' other threads, so the tests must not
// race with each other.
static LOCK: Mutex<()> = Mutex::new(());

macro_rules! targets {
  ($add:ident, $sub:ident, $mul:ident, $detour:ident) => {
    #[inline(never)]
    extern "C" fn $add(x: i32, y: i32) -> i32 {
      unsafe {
        std::ptr::read_volatile(&x as *const i32) + std::ptr::read_volatile(&y as *const i32)
      }
    }

    #[inline(never)]
    extern "C" fn $sub(x: i32, y: i32) -> i32 {
      unsafe {
        std::ptr::read_volatile(&x as *const i32) - std::ptr::read_volatile(&y as *const i32)
      }
    }

    #[inline(never)]
    extern "C" fn $mul(x: i32, y: i32) -> i32 {
      unsafe {
        std::ptr::read_volatile(&x as *const i32) * std::ptr::read_volatile(&y as *const i32)
      }
    }

    #[inline(never)]
    extern "C" fn $detour(x: i32, y: i32) -> i32 {
      unsafe {
        let x = std::ptr::read_volatile(&x as *const i32);
        let y = std::ptr::read_volatile(&y as *const i32);
        (x ^ y) + 1
      }
    }
  };
}

fn detoured(x: i32, y: i32) -> i32 {
  (x ^ y) + 1
}

#[test]
fn transaction_enables_and_disables_batch() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  targets!(add, sub, mul, detour);
  unsafe {
    let first = RawDetour::new(add as *const (), detour as *const ())?;
    let second = RawDetour::new(sub as *const (), detour as *const ())?;

    Transaction::new().enable(&first).enable(&second).commit()?;
    assert!(first.is_enabled());
    assert!(second.is_enabled());
    assert_eq!(add(10, 5), detoured(10, 5));
    assert_eq!(sub(10, 5), detoured(10, 5));

    Transaction::new()
      .disable(&first)
      .disable(&second)
      .commit()?;
    assert!(!first.is_enabled());
    assert!(!second.is_enabled());
    assert_eq!(add(10, 5), 15);
    assert_eq!(sub(10, 5), 5);
  }
  Ok(())
}

#[test]
fn transaction_is_atomic_on_overlap() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  targets!(add, sub, mul, detour);
  unsafe {
    let first = RawDetour::new(add as *const (), detour as *const ())?;
    let second = RawDetour::new(add as *const (), mul as *const ())?;

    let result = Transaction::new().enable(&first).enable(&second).commit();
    assert!(result.is_err());
    assert!(!first.is_enabled());
    assert!(!second.is_enabled());
    assert_eq!(add(10, 5), 15);
  }
  Ok(())
}

#[test]
fn transaction_ignores_hooks_already_in_state() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  targets!(add, sub, mul, detour);
  unsafe {
    let first = RawDetour::new(mul as *const (), detour as *const ())?;
    first.enable()?;
    Transaction::new().enable(&first).commit()?;
    assert!(first.is_enabled());
    assert_eq!(mul(3, 4), detoured(3, 4));
    Transaction::new()
      .disable(&first)
      .disable(&first)
      .commit()?;
    assert!(!first.is_enabled());
    assert_eq!(mul(3, 4), 12);
  }
  Ok(())
}

#[test]
fn transaction_mixed_enable_and_disable() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  targets!(add, sub, mul, detour);
  unsafe {
    let first = RawDetour::new(add as *const (), detour as *const ())?;
    let second = RawDetour::new(sub as *const (), mul as *const ())?;
    first.enable()?;
    let result = Transaction::new().disable(&first).enable(&second).commit();
    assert!(result.is_ok());
    assert!(!first.is_enabled());
    assert!(second.is_enabled());
    assert_eq!(sub(10, 5), 50);
  }
  Ok(())
}
