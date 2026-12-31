use retour::{allocation_distance, set_allocation_distance, set_retain_pools, RawDetour, Result};
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

#[inline(never)]
extern "C" fn add(x: i32, y: i32) -> i32 {
  unsafe { std::ptr::read_volatile(&x as *const i32) + std::ptr::read_volatile(&y as *const i32) }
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
fn allocation_distance_is_configurable() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  let original = allocation_distance();
  set_allocation_distance(0x4000_0000);
  assert_eq!(allocation_distance(), 0x4000_0000);

  // Values larger than the rel32 reach are clamped.
  set_allocation_distance(usize::MAX);
  assert_eq!(allocation_distance(), 0x8000_0000);

  unsafe {
    let hook = RawDetour::new(add as *const (), detour as *const ())?;
    hook.enable()?;
    assert_eq!(add(2, 3), (2 ^ 3) + 1);
    hook.disable()?;
    assert_eq!(add(2, 3), 5);
  }

  set_allocation_distance(original);
  Ok(())
}

#[test]
fn retain_pools_flag_is_accepted() -> Result<()> {
  let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
  set_retain_pools(true);
  unsafe {
    let hook = RawDetour::new(add as *const (), detour as *const ())?;
    hook.enable()?;
    hook.disable()?;
  }
  set_retain_pools(false);
  Ok(())
}
