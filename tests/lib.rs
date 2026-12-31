use retour::Result;
use std::mem;

type FnAdd = extern "C" fn(i32, i32) -> i32;

#[inline(never)]
extern "C" fn sub_detour(x: i32, y: i32) -> i32 {
  unsafe { std::ptr::read_volatile(&x as *const i32) - y }
}

mod raw {
  use super::*;
  use retour::RawDetour;

  #[test]
  fn test() -> Result<()> {
    #[inline(never)]
    extern "C" fn add(x: i32, y: i32) -> i32 {
      unsafe { std::ptr::read_volatile(&x as *const i32) + y }
    }

    unsafe {
      let hook = RawDetour::new(add as *const (), sub_detour as *const ())
        .expect("target or source is not usable for detouring");

      assert_eq!(add(10, 5), 15);
      assert!(!hook.is_enabled());

      hook.enable()?;
      {
        assert!(hook.is_enabled());

        // The `add` function is hooked, but can be called using the trampoline
        let trampoline: FnAdd = mem::transmute(hook.trampoline());

        // Call the original function
        assert_eq!(trampoline(10, 5), 15);

        // Call the hooked function (i.e `add → sub_detour`)
        assert_eq!(add(10, 5), 5);
      }
      hook.disable()?;

      // With the hook disabled, the function is restored
      assert!(!hook.is_enabled());
      assert_eq!(add(10, 5), 15);
    }
    Ok(())
  }
}

mod generic {
  use super::*;
  use retour::GenericDetour;

  #[test]
  fn test() -> Result<()> {
    #[inline(never)]
    extern "C" fn add(x: i32, y: i32) -> i32 {
      unsafe { std::ptr::read_volatile(&x as *const i32) + y }
    }

    unsafe {
      let hook = GenericDetour::<FnAdd>::new(add, sub_detour)
        .expect("target or source is not usable for detouring");

      assert_eq!(add(10, 5), 15);
      assert_eq!(hook.call(10, 5), 15);
      hook.enable()?;
      {
        assert_eq!(hook.call(10, 5), 15);
        assert_eq!(add(10, 5), 5);
      }
      hook.disable()?;
      assert_eq!(hook.call(10, 5), 15);
      assert_eq!(add(10, 5), 15);
    }
    Ok(())
  }
}

#[cfg(feature = "static-detour")]
mod statik {
  use super::*;
  use retour::static_detour;

  #[inline(never)]
  unsafe extern "C" fn add(x: i32, y: i32) -> i32 {
    std::ptr::read_volatile(&x as *const i32) + y
  }

  static_detour! {
    #[doc="Test with attributes"]
    pub static DetourAdd: unsafe extern "C" fn(i32, i32) -> i32;
  }

  #[test]
  fn test() -> Result<()> {
    unsafe {
      DetourAdd.initialize(add, |x, y| x - y)?;

      assert_eq!(add(10, 5), 15);
      assert!(!DetourAdd.is_enabled());

      DetourAdd.enable()?;
      {
        assert!(DetourAdd.is_enabled());
        assert_eq!(DetourAdd.call(10, 5), 15);
        assert_eq!(add(10, 5), 5);
      }
      DetourAdd.disable()?;

      assert!(!DetourAdd.is_enabled());
      assert_eq!(DetourAdd.call(10, 5), 15);
      assert_eq!(add(10, 5), 15);
    }
    Ok(())
  }
}

#[cfg(feature = "28-args")]
#[allow(clippy::too_many_arguments)]
mod args_28 {
  use super::*;
  use retour::GenericDetour;

  type I = i32;
  type BigFn = fn(I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I);

  #[inline(never)]
  fn a(
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
  ) {
    unsafe {
      std::ptr::read_volatile(&0i32);
    }
  }
  #[inline(never)]
  fn b(
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
  ) {
  }
  #[test]
  fn sanity_check() -> Result<()> {
    let _hook = unsafe { GenericDetour::<BigFn>::new(a, b) };
    Ok(())
  }
}
#[cfg(feature = "42-args")]
#[allow(clippy::too_many_arguments)]
mod args_42 {
  use super::*;
  use retour::GenericDetour;

  type I = i32;
  type BiggerFn = fn(
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
    I,
  );

  #[inline(never)]
  fn a(
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
  ) {
    unsafe {
      std::ptr::read_volatile(&0i32);
    }
  }
  #[inline(never)]
  fn b(
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
    _: I,
  ) {
  }
  #[test]
  fn sanity_check() -> Result<()> {
    let _hook = unsafe { GenericDetour::<BiggerFn>::new(a, b)? };
    Ok(())
  }
}

#[cfg(target_arch = "x86_64")]
mod relative_ip {
  use super::*;
  use retour::GenericDetour;
  use std::arch::global_asm;

  static VALUE: i32 = 3;

  global_asm!(r#"
      .global check_value
      check_value:
        cmp  dword ptr [rip - {value}], 5   // 83 3D XX XX XX XX 05 // XX - displacement bytes
        setz al                             // 0F 94 C0
        and  al, 1                          // 24 01
        ret                                 // C3
    "#,
    value = sym VALUE,
  );

  type FnCheckValue = extern "C" fn() -> bool;

  unsafe extern "C" {
    safe fn check_value() -> bool;
  }

  extern "C" fn new_check_value() -> bool {
    true
  }

  #[test]
  fn test() -> Result<()> {
    unsafe {
      let hook = GenericDetour::<FnCheckValue>::new(check_value, new_check_value)
        .expect("target or source is not usable for detouring");

      assert!(!check_value());
      assert!(!hook.call());
      hook.enable()?;
      {
        assert!(!hook.call());
        assert!(check_value());
      }
      hook.disable()?;
      assert!(!hook.call());
      assert!(!check_value());
    }

    Ok(())
  }
}

#[cfg(feature = "unwind-abis")]
mod unwind_abi {
  use super::*;
  use retour::GenericDetour;

  type FnUnwind = extern "C-unwind" fn(i32, i32) -> i32;

  #[inline(never)]
  extern "C-unwind" fn add(x: i32, y: i32) -> i32 {
    unsafe { std::ptr::read_volatile(&x as *const i32) + y }
  }

  #[inline(never)]
  extern "C-unwind" fn sub(x: i32, y: i32) -> i32 {
    unsafe { std::ptr::read_volatile(&x as *const i32) - y }
  }

  #[test]
  fn test() -> Result<()> {
    unsafe {
      let hook = GenericDetour::<FnUnwind>::new(add, sub)
        .expect("target or source is not usable for detouring");

      assert_eq!(add(10, 5), 15);
      hook.enable()?;
      assert_eq!(add(10, 5), 5);
      hook.disable()?;
      assert_eq!(add(10, 5), 15);
    }
    Ok(())
  }
}

#[cfg(all(feature = "unwind-abis", target_arch = "x86"))]
mod unwind_abi_x86 {
  use super::*;
  use retour::GenericDetour;

  macro_rules! unwind_abi_test {
    ($name:ident, $abi:literal) => {
      mod $name {
        use super::*;

        type FnAbi = extern $abi fn(i32, i32) -> i32;

        #[inline(never)]
        extern $abi fn add(x: i32, y: i32) -> i32 {
          unsafe { std::ptr::read_volatile(&x as *const i32) + y }
        }

        #[inline(never)]
        extern $abi fn sub(x: i32, y: i32) -> i32 {
          unsafe { std::ptr::read_volatile(&x as *const i32) - y }
        }

        #[test]
        fn test() -> Result<()> {
          unsafe {
            let hook = GenericDetour::<FnAbi>::new(add, sub)
              .expect("target or source is not usable for detouring");
            assert_eq!(add(10, 5), 15);
            hook.enable()?;
            assert_eq!(add(10, 5), 5);
            hook.disable()?;
            assert_eq!(add(10, 5), 15);
          }
          Ok(())
        }
      }
    };
  }

  unwind_abi_test!(cdecl_unwind, "cdecl-unwind");
  unwind_abi_test!(stdcall_unwind, "stdcall-unwind");
  unwind_abi_test!(fastcall_unwind, "fastcall-unwind");
  #[cfg(feature = "thiscall-abi")]
  unwind_abi_test!(thiscall_unwind, "thiscall-unwind");
}
