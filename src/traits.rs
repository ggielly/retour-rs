//! Traits describing detours and applicable functions.
//!
//! Several of the traits in this module are automatically implemented and
//! should generally not be implemented by users of this library.

/// Trait representing a function that can be used as a target or detour for
/// detouring.
///
/// # Safety
///
/// Implementors must ensure `from_ptr` and `to_ptr` round-trip valid function
/// pointers, and that `Arguments` and `Output` match the function's actual
/// signature.
pub unsafe trait Function: Sized + Copy + Sync + 'static {
  /// The argument types as a tuple.
  type Arguments<'a>;

  /// The return type.
  type Output;

  /// Constructs a `Function` from an untyped pointer.
  ///
  /// # Safety
  ///
  /// `ptr` must be a valid function pointer matching `Arguments` and `Output`.
  unsafe fn from_ptr(ptr: *const ()) -> Self;

  /// Returns an untyped pointer for this function.
  fn to_ptr(&self) -> *const ();
}

/// Trait indicating that `Self` can be detoured by the given function `D`.
///
/// # Safety
///
/// Implementors must ensure a function of type `D` has an ABI compatible with
/// `Self`, so it can safely replace it.
pub unsafe trait HookableWith<D: Function>: Function {}

unsafe impl<T: Function> HookableWith<T> for T {}

include!(concat!(env!("OUT_DIR"), "/impl_hookable.rs"));
