use super::Thunkable;
use crate::error::Result;

/// A closure that generates a thunk.
pub struct FixedThunk<const N: usize>(Box<dyn Fn(usize) -> Result<[u8; N]>>);

impl<const N: usize> FixedThunk<N> {
  /// Constructs a new thunk with a specific closure.
  pub fn new<T: Fn(usize) -> Result<[u8; N]> + 'static>(callback: T) -> Self {
    FixedThunk(Box::new(callback))
  }
}

/// Thunks implement the thunkable interface.
impl<const N: usize> Thunkable for FixedThunk<N> {
  fn generate(&self, address: usize) -> Result<Vec<u8>> {
    Ok(self.0(address)?.to_vec())
  }

  fn len(&self) -> usize {
    N
  }
}

/// A closure that generates an unsafe thunk.
pub struct UnsafeThunk {
  callback: Box<dyn Fn(usize) -> Result<Vec<u8>>>,
  size: usize,
}

/// An unsafe thunk, because it cannot be asserted at compile time, that the
/// generated data is the same size as `len()`.
impl UnsafeThunk {
  /// Constructs a new dynamic thunk with a closure.
  pub unsafe fn new<T: Fn(usize) -> Result<Vec<u8>> + 'static>(callback: T, size: usize) -> Self {
    UnsafeThunk {
      callback: Box::new(callback),
      size,
    }
  }
}

impl Thunkable for UnsafeThunk {
  /// Generates a dynamic thunk, assumed to be PIC.
  fn generate(&self, address: usize) -> Result<Vec<u8>> {
    (self.callback)(address)
  }

  /// Returns the size of the generated thunk.
  fn len(&self) -> usize {
    self.size
  }
}
