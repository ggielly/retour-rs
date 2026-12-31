use crate::arch::Detour;
use crate::error::Result;

/// A raw detour.
///
/// # Example
///
/// ```rust
/// # use retour::Result;
/// use retour::RawDetour;
/// use std::mem;
///
/// fn add5(val: i32) -> i32 {
///   val + 5
/// }
///
/// fn add10(val: i32) -> i32 {
///   val + 10
/// }
///
/// # fn main() -> Result<()> {
/// let mut hook = unsafe { RawDetour::new(add5 as *const (), add10 as *const ())? };
///
/// assert_eq!(add5(5), 10);
/// assert_eq!(hook.is_enabled(), false);
///
/// unsafe { hook.enable()? };
/// assert!(hook.is_enabled());
///
/// let original: fn(i32) -> i32 = unsafe { mem::transmute(hook.trampoline()) };
///
/// assert_eq!(add5(5), 15);
/// assert_eq!(original(5), 10);
///
/// unsafe { hook.disable()? };
/// assert_eq!(add5(5), 10);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct RawDetour(Box<Detour>);

// TODO: stop all threads in target during patch?
impl RawDetour {
  /// Constructs a new inline detour patcher.
  ///
  /// The hook is disabled by default. Even when this function is succesful,
  /// there is no guaranteee that the detour function will actually get called
  /// when the target function gets called. An invocation of the target
  /// function might for example get inlined in which case it is impossible to
  /// hook at runtime.
  ///
  /// # Safety
  ///
  /// `target` and `detour` must be valid function pointers with compatible
  /// ABIs, and patching the target function's prolog must not violate any
  /// memory protection constraints. The target and detour code must remain
  /// mapped while any call may execute through the detour or its trampoline.
  /// Dropping the detour disables it and frees the trampoline, so no call may
  /// still be executing at that point; use [`RawDetour::leak`] to leave it
  /// installed instead.
  pub unsafe fn new(target: *const (), detour: *const ()) -> Result<Self> {
    Self::new_with_id(0, target, detour)
  }

  /// Creates a detour tagged with an identifier, used by the group helpers.
  ///
  /// # Safety
  ///
  /// Same requirements as [`RawDetour::new`].
  pub unsafe fn new_with_id(hook_id: usize, target: *const (), detour: *const ()) -> Result<Self> {
    Detour::new_with_id(hook_id, target, detour).map(|detour| {
      let detour = Box::new(detour);
      crate::hooks::register(&*detour as *const Detour as usize);
      RawDetour(detour)
    })
  }

  /// Returns the identifier this detour was created with.
  pub fn hook_id(&self) -> usize {
    self.0.hook_id()
  }

  /// Resolves an exported function by module and symbol name and hooks it.
  ///
  /// # Safety
  ///
  /// Same requirements as [`RawDetour::new`]: `detour` must have a signature
  /// compatible with the resolved function.
  pub unsafe fn new_api(module: &str, symbol: &str, detour: *const ()) -> Result<Self> {
    let target = crate::resolve_symbol(module, symbol)?;
    Self::new(target, detour)
  }

  /// Leaks the detour without disabling it or freeing its trampoline.
  ///
  /// The target stays redirected (if it was enabled) and the trampoline stays
  /// callable for the rest of the process lifetime. Use this instead of
  /// dropping the handle when calls may still be executing through it.
  pub fn leak(self) {
    self.0.leak()
  }

  /// Enables the detour.
  ///
  /// # Safety
  ///
  /// The caller must ensure no thread is concurrently executing the
  /// instructions that are about to be patched.
  ///
  /// This acquires a global internal lock while changing page protections. If a
  /// hooked memory-protection API calls back into retour and tries to acquire
  /// the same lock, the calling thread will deadlock.
  pub unsafe fn enable(&self) -> Result<()> {
    self.0.enable()
  }

  /// Disables the detour.
  ///
  /// # Safety
  ///
  /// The caller must ensure no thread is concurrently executing the
  /// instructions that are about to be restored.
  ///
  /// This acquires a global internal lock while changing page protections. If a
  /// hooked memory-protection API calls back into retour and tries to acquire
  /// the same lock, the calling thread will deadlock.
  pub unsafe fn disable(&self) -> Result<()> {
    self.0.disable()
  }

  /// Returns whether the detour is enabled or not.
  pub fn is_enabled(&self) -> bool {
    self.0.is_enabled()
  }

  /// Returns the resolved target address (after following entry jumps).
  pub fn target(&self) -> *const () {
    self.0.target()
  }

  /// Returns a reference to the generated trampoline.
  pub fn trampoline(&self) -> &() {
    self.0.trampoline()
  }

  pub(crate) fn inner(&self) -> &Detour {
    &self.0
  }
}
