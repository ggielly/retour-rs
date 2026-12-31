<div align="center">

# `retour-ng` (a `retour` Fork)

[![Crates.io][crates-badge]][crates-url]
[![docs.rs][docs-badge]][docs-url]
[![Lcense][license-badge]][license-url]
[![Cargo Check/Tests][actions-badge]][actions-url]
</div>

[crates-badge]: https://img.shields.io/crates/v/retour-ng.svg
[crates-url]: https://crates.io/crates/retour-ng

[docs-badge]: https://docs.rs/retour-ng/badge.svg
[docs-url]: https://docs.rs/retour-ng

[license-badge]: https://img.shields.io/crates/l/retour-ng
[license-url]: ./LICENSE

[actions-badge]: https://github.com/ggielly/retour-rs/actions/workflows/ci.yml/badge.svg
[actions-url]: https://github.com/ggielly/retour-rs/actions/workflows/ci.yml

(Maintained fork of [retour-rs](https://github.com/Hpmason/retour-rs) / original
[detour-rs](https://github.com/darfink/detour-rs))

This is a cross-platform detour library developed in Rust. Beyond the basic
functionality, this library handles branch redirects, RIP-relative
instructions, hot-patching, NOP-padded functions, and allows the original
function to be called using a trampoline whilst hooked.

This is one of few **cross-platform** detour libraries that exists. It suspends
other threads and [relocates instruction pointers](#appendix) while patching,
so hooks can be enabled safely while other threads are running. Batching hooks
all-or-nothing is available through the `Transaction` API.

**NOTE**: All features work on stable Rust. The `c-variadic` feature for hooking C variadic functions (e.g. `printf`) requires Rust 1.99 or newer.

## Platforms

This library provides CI for these targets:

- Linux
  * `i686-unknown-linux-gnu`
  * `x86_64-unknown-linux-gnu`
- Windows
  * `i686-pc-windows-gnu`
  * `i686-pc-windows-msvc`
  * `x86_64-pc-windows-gnu`
  * `x86_64-pc-windows-msvc`

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
retour-ng = { version = "0.4.0-beta.1", features = ["static-detour"] }
```

The library target is still named `retour`, so existing `use retour::…` code
continues to work unchanged.

## Supported Versions
This crate, with default features, will support the MSRV in `Cargo.toml`
(currently 1.98.1). Certain features may require newer versions of the compiler,
which will be documented here and in the docs.

Feature versions:
- `c-variadic`: Rust 1.99 or newer

## Example

- A static detour (one of *three* different detours):

```rust
use std::error::Error;
use retour::static_detour;

static_detour! {
  static Test: /* extern "X" */ fn(i32) -> i32;
}

fn add5(val: i32) -> i32 {
  val + 5
}

fn add10(val: i32) -> i32 {
  val + 10
}

fn main() -> Result<(), Box<dyn Error>> {
  // Reroute the 'add5' function to 'add10' (can also be a closure)
  unsafe { Test.initialize(add5, add10)? };

  assert_eq!(add5(1), 6);
  assert_eq!(Test.call(1), 6);

  // Hooks must be enabled to take effect
  unsafe { Test.enable()? };

  // The original function is detoured to 'add10'
  assert_eq!(add5(1), 11);

  // The original function can still be invoked using 'call'
  assert_eq!(Test.call(1), 6);

  // It is also possible to change the detour whilst hooked
  Test.set_detour(|val| val - 5);
  assert_eq!(add5(5), 0);

  unsafe { Test.disable()? };

  assert_eq!(add5(1), 6);
  Ok(())
}
```

- A Windows API hooking example is available [here](./examples/messageboxw_detour.rs); build it by running:
```
$ cargo build --features="static-detour" --example messageboxw_detour
```

- A simpler example using GenericDetour can be found [here](./examples/kernel32_detour.rs); build it by running:
```
$ cargo build --example kernel32_detour
```

## Mentions

This is fork of the original [detour-rs][detour-rs] creator 
[darfink][detour-rs-author] that put *so much* work into the original crate.

Part of the library's external user interface was inspired by
[minhook-rs][minhook], created by [Jascha-N][minhook-author], and it contains
derivative code of his work.

## Injection Methods
This crate provides the ability to hook functions in other applications, but does not provide the utilities necessary for injecting/attaching to another process. If you're looking for ways to inject your hooking library here are some approaches you can look into:

- dll injection libraries such as [dll-syringe](https://crates.io/crates/dll-syringe)
- LD_PRELOAD on *nix platforms
- Various debuggers, including x64dbg and Cheat Engine

## Appendix

- *EIP relocation*

  *Enabling or disabling a detour suspends the other threads of the process and
  relocates any instruction pointer that falls inside the overwritten prologue
  to the corresponding instruction in the trampoline (an instruction pointer at
  the patch start resumes into the new jump). This is implemented on Windows,
  Linux (x86/x86-64) and macOS x86-64. An instruction pointer in the middle of
  a replaced instruction, or a prologue containing a call whose return address
  falls inside the patched bytes, is reported as `UnsupportedInstruction`
  without modifying the target. Saved contexts other than the suspended
  thread's active instruction pointer, and internal jumps back into the
  overwritten prologue, remain unsupported. On Linux a thread blocking the
  realtime signal used for suspension fails the operation with
  `ThreadOperationFailed` after a timeout. Batch changes are all-or-nothing
  with `Transaction::new().enable(..).commit()` and `enable_all`/`disable_all`.*

- *NOP-padding*
  ```c
  int function() { return 0; }
  // xor eax, eax
  // ret
  // nop
  // nop
  // ...
  ```
  *Functions such as this one, lacking a hot-patching area, and too small to
  be hooked with a 5-byte `jmp`, are supported thanks to the detection of
  code padding (`NOP/INT3` instructions). Therefore the required amount of
  trailing `NOP` instructions will be replaced, to make room for the detour.*

<!-- Links -->
[minhook-author]: https://github.com/Jascha-N
[minhook]: https://github.com/Jascha-N/minhook-rs/
[detour-rs]: https://github.com/darfink/detour-rs
[detour-rs-author]: https://github.com/darfink
