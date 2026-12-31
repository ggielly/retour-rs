use std::{env, fs, path::Path};

use quote::{format_ident, quote, ToTokens};

fn main() {
  for var in [
    "CARGO_FEATURE_28_ARGS",
    "CARGO_FEATURE_42_ARGS",
    "CARGO_FEATURE_STATIC_DETOUR",
    "CARGO_FEATURE_THISCALL_ABI",
    "CARGO_FEATURE_UNWIND_ABIS",
    "CARGO_FEATURE_C_VARIADIC",
    "CARGO_CFG_TARGET_ARCH",
  ] {
    println!("cargo:rerun-if-env-changed={var}");
  }
  println!("cargo:rerun-if-changed=build.rs");

  impl_hookable();
}

fn env_flag(name: &str) -> bool {
  env::var_os(name).is_some()
}

fn impl_hookable() {
  let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
  let max_args = if env_flag("CARGO_FEATURE_42_ARGS") {
    42
  } else if env_flag("CARGO_FEATURE_28_ARGS") {
    28
  } else {
    14
  };
  let static_detour = env_flag("CARGO_FEATURE_STATIC_DETOUR");
  let thiscall = env_flag("CARGO_FEATURE_THISCALL_ABI");
  let unwind = env_flag("CARGO_FEATURE_UNWIND_ABIS");
  let variadic = env_flag("CARGO_FEATURE_C_VARIADIC");

  let mut abis: Vec<&str> = vec!["C", "Rust", "system"];
  let is_x86 = target_arch == "x86";
  let is_x86_64 = target_arch == "x86_64";

  if is_x86 {
    abis.extend(["cdecl", "fastcall", "stdcall"]);
  }
  if thiscall && is_x86 {
    abis.push("thiscall");
  }
  if is_x86_64 {
    abis.extend(["win64", "sysv64"]);
  }
  if unwind {
    abis.extend(["C-unwind", "system-unwind"]);
    if is_x86 {
      abis.extend(["cdecl-unwind", "fastcall-unwind", "stdcall-unwind"]);
    }
    if thiscall && is_x86 {
      abis.push("thiscall-unwind");
    }
    if is_x86_64 {
      abis.extend(["win64-unwind", "sysv64-unwind"]);
    }
  }

  let (args, names) = (0..max_args)
    .map(|i| {
      (
        format_ident!("Arg{i}").into_token_stream(),
        format_ident!("arg{i}").into_token_stream(),
      )
    })
    .collect::<(Vec<_>, Vec<_>)>();

  let mut tokens = Vec::new();

  // Iterates over arities: <empty>, A, AB, ABC, ABCD, ...
  for i in 0..=max_args {
    let args = &args[..i];
    let names = &names[..i];
    let impl_generic = quote! { impl<Ret: 'static, #(#args: 'static),*> };

    for abi in abis.iter().copied() {
      for safe in [false, true] {
        let safety = if safe {
          quote! {}
        } else {
          quote! { unsafe }
        };

        for is_variadic in [false, true] {
          if is_variadic && (!variadic || abi != "C" || safe) {
            continue;
          }

          let (vlist_arg, vlist_syntax) = if is_variadic {
            (quote! { std::ffi::VaList<'a>, }, quote! { ... })
          } else {
            (quote! {}, quote! {})
          };

          let fn_type = quote! { #safety extern #abi fn(#(#args,)* #vlist_syntax) -> Ret };

          let closure_args = if is_variadic {
            if args.is_empty() {
              quote! { std::ffi::VaList<'a> }
            } else {
              quote! { #(#args),*, std::ffi::VaList<'a> }
            }
          } else {
            quote! { #(#args),* }
          };
          let closure_type = if is_variadic {
            quote! { dyn for<'a> Fn(#closure_args) -> Ret + Send + Sync + 'static }
          } else {
            quote! { dyn Fn(#closure_args) -> Ret + Send + Sync + 'static }
          };
          let closure_bound = if is_variadic {
            quote! { for<'a> Fn(#closure_args) -> Ret + Send + Sync + 'static }
          } else {
            quote! { Fn(#closure_args) -> Ret + Send + Sync + 'static }
          };

          // Function trait implementation
          tokens.push(quote! {
            unsafe #impl_generic Function for #fn_type {
              type Arguments<'a> = (#(#args,)* #vlist_arg);
              type Closure = #closure_type;
              type Output = Ret;

              unsafe fn from_ptr(ptr: *const ()) -> Self {
                ::std::mem::transmute(ptr)
              }

              fn to_ptr(&self) -> *const () {
                *self as *const ()
              }
            }
          });

          // Closure erasure for StaticDetour
          tokens.push(quote! {
            impl<Ret: 'static, #(#args: 'static,)* D> IntoClosure<#fn_type> for D
            where
              D: #closure_bound,
            {
              fn into_closure(self) -> Box<<#fn_type as Function>::Closure> {
                Box::new(self)
              }
            }
          });

          // GenericDetour call / call_fn implementation
          if is_variadic {
            tokens.push(quote! {
              #impl_generic GenericDetour<#fn_type> {
                #[doc(hidden)]
                pub fn call_fn(&self) -> #fn_type {
                  unsafe {
                    ::std::mem::transmute::<&(), #fn_type>(self.trampoline())
                  }
                }
              }
            });
          } else {
            tokens.push(quote! {
              #impl_generic GenericDetour<#fn_type> {
                #[doc(hidden)]
                pub #safety fn call(&self, #(#names: #args,)*) -> Ret {
                  unsafe {
                    let original: #fn_type = ::std::mem::transmute(self.trampoline());
                    original(#(#names,)*)
                  }
                }
              }
            });
          }

          // StaticDetour call / call_fn implementation
          if static_detour {
            if is_variadic {
              tokens.push(quote! {
                #impl_generic StaticDetour<#fn_type> {
                  #[doc(hidden)]
                  pub fn call_fn(&self) -> #fn_type {
                    unsafe {
                      ::std::mem::transmute::<&(), #fn_type>(
                        self.trampoline().expect("calling detour trampoline"),
                      )
                    }
                  }
                }
              });
            } else {
              tokens.push(quote! {
                #impl_generic StaticDetour<#fn_type> {
                  #[doc(hidden)]
                  pub #safety fn call(&self, #(#names: #args,)*) -> Ret {
                    unsafe {
                      let original: #fn_type = ::std::mem::transmute(
                        self.trampoline().expect("calling detour trampoline"),
                      );
                      original(#(#names,)*)
                    }
                  }
                }
              });
            }
          }
        }
      }
    }
  }

  let body = tokens
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\n");
  let source = format!(
    "mod impl_hookable {{\n#![allow(clippy::type_complexity, \
     clippy::too_many_arguments)]\n#![allow(clippy::incompatible_msrv)]\nuse \
     crate::*;\n{body}\n}}\n"
  );

  let out = Path::new(&env::var_os("OUT_DIR").unwrap()).join("impl_hookable.rs");
  fs::write(out, source).unwrap();
}
