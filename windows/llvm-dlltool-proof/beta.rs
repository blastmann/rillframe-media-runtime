#![no_std]
#[link(name = "fixture.dll", kind = "raw-dylib", modifiers = "+verbatim")]
extern "C" { #[link_name = "fixture_beta"] fn renamed_beta() -> i32; }
pub fn beta() -> i32 { unsafe { renamed_beta() } }
