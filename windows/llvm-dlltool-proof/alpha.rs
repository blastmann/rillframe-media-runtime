#![no_std]
#[link(name = "fixture.dll", kind = "raw-dylib", modifiers = "+verbatim")]
extern "C" { fn fixture_alpha() -> i32; }
pub fn alpha() -> i32 { unsafe { fixture_alpha() } }
