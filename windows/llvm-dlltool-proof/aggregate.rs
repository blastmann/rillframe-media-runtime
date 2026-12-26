#![no_std]
extern crate probe_alpha;
extern crate probe_beta;
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn rust_alpha() -> i32 { probe_alpha::alpha() }
#[no_mangle]
pub extern "C" fn rust_beta() -> i32 { probe_beta::beta() }
