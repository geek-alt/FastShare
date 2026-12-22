//! JNI entry point for the process-local Direct file command bridge.
//!
//! Java declaration:
//! ```java
//! public static native String directCommand(String command);
//! ```
//! The shared Rust state machine lives in `ftx_bench::direct_native`. Every
//! returned string is a single ASCII line without a trailing newline; panics
//! and raw errors never cross the JNI boundary.

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub use ftx_bench::direct_native::command;

fn respond(env: &mut JNIEnv, text: &str) -> jstring {
    match env.new_string(text) {
        Ok(value) => value.into_raw(),
        Err(_) => {
            let _ = env.exception_clear();
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_directCommand(
    mut env: JNIEnv,
    _class: JClass,
    line: JString,
) -> jstring {
    let input = catch_unwind(AssertUnwindSafe(|| {
        env.get_string(&line)
            .map(String::from)
            .map_err(|_| {
                let _ = env.exception_clear();
            })
            .ok()
    }));
    let line = match input {
        Ok(Some(line)) => line,
        Ok(None) => return respond(&mut env, "error invalid"),
        Err(_) => {
            let _ = env.exception_clear();
            return respond(&mut env, "error panic");
        }
    };
    let reply = catch_unwind(AssertUnwindSafe(|| command(&line)))
        .unwrap_or_else(|_| "error panic".to_owned());
    match catch_unwind(AssertUnwindSafe(|| env.new_string(&reply))) {
        Ok(Ok(value)) => value.into_raw(),
        _ => {
            let _ = env.exception_clear();
            std::ptr::null_mut()
        }
    }
}
