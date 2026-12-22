//! Native C ABI export for the process-local Direct file command bridge.
//!
//! The actual state machine lives in `ftx_bench::direct_native`. This module
//! is compiled into the `ftx-cli` cdylib so Windows callers can invoke the
//! same strictly bounded command function without any CLI, stdin/stdout or
//! environment input. The caller owns input and output buffers and must
//! provide valid pointers for the stated lengths; output is never partially
//! written and is not NUL-terminated. The return value is the exact number of
//! reply bytes written, or 0 for invalid pointers/UTF-8 or insufficient space.

pub use ftx_bench::direct_native::command;

/// Execute one bounded raw UTF-8 command line.
///
/// Returns the reply length in bytes (always one ASCII line without newline)
/// or 0 on null pointers, invalid UTF-8, oversized length, or when `cap` is
/// smaller than the complete reply. No panic crosses the FFI boundary.
///
/// # Safety
/// `input` must be readable for `len` bytes and `output` writable for `cap`
/// bytes; neither region may be modified by another thread during the call.
#[no_mangle]
pub unsafe extern "C" fn fastshare_direct_command(
    input: *const u8,
    len: usize,
    output: *mut u8,
    cap: usize,
) -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if input.is_null() || output.is_null() || len > isize::MAX as usize {
            return 0;
        }
        // SAFETY: checked non-null and bounded by isize::MAX; caller guarantees
        // the input allocation covers len bytes for this synchronous call.
        let bytes = unsafe { std::slice::from_raw_parts(input, len) };
        let Ok(line) = std::str::from_utf8(bytes) else {
            return 0;
        };
        let reply = command(line);
        let needed = reply.len();
        if needed == 0 || cap < needed {
            return 0;
        }
        // SAFETY: output is non-null, cap >= needed, and reply is a separate
        // allocation, so source and destination cannot overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(reply.as_ptr(), output, needed);
        }
        needed
    }))
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_is_bounded_exact_and_never_partial() {
        let input = b"bogus";
        let expected = command("bogus");
        let mut out = vec![0xccu8; 64];
        let len = unsafe {
            fastshare_direct_command(
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                expected.len() - 1,
            )
        };
        assert_eq!(len, 0);
        assert!(out.iter().all(|byte| *byte == 0xcc));

        let len = unsafe {
            fastshare_direct_command(
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                expected.len(),
            )
        };
        assert_eq!(len, expected.len());
        assert_eq!(&out[..len], expected.as_bytes());
        assert_eq!(out[len], 0xcc);

        assert_eq!(
            unsafe { fastshare_direct_command(std::ptr::null(), 0, out.as_mut_ptr(), out.len()) },
            0
        );
        assert_eq!(
            unsafe {
                fastshare_direct_command(input.as_ptr(), input.len(), std::ptr::null_mut(), 64)
            },
            0
        );
        let invalid = [0xffu8, 0xfe];
        assert_eq!(
            unsafe {
                fastshare_direct_command(
                    invalid.as_ptr(),
                    invalid.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            },
            0
        );
        // An empty, valid UTF-8 line still gets the bounded protocol error.
        let empty = b"";
        let err = command("");
        assert_eq!(
            unsafe { fastshare_direct_command(empty.as_ptr(), 0, out.as_mut_ptr(), out.len()) },
            err.len()
        );
        assert_eq!(&out[..err.len()], err.as_bytes());
    }
}
