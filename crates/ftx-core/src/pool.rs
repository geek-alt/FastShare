//! Small bounded buffer pool for chunk payload buffers.
//!
//! The pool never hands out more than its configured number of recycled
//! buffers; callers that hold more simply drop the excess after use. Buffers
//! are cleared on release so payload bytes do not leak between chunks.

use std::sync::Mutex;

/// A bounded pool of reusable byte buffers.
#[derive(Debug)]
pub struct BufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
    chunk_size: usize,
    max_buffers: usize,
}

impl BufferPool {
    /// Create a pool that keeps at most `max_buffers` buffers of `chunk_size` capacity.
    pub fn new(max_buffers: usize, chunk_size: usize) -> Self {
        Self {
            buffers: Mutex::new(Vec::new()),
            chunk_size,
            max_buffers,
        }
    }

    /// Take a cleared buffer with at least `chunk_size` capacity.
    pub fn acquire(&self) -> Vec<u8> {
        let mut buffers = self.lock();
        if let Some(mut buffer) = buffers.pop() {
            buffer.clear();
            if buffer.capacity() < self.chunk_size {
                buffer.reserve(self.chunk_size - buffer.capacity());
            }
            buffer
        } else {
            Vec::with_capacity(self.chunk_size)
        }
    }

    /// Return a buffer to the pool. Excess or oversized buffers are dropped.
    pub fn release(&self, mut buffer: Vec<u8>) {
        if buffer.capacity() > self.chunk_size.saturating_mul(2) {
            return;
        }
        buffer.clear();
        let mut buffers = self.lock();
        if buffers.len() < self.max_buffers {
            buffers.push(buffer);
        }
    }

    /// Number of buffers currently retained for reuse.
    pub fn available(&self) -> usize {
        self.lock().len()
    }

    /// Maximum number of buffers retained for reuse.
    pub fn max_buffers(&self) -> usize {
        self.max_buffers
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
        match self.buffers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_buffers_and_bounds_the_pool() {
        let pool = BufferPool::new(2, 1024);
        let first = pool.acquire();
        assert!(first.capacity() >= 1024);
        assert_eq!(pool.available(), 0);
        pool.release(first);
        assert_eq!(pool.available(), 1);
        let second = pool.acquire();
        pool.release(second);
        pool.release(pool.acquire());
        pool.release(pool.acquire());
        pool.release(Vec::with_capacity(2048));
        pool.release(Vec::with_capacity(4096));
        assert_eq!(pool.available(), 2);
        assert!(pool.available() <= pool.max_buffers());
    }

    #[test]
    fn released_buffers_are_cleared() {
        let pool = BufferPool::new(1, 64);
        let mut buffer = pool.acquire();
        buffer.extend_from_slice(b"secret payload");
        pool.release(buffer);
        let reused = pool.acquire();
        assert!(reused.is_empty());
    }
}
