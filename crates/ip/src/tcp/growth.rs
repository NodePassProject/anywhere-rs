use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
pub(crate) struct Growth {
    remaining: AtomicUsize,
    pub(crate) max_window: u32,
    pub(crate) max_send_buffer: u32,
}

impl Growth {
    pub(crate) fn new(budget: usize, max_window: u32, max_send_buffer: u32) -> Self {
        Self {
            remaining: AtomicUsize::new(budget),
            max_window,
            max_send_buffer,
        }
    }

    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        let mut remaining = self.remaining.load(Ordering::Relaxed);
        while let Some(rest) = remaining.checked_sub(bytes) {
            match self.remaining.compare_exchange_weak(
                remaining,
                rest,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => remaining = current,
            }
        }
        false
    }

    pub(crate) fn release(&self, bytes: usize) {
        self.remaining.fetch_add(bytes, Ordering::Relaxed);
    }
}
