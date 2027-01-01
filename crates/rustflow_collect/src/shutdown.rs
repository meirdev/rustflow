use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// Ends every input on its next read, so that what was read before is still
/// written: requested on Ctrl-C or SIGTERM, or when a thread the collector
/// needs is gone.
#[derive(Clone, Default)]
pub struct Shutdown(pub Arc<AtomicBool>);

impl Shutdown {
    pub fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Requests shutdown if its thread panics, so that the process ends with an
/// error rather than run on without one of its inputs.
pub struct StopOnPanic(pub Shutdown);

impl Drop for StopOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.request();
        }
    }
}
