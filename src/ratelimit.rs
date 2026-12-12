//! Tiny fixed-window rate limiter (single user, so global windows are enough).

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Window {
    inner: Mutex<(Instant, u32)>,
    period: Duration,
    max: u32,
}

impl Window {
    pub fn new(max: u32, period: Duration) -> Self {
        Self {
            inner: Mutex::new((Instant::now(), 0)),
            period,
            max,
        }
    }

    /// Count one event; false if the limit for the current window is exceeded.
    pub fn hit(&self) -> bool {
        let mut g = crate::util::lock(&self.inner);
        if g.0.elapsed() >= self.period {
            *g = (Instant::now(), 0);
        }
        if g.1 >= self.max {
            return false;
        }
        g.1 += 1;
        true
    }

    /// True if the window is currently exhausted (without counting).
    pub fn exhausted(&self) -> bool {
        let mut g = crate::util::lock(&self.inner);
        if g.0.elapsed() >= self.period {
            *g = (Instant::now(), 0);
        }
        g.1 >= self.max
    }

    pub fn seconds_left(&self) -> u64 {
        let g = crate::util::lock(&self.inner);
        self.period.saturating_sub(g.0.elapsed()).as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits() {
        let w = Window::new(2, Duration::from_secs(60));
        assert!(w.hit());
        assert!(w.hit());
        assert!(!w.hit());
        assert!(w.exhausted());
    }
}
