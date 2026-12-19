use crate::config::{JitterMode, MAX_THROTTLE_BPS, MIN_THROTTLE_BPS};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, Duration, Instant};

static PRNG_SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

#[derive(Debug, Clone)]
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE);
        let seq = PRNG_SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        let seed = (now ^ seq).max(1);
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

impl Default for FastRng {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct TokenBucket {
    rate_bps: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(rate_bps: u64) -> Self {
        let clamped = rate_bps.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS) as f64;
        let capacity = if clamped < 4096.0 {
            clamped.max(50.0)
        } else {
            (clamped * 0.25).clamp(4096.0, 262_144.0)
        };
        Self {
            rate_bps: clamped,
            capacity,
            tokens: capacity.min(clamped),
            last_refill: Instant::now(),
        }
    }

    pub fn recommended_chunk_size(&self) -> usize {
        if self.rate_bps <= 200.0 {
            25
        } else if self.rate_bps <= 4096.0 {
            256
        } else if self.rate_bps <= 65_536.0 {
            2048
        } else if self.rate_bps <= 1_048_576.0 {
            8192
        } else {
            32_768
        }
    }

    pub fn recommended_rcvbuf(rate_bps: u64) -> i32 {
        if rate_bps <= 1024 {
            4096
        } else if rate_bps <= 65_536 {
            16_384
        } else if rate_bps <= 1_048_576 {
            65_536
        } else {
            524_288
        }
    }

    pub async fn consume(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity);

        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            return;
        }

        let deficit = needed - self.tokens;
        self.tokens = 0.0;
        let wait_secs = (deficit / self.rate_bps).min(10.0);
        if wait_secs > 0.0005 {
            sleep(Duration::from_secs_f64(wait_secs)).await;
            self.last_refill = Instant::now();
        }
    }
}

pub fn sample_jitter_ms(rng: &mut FastRng, max_jitter_ms: u32, mode: JitterMode) -> u64 {
    if max_jitter_ms == 0 {
        return 0;
    }
    let max_f = max_jitter_ms as f64;
    let ms = match mode {
        JitterMode::Uniform => rng.next_f64() * max_f,
        JitterMode::Gaussian => {
            let u = (rng.next_f64() + rng.next_f64() + rng.next_f64()) / 3.0;
            u * max_f
        }
        JitterMode::Burst => {
            if rng.next_f64() < 0.20 {
                (0.75 + 0.25 * rng.next_f64()) * max_f
            } else {
                0.15 * rng.next_f64() * max_f
            }
        }
    };
    ms.round().clamp(0.0, 2000.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_throttles_low_rate() {
        let mut tb = TokenBucket::new(500);
        tb.consume(500).await;
        let start = Instant::now();
        tb.consume(50).await;
        assert!(start.elapsed() >= Duration::from_millis(70));
    }
}
