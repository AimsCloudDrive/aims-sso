use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Bucket {
    window_start: Instant,
    count: u32,
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// 返回 true 表示允许本次请求；false 表示触发限速。
    pub fn check(&self, key: &str, limit: i64, window_secs: u64) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|error| error.into_inner());
        if map.len() > 20_000 {
            map.retain(|_, bucket| now.duration_since(bucket.window_start) < Duration::from_secs(600));
        }
        let window = Duration::from_secs(window_secs.max(1));
        let bucket = map.entry(key.to_string()).or_insert(Bucket {
            window_start: now,
            count: 0,
        });
        if now.duration_since(bucket.window_start) >= window {
            bucket.window_start = now;
            bucket.count = 0;
        }
        if bucket.count as i64 >= limit.max(1) {
            return false;
        }
        bucket.count += 1;
        true
    }
}
