use crate::error::ApiError;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<Uuid, (Instant, u32)>>,
}

impl RateLimiter {
    pub async fn check(&self, connection: Uuid) -> Result<(), ApiError> {
        self.at(connection, Instant::now()).await
    }

    async fn at(&self, connection: Uuid, now: Instant) -> Result<(), ApiError> {
        let mut windows = self.windows.lock().await;
        let window = Duration::from_secs(60);
        if windows.len() >= 10_000 {
            windows.retain(|_, (started, _)| now.duration_since(*started) < window);
            if !windows.contains_key(&connection) && windows.len() >= 10_000 {
                return Err(ApiError::unavailable());
            }
        }
        let (started, count) = windows.entry(connection).or_insert((now, 0));
        let elapsed = now.duration_since(*started);
        if elapsed >= window {
            *started = now;
            *count = 0;
        }
        if *count >= 30 {
            return Err(ApiError {
                status: axum::http::StatusCode::TOO_MANY_REQUESTS,
                code: "upload_rate_limit",
                retry_after: Some(60_u64.saturating_sub(elapsed.as_secs()).max(1)),
            });
        }
        *count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn counts_by_connection_and_releases_next_window() {
        let limiter = RateLimiter::default();
        let id = Uuid::new_v4();
        let now = Instant::now();
        for _ in 0..30 {
            limiter.at(id, now).await.unwrap();
        }
        let error = limiter
            .at(id, now + Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(error.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(error.retry_after, Some(50));
        limiter.at(Uuid::new_v4(), now).await.unwrap();
        limiter.at(id, now + Duration::from_secs(60)).await.unwrap();
    }
}
