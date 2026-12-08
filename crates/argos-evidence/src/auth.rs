use crate::error::ApiError;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize)]
pub struct ProofClaims {
    pub session_id: Uuid,
    pub participation_id: Uuid,
    pub connection_id: Uuid,
    pub jti: Uuid,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}
#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    crv: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Default)]
struct Cache {
    keys: HashMap<String, DecodingKey>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

pub struct Verifier {
    client: reqwest::Client,
    url: reqwest::Url,
    cache: Mutex<Cache>,
}

impl Verifier {
    pub fn new(client: reqwest::Client, url: reqwest::Url) -> Self {
        Self {
            client,
            url,
            cache: Mutex::new(Cache::default()),
        }
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, ApiError> {
        let mut cache = self.cache.lock().await;
        let fresh = cache
            .fetched
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60));
        if fresh && let Some(key) = cache.keys.get(kid) {
            return Ok(key.clone());
        }
        // Um kid aleatório não provoca uma busca ilimitada ao backend.
        if cache
            .attempted
            .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
        {
            return Err(if fresh {
                ApiError::unauthorized()
            } else {
                ApiError::unavailable()
            });
        }
        cache.attempted = Some(Instant::now());
        let response = self
            .client
            .get(self.url.clone())
            .send()
            .await
            .map_err(|_| ApiError::unavailable())?;
        if !response.status().is_success()
            || response.content_length().is_some_and(|size| size > 65_536)
        {
            return Err(ApiError::unavailable());
        }
        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ApiError::unavailable())?
        {
            if body.len() + chunk.len() > 65_536 {
                return Err(ApiError::unavailable());
            }
            body.extend_from_slice(&chunk);
        }
        let jwks: Jwks = serde_json::from_slice(&body).map_err(|_| ApiError::unavailable())?;
        let mut keys = HashMap::new();
        for jwk in jwks.keys {
            if jwk.kty != "EC"
                || jwk.crv.as_deref() != Some("P-256")
                || jwk.alg.as_deref() != Some("ES256")
                || jwk.key_use.as_deref() != Some("sig")
            {
                continue;
            }
            let key = DecodingKey::from_ec_components(
                jwk.x.as_deref().ok_or_else(ApiError::unavailable)?,
                jwk.y.as_deref().ok_or_else(ApiError::unavailable)?,
            )
            .map_err(|_| ApiError::unavailable())?;
            if keys.insert(jwk.kid, key).is_some() {
                return Err(ApiError::unavailable());
            }
        }
        cache.keys = keys;
        cache.fetched = Some(Instant::now());
        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or_else(ApiError::unauthorized)
    }

    pub async fn verify(&self, token: &str) -> Result<ProofClaims, ApiError> {
        if token.len() > 8192 {
            return Err(ApiError::unauthorized());
        }
        let header = decode_header(token).map_err(|_| ApiError::unauthorized())?;
        if header.alg != Algorithm::ES256
            || header.typ.as_deref() != Some("JWT")
            || !header.crit.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(ApiError::unauthorized());
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or_else(ApiError::unauthorized)?;
        let key = self.key(&kid).await?;
        validate(token, &key)
    }

    pub async fn healthy(&self) -> bool {
        let cache = self.cache.lock().await;
        if cache
            .fetched
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
            && !cache.keys.is_empty()
        {
            return true;
        }
        drop(cache);
        // A busca de saúde também popula o cache. Um kid ausente resulta em 401, não em falha de conexão.
        let _ = self.key("__health_probe__").await;
        let cache = self.cache.lock().await;
        cache
            .fetched
            .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
            && !cache.keys.is_empty()
    }
}

fn validate(token: &str, key: &DecodingKey) -> Result<ProofClaims, ApiError> {
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_required_spec_claims(&["iss", "aud", "exp"]);
    validation.set_issuer(&["argos-api"]);
    validation.set_audience(&["argos-evidence"]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    let claims = decode::<ProofClaims>(token, key, &validation)
        .map_err(|_| ApiError::unauthorized())?
        .claims;
    let now = u64::try_from(chrono::Utc::now().timestamp()).map_err(|_| ApiError::unavailable())?;
    if claims.exp <= now
        || claims.iat > now.saturating_add(5)
        || claims.iat >= claims.exp
        || claims.session_id.is_nil()
        || claims.participation_id.is_nil()
        || claims.connection_id.is_nil()
        || claims.jti.is_nil()
    {
        return Err(ApiError::unauthorized());
    }
    Ok(claims)
}
