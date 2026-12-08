mod auth;
mod config;
mod error;
mod journal;
mod limits;
mod publisher;
mod storage;

use crate::{
    auth::{ProofClaims, Verifier},
    config::{Config, MAX_IMAGE_BYTES, MAX_IN_FLIGHT},
    error::{ApiError, ErrorCode},
    journal::{COLLISION, CONFIRMED, Journal, READY, STORED, UNCERTAIN, WRITING},
    limits::RateLimiter,
    publisher::Publisher,
    storage::{PutError, Storage},
};
use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

/// Espera máxima por uma vaga de processamento antes de responder 503.
const PERMIT_WAIT: Duration = Duration::from_secs(2);
/// Rótulos de `/metrics`, na ordem das constantes de estado do registro.
const RECEIPT_STATES: [&str; 6] = [
    "ready",
    "writing",
    "stored",
    "confirmed",
    "uncertain",
    "collision",
];

#[derive(Default)]
struct Metrics {
    requests: [AtomicU64; 6],
    duration_micros: AtomicU64,
    recovered: AtomicU64,
}

struct App {
    verifier: Verifier,
    storage: Storage,
    publisher: Publisher,
    journal: Journal,
    limiter: RateLimiter,
    in_flight: Arc<Semaphore>,
    locks: [Mutex<()>; 64],
    metrics: Metrics,
}

impl App {
    fn lock(&self, id: Uuid) -> &Mutex<()> {
        &self.locks[usize::from(id.as_bytes()[0]) % self.locks.len()]
    }

    async fn receive(
        &self,
        claims: ProofClaims,
        id: Uuid,
        hash: String,
        body: Bytes,
    ) -> Result<StatusCode, ApiError> {
        let _guard = self.lock(id).lock().await;
        let (mut entry, first) = self.journal.reserve(claims, id, hash, body.len()).await?;
        match entry.state {
            CONFIRMED => return Ok(StatusCode::OK),
            COLLISION => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "existing_unverified_object",
                ));
            }
            UNCERTAIN | WRITING => {
                let mut error = ApiError::unavailable();
                error.code = "storage_reconciliation_required";
                return Err(error);
            }
            READY => {
                self.journal.set_state(id, WRITING).await?;
                match self
                    .storage
                    .put(&entry.receipt.storage_key, &entry.receipt.sha256, body)
                    .await
                {
                    Ok(()) => {
                        self.journal.set_state(id, STORED).await?;
                        entry.state = STORED;
                    }
                    Err(PutError::Exists) => {
                        self.journal.set_state(id, COLLISION).await?;
                        return Err(ApiError::new(
                            StatusCode::CONFLICT,
                            "existing_unverified_object",
                        ));
                    }
                    Err(PutError::Unavailable) => {
                        self.journal.set_state(id, READY).await?;
                        return Err(ApiError::unavailable());
                    }
                    Err(PutError::Uncertain) => {
                        self.journal.set_state(id, UNCERTAIN).await?;
                        tracing::error!(
                            code = "storage_reconciliation_required",
                            "Resultado da gravação incerto; objeto preservado"
                        );
                        let mut error = ApiError::unavailable();
                        error.code = "storage_reconciliation_required";
                        return Err(error);
                    }
                }
            }
            STORED => {}
            _ => return Err(ApiError::unavailable()),
        }
        self.publisher
            .publish(&entry.receipt)
            .await
            .map_err(|_| ApiError::unavailable())?;
        self.journal.set_state(id, CONFIRMED).await?;
        Ok(if first {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        })
    }

    async fn recover(&self) {
        let Ok(pending) = self.journal.pending().await else {
            return;
        };
        for entry in pending {
            let id = entry.receipt.evidence_id;
            let Ok(_guard) = self.lock(id).try_lock() else {
                continue;
            };
            let Ok(current) = self.journal.get(id).await else {
                continue;
            };
            if current.state != STORED {
                continue;
            }
            if self.publisher.publish(&current.receipt).await.is_err() {
                break;
            }
            if self.journal.set_state(id, CONFIRMED).await.is_err() {
                break;
            }
            self.metrics.recovered.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn upload(
    State(app): State<Arc<App>>,
    Path(raw_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthorized)?;
    let claims = app.verifier.verify(authorization).await?;
    app.limiter.check(claims.connection_id).await?;
    let id = Uuid::parse_str(&raw_id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_evidence_id"))?;
    let hash = request
        .headers()
        .get("x-argos-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_sha256_header"))?
        .to_ascii_lowercase();
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if content_type != Some("image/jpeg")
        || request
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| value != "identity")
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "jpeg_required",
        ));
    }
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|size| size > MAX_IMAGE_BYTES as u64)
    {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "image_too_large",
        ));
    }
    // Só pedidos autenticados e bem formados disputam a capacidade, antes de ler o corpo.
    // Uma rajada espera pouco pela vaga em vez de receber 503 de imediato.
    let permit = tokio::time::timeout(PERMIT_WAIT, app.in_flight.clone().acquire_owned())
        .await
        .map_err(|_| ApiError::unavailable())?
        .map_err(|_| ApiError::unavailable())?;
    let body = tokio::time::timeout(
        Duration::from_secs(15),
        to_bytes(request.into_body(), MAX_IMAGE_BYTES),
    )
    .await
    .map_err(|_| ApiError::new(StatusCode::REQUEST_TIMEOUT, "upload_timeout"))?
    .map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "image_too_large"))?;
    if !body.starts_with(&[0xff, 0xd8, 0xff]) {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "jpeg_required",
        ));
    }
    if argos_common::sha256(&body) != hash {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "sha256_mismatch",
        ));
    }
    // O desligamento do cliente não cancela a operação entre o PUT e a confirmação durável.
    let task = tokio::spawn(async move {
        let _permit = permit;
        app.receive(claims, id, hash, body).await
    });
    let status = task.await.map_err(|_| ApiError::unavailable())??;
    Ok((status, Json(serde_json::json!({ "evidence_id": id }))).into_response())
}

async fn health(State(app): State<Arc<App>>) -> Response {
    let (storage, broker, keys, journal) = tokio::join!(
        app.storage.healthy(),
        app.publisher.healthy(),
        app.verifier.healthy(),
        app.journal.healthy()
    );
    let up = storage && broker && keys && journal;
    (
        if up {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({"status": if up {"UP"} else {"DOWN"}})),
    )
        .into_response()
}

async fn metrics(State(app): State<Arc<App>>) -> Response {
    let mut text = String::from("# TYPE argos_evidence_http_requests_total counter\n");
    for (class, count) in app.metrics.requests.iter().enumerate().skip(2) {
        text.push_str(&format!(
            "argos_evidence_http_requests_total{{status_class=\"{class}xx\"}} {}\n",
            count.load(Ordering::Relaxed)
        ));
    }
    text.push_str(&format!("# TYPE argos_evidence_http_duration_seconds_total counter\nargos_evidence_http_duration_seconds_total {}\n# TYPE argos_evidence_recovered_notifications_total counter\nargos_evidence_recovered_notifications_total {}\n",
        app.metrics.duration_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0, app.metrics.recovered.load(Ordering::Relaxed)));
    // Recebimentos por estado: "stored" é aviso pendente; "uncertain" exige reconciliação manual.
    if let Ok(counts) = app.journal.counts().await {
        text.push_str("# TYPE argos_evidence_receipts gauge\n");
        for (state, count) in RECEIPT_STATES.iter().zip(counts) {
            text.push_str(&format!(
                "argos_evidence_receipts{{state=\"{state}\"}} {count}\n"
            ));
        }
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response()
}

async fn observe(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let class = usize::from(status / 100).min(5);
    app.metrics.requests[class].fetch_add(1, Ordering::Relaxed);
    let micros = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    app.metrics
        .duration_micros
        .fetch_add(micros, Ordering::Relaxed);
    let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
    tracing::info!(
        status,
        code,
        duration_micros = micros,
        "Requisição concluída"
    );
    response
}

async fn shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn build(config: Config) -> Result<Arc<App>, Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?;
    Ok(Arc::new(App {
        verifier: Verifier::new(client.clone(), config.jwks_url.clone()),
        storage: Storage::new(client, &config)?,
        publisher: Publisher::new(config.amqp_url),
        journal: Journal::open(&config.state_dir)?,
        limiter: RateLimiter::default(),
        in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        locks: std::array::from_fn(|_| Mutex::new(())),
        metrics: Metrics::default(),
    }))
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/evidence/{evidence_id}", post(upload))
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .layer(middleware::from_fn_with_state(app.clone(), observe))
        .with_state(app)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Logs de bibliotecas HTTP/AMQP podem carregar endereços e credenciais: habilitar apenas o aplicativo.
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("argos_evidence=info")
        .init();
    let config = Config::from_env()?;
    let listen = config.listen;
    let app = build(config)?;
    let recovery_app = app.clone();
    let recovery = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            recovery_app.recover().await;
        }
    });
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("Serviço de Evidências iniciado");
    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown())
        .await?;
    recovery.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Rejeições do recebimento, sem MinIO nem RabbitMQ: nada disso pode deixar registro,
    //! objeto ou aviso. O emissor do token é um servidor local com chave sintética.
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use p256::{ecdsa::SigningKey, pkcs8::EncodePrivateKey};
    use serde_json::json;

    const KID: &str = "synthetic-test-key";
    const JPEG: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, b'J', b'F', b'I', b'F'];

    struct Fixture {
        app: Arc<App>,
        url: String,
        http: reqwest::Client,
        key: EncodingKey,
        session: Uuid,
        participation: Uuid,
        connection: Uuid,
        tasks: Vec<tokio::task::JoinHandle<()>>,
        _state: tempfile::TempDir,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    async fn serve(router: Router) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (address, task)
    }

    impl Fixture {
        async fn new() -> Self {
            // Fixture pública, usada só para assinar tokens destes testes.
            let signing = SigningKey::from_slice(&[7; 32]).unwrap();
            let point = signing.verifying_key().to_encoded_point(false);
            let jwks = json!({"keys": [{
                "kid": KID, "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            }]});
            let (issuer, issuer_task) = serve(Router::new().route(
                "/.well-known/jwks.json",
                get(move || {
                    let jwks = jwks.clone();
                    async move { Json(jwks) }
                }),
            ))
            .await;
            let state = tempfile::tempdir().unwrap();
            // Porta 1 em loopback: armazenamento e broker inalcançáveis de propósito.
            let app = build(Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                jwks_url: format!("http://{issuer}/.well-known/jwks.json")
                    .parse()
                    .unwrap(),
                minio_endpoint: "http://127.0.0.1:1".parse().unwrap(),
                minio_bucket: "argos-evidence".into(),
                minio_access_key: "synthetic-access".into(),
                minio_secret_key: "synthetic-secret".into(),
                amqp_url: "amqp://synthetic:synthetic@127.0.0.1:1/%2f".into(),
                state_dir: state.path().to_path_buf(),
            })
            .unwrap();
            let (address, task) = serve(router(app.clone())).await;
            Self {
                app,
                url: format!("http://{address}/evidence"),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                key: EncodingKey::from_ec_der(signing.to_pkcs8_der().unwrap().as_bytes()),
                session: Uuid::new_v4(),
                participation: Uuid::new_v4(),
                connection: Uuid::new_v4(),
                tasks: vec![issuer_task, task],
                _state: state,
            }
        }

        fn token_with(&self, kid: &str, change: impl FnOnce(&mut serde_json::Value)) -> String {
            let now = chrono::Utc::now().timestamp();
            let mut claims = json!({
                "iss": "argos-api", "aud": "argos-evidence", "jti": Uuid::new_v4(),
                "iat": now - 1, "exp": now + 600,
                "session_id": self.session, "participation_id": self.participation,
                "connection_id": self.connection,
            });
            change(&mut claims);
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some(kid.into());
            encode(&header, &claims, &self.key).unwrap()
        }
        fn token(&self) -> String {
            self.token_with(KID, |_| {})
        }

        /// Cada header é definido uma única vez: o reqwest acrescenta em vez de substituir.
        fn request(
            &self,
            id: &str,
            token: Option<&str>,
            content_type: &str,
            hash: Option<&str>,
            body: &'static [u8],
        ) -> reqwest::RequestBuilder {
            let mut request = self
                .http
                .post(format!("{}/{id}", self.url))
                .header("content-type", content_type)
                .body(body);
            if let Some(hash) = hash {
                request = request.header("x-argos-sha256", hash);
            }
            match token {
                Some(token) => request.bearer_auth(token),
                None => request,
            }
        }
        fn upload(&self, id: &str, token: Option<&str>) -> reqwest::RequestBuilder {
            let hash = argos_common::sha256(JPEG);
            self.request(id, token, "image/jpeg", Some(&hash), JPEG)
        }
    }

    async fn code(response: reqwest::Response) -> String {
        let body: serde_json::Value = response.json().await.unwrap();
        body["code"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn invalid_tokens_are_refused_without_any_receipt() {
        let f = Fixture::new().await;
        let id = Uuid::new_v4().to_string();
        let missing = f.upload(&id, None).send().await.unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(missing.headers()["www-authenticate"], "Bearer");
        let now = chrono::Utc::now().timestamp();
        let invalid = [
            "not-a-token".to_owned(),
            f.token_with(KID, |c| c["exp"] = json!(now - 1)),
            f.token_with(KID, |c| c["iat"] = json!(now + 600)),
            f.token_with(KID, |c| c["iss"] = json!("keycloak")),
            f.token_with(KID, |c| c["aud"] = json!("argos-api")),
            f.token_with(KID, |c| c["connection_id"] = json!(Uuid::nil())),
            f.token_with(KID, |c| {
                c.as_object_mut().unwrap().remove("session_id");
            }),
            f.token_with("unknown-key", |_| {}),
            // Assinatura trocada: mesmo cabeçalho e claims, outro final.
            format!("{}AAAA", f.token().trim_end_matches(|c| c != '.')),
        ];
        for token in invalid {
            let response = f.upload(&id, Some(&token)).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(code(response).await, "invalid_proof_token");
        }
        assert_eq!(f.app.journal.counts().await.unwrap(), [0; 6]);
    }

    #[tokio::test]
    async fn malformed_uploads_are_refused_without_any_receipt() {
        let f = Fixture::new().await;
        let token = f.token();
        let token = Some(token.as_str());
        let id = Uuid::new_v4().to_string();
        let good = argos_common::sha256(JPEG);
        let cases = [
            (
                f.upload("not-a-uuid", token),
                StatusCode::BAD_REQUEST,
                "invalid_evidence_id",
            ),
            (
                f.upload(&Uuid::nil().to_string(), token),
                StatusCode::BAD_REQUEST,
                "invalid_evidence_id",
            ),
            (
                f.request(&id, token, "image/jpeg", Some("abc"), JPEG),
                StatusCode::BAD_REQUEST,
                "invalid_sha256_header",
            ),
            (
                f.request(&id, token, "image/jpeg", None, JPEG),
                StatusCode::BAD_REQUEST,
                "invalid_sha256_header",
            ),
            (
                f.request(&id, token, "image/png", Some(&good), JPEG),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "jpeg_required",
            ),
            (
                f.request(
                    &id,
                    token,
                    "image/jpeg",
                    Some(&argos_common::sha256(b"GIF89a")),
                    b"GIF89a",
                ),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "jpeg_required",
            ),
            (
                f.request(&id, token, "image/jpeg", Some(&"0".repeat(64)), JPEG),
                StatusCode::UNPROCESSABLE_ENTITY,
                "sha256_mismatch",
            ),
        ];
        for (request, status, expected) in cases {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), status, "{expected}");
            assert_eq!(code(response).await, expected);
        }
        assert_eq!(f.app.journal.counts().await.unwrap(), [0; 6]);
    }

    #[tokio::test]
    async fn unreachable_storage_is_503_with_retry_and_no_success_recorded() {
        let f = Fixture::new().await;
        let id = Uuid::new_v4().to_string();
        for _ in 0..2 {
            let response = f.upload(&id, Some(&f.token())).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()["retry-after"], "10");
            assert_eq!(code(response).await, "dependency_unavailable");
        }
        // O pedido fica reservado para o reenvio, sem gravação nem aviso presumidos.
        assert_eq!(f.app.journal.counts().await.unwrap(), [1, 0, 0, 0, 0, 0]);
        let metrics = f
            .http
            .get(f.url.replace("/evidence", "/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics.contains("argos_evidence_receipts{state=\"ready\"} 1"));
        assert!(metrics.contains("argos_evidence_receipts{state=\"uncertain\"} 0"));
        assert!(metrics.contains("argos_evidence_http_requests_total{status_class=\"5xx\"} 2"));
        assert!(!metrics.contains(&id));
    }

    #[tokio::test]
    async fn quota_is_per_connection_and_survives_a_new_token() {
        let f = Fixture::new().await;
        for _ in 0..30 {
            let response = f
                .upload("not-a-uuid", Some(&f.token()))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let response = f
            .upload("not-a-uuid", Some(&f.token()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let wait: u64 = response.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&wait));
        assert_eq!(code(response).await, "upload_rate_limit");
    }
}
