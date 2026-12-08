use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub retry_after: Option<u64>,
}

/// Código do erro devolvido, anexado à resposta para o log.
#[derive(Clone, Copy)]
pub struct ErrorCode(pub &'static str);

impl ApiError {
    pub const fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            retry_after: None,
        }
    }

    pub const fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "dependency_unavailable",
            retry_after: Some(crate::config::RETRY_AFTER),
        }
    }

    pub const fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_proof_token")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Problem {
            code: &'static str,
        }
        let mut response = (self.status, Json(Problem { code: self.code })).into_response();
        // O log da requisição lê o código daqui; é um texto fixo, sem dados do pedido.
        response.extensions_mut().insert(ErrorCode(self.code));
        if let Some(seconds) = self
            .retry_after
            .and_then(|seconds| header::HeaderValue::from_str(&seconds.to_string()).ok())
        {
            response.headers_mut().insert(header::RETRY_AFTER, seconds);
        }
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}
