use std::{env, net::SocketAddr, path::PathBuf};

pub const MAX_IMAGE_BYTES: usize = 2_000_000;
pub const MAX_IN_FLIGHT: usize = 8;
pub const RETRY_AFTER: u64 = 10;

// Não derivar Debug: esta configuração contém credenciais.
pub struct Config {
    pub listen: SocketAddr,
    pub jwks_url: reqwest::Url,
    pub minio_endpoint: reqwest::Url,
    pub minio_bucket: String,
    pub minio_access_key: String,
    pub minio_secret_key: String,
    pub amqp_url: String,
    pub state_dir: PathBuf,
}

#[derive(Debug, thiserror::Error)]
#[error("Configuração inválida: {0}.")]
pub struct ConfigError(pub &'static str);

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let required = |name| {
            env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or(ConfigError(name))
        };
        let url = |name| -> Result<reqwest::Url, ConfigError> {
            let parsed = reqwest::Url::parse(&required(name)?).map_err(|_| ConfigError(name))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(ConfigError(name));
            }
            Ok(parsed)
        };
        let host = env::var("RABBITMQ_HOST").unwrap_or_else(|_| "127.0.0.1".into());
        let port: u16 = env::var("RABBITMQ_PORT")
            .unwrap_or_else(|_| "5672".into())
            .parse()
            .map_err(|_| ConfigError("RABBITMQ_PORT"))?;
        let mut amqp = reqwest::Url::parse(&format!("amqp://{host}:{port}/%2f"))
            .map_err(|_| ConfigError("RABBITMQ_HOST"))?;
        amqp.set_username(&required("RABBITMQ_USER")?)
            .map_err(|_| ConfigError("RABBITMQ_USER"))?;
        amqp.set_password(Some(&required("RABBITMQ_PASSWORD")?))
            .map_err(|_| ConfigError("RABBITMQ_PASSWORD"))?;
        let bucket = required("MINIO_BUCKET")?;
        if bucket != "argos-evidence" {
            return Err(ConfigError(
                "MINIO_BUCKET deve ser argos-evidence, conforme a política da infra",
            ));
        }
        Ok(Self {
            listen: env::var("ARGOS_EVIDENCE_LISTEN")
                .unwrap_or_else(|_| "127.0.0.1:8082".into())
                .parse()
                .map_err(|_| ConfigError("ARGOS_EVIDENCE_LISTEN"))?,
            jwks_url: url("ARGOS_EVIDENCE_JWKS_URL")?,
            minio_endpoint: url("MINIO_ENDPOINT")?,
            minio_bucket: bucket,
            minio_access_key: required("MINIO_ACCESS_KEY")?,
            minio_secret_key: required("MINIO_SECRET_KEY")?,
            amqp_url: amqp.to_string(),
            // Obrigatório: nunca cair silenciosamente em diretório temporário ou em memória.
            state_dir: PathBuf::from(required("ARGOS_EVIDENCE_STATE_DIR")?),
        })
    }
}
