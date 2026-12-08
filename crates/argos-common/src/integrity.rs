//! T16/0412-HMAC: forma canônica e assinatura de eventos, sem rede ou persistência.
//! Fonte normativa: argos-infra/docs/project/contratos/eventos-e-integridade.md.

use std::fmt;

use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::Sha256;
use uuid::Uuid;

use crate::Classification;

/// Elo inicial da conexão ou de uma nova entrega de chave (015-P-01).
pub const GENESIS_HMAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Campos assinados, espelhando EventHmacInput do Java. Ausência entra vazia.
/// Este tipo monta a assinatura; a validação do evento HTTP pertence à borda.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EventHmacInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<DateTime<FixedOffset>>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blacklist_item: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blacklist_version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
}

/// Erros deliberadamente não carregam chave, JSON, evento ou causa do decoder.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IntegrityError {
    #[error("Chave HMAC precisa ser base64 padrão válido e não vazio.")]
    InvalidKey,
    #[error("HMAC anterior precisa ter 64 caracteres hexadecimais minúsculos.")]
    InvalidPreviousHmac,
    #[error("Dados sem representação no JSON canônico.")]
    InvalidData,
}

/// Estado da chave só em memória, sem Serialize e com Debug ocultando o conteúdo.
pub struct EventSigner(Hmac<Sha256>);

impl fmt::Debug for EventSigner {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("EventSigner([REDACTED])")
    }
}

impl EventSigner {
    pub fn from_base64(encoded: &str) -> Result<Self, IntegrityError> {
        // O decoder Java também aceita a forma sem padding; o emissor usa base64 padrão.
        let decoder = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        let key = decoder
            .decode(encoded)
            .map_err(|_| IntegrityError::InvalidKey)?;
        if key.is_empty() {
            return Err(IntegrityError::InvalidKey);
        }
        Hmac::<Sha256>::new_from_slice(&key)
            .map(Self)
            .map_err(|_| IntegrityError::InvalidKey)
    }

    /// Cada assinatura parte de uma cópia limpa do estado da chave, não do último evento.
    pub fn sign(&self, previous: &str, event: &EventHmacInput) -> Result<String, IntegrityError> {
        let message = canonical_message(previous, event)?;
        let mut mac = self.0.clone();
        mac.update(message.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

/// Exatamente os doze campos do contrato, inclusive os separadores finais sem print.
pub fn canonical_message(previous: &str, event: &EventHmacInput) -> Result<String, IntegrityError> {
    if previous.len() != 64
        || !previous
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(IntegrityError::InvalidPreviousHmac);
    }
    let data = match &event.data {
        None => String::new(),
        Some(data) => {
            // CanonicalJson do Java trata TODO número em data como IEEE754 double.
            // serde_jcs, sozinho, preserva/rejeita inteiros grandes: normalizar antes.
            canonical_json(&Value::Object(data.clone()))?
        }
    };
    Ok([
        previous.to_owned(),
        event.id.map(|value| value.to_string()).unwrap_or_default(),
        event
            .connection_id
            .map(|value| value.to_string())
            .unwrap_or_default(),
        event
            .sequence
            .map(|value| value.to_string())
            .unwrap_or_default(),
        event
            .occurred_at
            .map(|value| {
                value
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            })
            .unwrap_or_default(),
        event.event_type.clone().unwrap_or_default(),
        event
            .classification
            .map(Classification::as_str)
            .unwrap_or_default()
            .to_owned(),
        event.blacklist_item.clone().unwrap_or_default(),
        event
            .blacklist_version
            .map(|value| value.to_string())
            .unwrap_or_default(),
        data,
        event
            .evidence_id
            .map(|value| value.to_string())
            .unwrap_or_default(),
        event.evidence_sha256.clone().unwrap_or_default(),
    ]
    .join("\n"))
}

/// JSON canônico comum ao HMAC e à assinatura da blacklist, compatível com Java.
pub fn canonical_json(value: &Value) -> Result<String, IntegrityError> {
    let normalized = ieee754(value.clone())?;
    serde_jcs::to_string(&normalized).map_err(|_| IntegrityError::InvalidData)
}

fn ieee754(value: Value) -> Result<Value, IntegrityError> {
    match value {
        Value::Number(number) => number
            .as_f64()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .ok_or(IntegrityError::InvalidData),
        Value::Array(values) => values
            .into_iter()
            .map(ieee754)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(fields) => fields
            .into_iter()
            .map(|(key, value)| Ok((key, ieee754(value)?)))
            .collect::<Result<Map<_, _>, _>>()
            .map(Value::Object),
        other => Ok(other),
    }
}
