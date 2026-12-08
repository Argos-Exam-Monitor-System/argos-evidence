//! Contrato e integridade compartilhados do ARGOS no Serviço de Evidências.
//!
//! `integrity.rs` e `tests/hmac_contract.rs` são cópias idênticas de
//! `argos-client/crates/argos-common` (T16): uma única implementação Rust da forma
//! canônica. Ao mudar lá, copiar de novo, sem editar aqui. Fonte normativa em
//! argos-infra/docs/project/contratos/eventos-e-integridade.md.
//!
//! O serviço não recebe chaves HMAC nem valida a cadeia dos eventos: usa só o SHA-256.

mod integrity;

pub use integrity::{
    EventHmacInput, EventSigner, GENESIS_HMAC, IntegrityError, canonical_json, canonical_message,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Como um achado é classificado (RN-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Classification {
    Record,
    Alert,
}

impl Classification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Alert => "alert",
        }
    }
}

/// SHA-256 dos bytes recebidos, em hexadecimal minúsculo.
pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
