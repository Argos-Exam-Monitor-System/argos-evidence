use crate::journal::{Entry, Receipt};
use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, ExchangeKind,
    options::{
        BasicPublishOptions, ConfirmSelectOptions, ExchangeDeclareOptions, QueueDeclareOptions,
    },
    types::FieldTable,
};
use serde::Serialize;
use std::time::Duration;
use tokio::sync::Mutex;
use uuid::Uuid;

const EXCHANGE: &str = "argos.evidencias";
const QUEUE: &str = "api.evidencias.recebidas";

#[derive(Serialize)]
struct ReceiptMessage<'a> {
    #[serde(flatten)]
    receipt: &'a Receipt,
    connection_id: Uuid,
}

impl<'a> From<&'a Entry> for ReceiptMessage<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            receipt: &entry.receipt,
            connection_id: entry.connection_id,
        }
    }
}

struct Session {
    connection: Connection,
    channel: Channel,
}

pub struct Publisher {
    url: String,
    session: Mutex<Option<Session>>,
}

impl Publisher {
    pub fn new(url: String) -> Self {
        Self {
            url,
            session: Mutex::new(None),
        }
    }

    async fn connect(&self) -> Result<Session, ()> {
        let connection = Connection::connect(&self.url, ConnectionProperties::default())
            .await
            .map_err(|_| ())?;
        let channel = connection.create_channel().await.map_err(|_| ())?;
        channel
            .exchange_declare(
                EXCHANGE.into(),
                ExchangeKind::Direct,
                ExchangeDeclareOptions {
                    passive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .map_err(|_| ())?;
        channel
            .queue_declare(
                QUEUE.into(),
                QueueDeclareOptions {
                    passive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .map_err(|_| ())?;
        channel
            .confirm_select(ConfirmSelectOptions::default())
            .await
            .map_err(|_| ())?;
        Ok(Session {
            connection,
            channel,
        })
    }

    async fn with_session(&self, receipt: Option<ReceiptMessage<'_>>) -> Result<(), ()> {
        let mut slot = self.session.lock().await;
        let operation = async {
            if !slot.as_ref().is_some_and(|session| {
                session.connection.status().connected() && session.channel.status().connected()
            }) {
                *slot = Some(self.connect().await?);
            }
            if let Some(receipt) = receipt {
                let session = slot.as_ref().ok_or(())?;
                let payload = serde_json::to_vec(&receipt).map_err(|_| ())?;
                let confirmation = session
                    .channel
                    .basic_publish(
                        EXCHANGE.into(),
                        QUEUE.into(),
                        BasicPublishOptions {
                            mandatory: true,
                            ..Default::default()
                        },
                        &payload,
                        BasicProperties::default()
                            .with_content_type("application/json".into())
                            .with_delivery_mode(2)
                            .with_message_id(receipt.receipt.evidence_id.to_string().into()),
                    )
                    .await
                    .map_err(|_| ())?
                    .await
                    .map_err(|_| ())?;
                if !confirmation.is_ack() || confirmation.take_message().is_some() {
                    return Err(());
                }
            }
            Ok(())
        };
        let result = tokio::time::timeout(Duration::from_secs(5), operation)
            .await
            .map_err(|_| ())
            .and_then(|value| value);
        if result.is_err() {
            *slot = None;
        }
        result
    }

    pub async fn publish(&self, entry: &Entry) -> Result<(), ()> {
        self.with_session(Some(entry.into())).await
    }
    pub async fn healthy(&self) -> bool {
        self.with_session(None).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::STORED;

    #[test]
    fn publishes_original_payload_with_the_connection_from_the_entry() {
        let entry = Entry {
            receipt: Receipt {
                evidence_id: Uuid::new_v4(),
                storage_key: "sessoes/unidade/participacao/evidencia.jpg".into(),
                sha256: "a".repeat(64),
                size_bytes: 42,
                received_at: "2026-12-08T17:00:00.042Z".into(),
            },
            connection_id: Uuid::new_v4(),
            state: STORED,
        };
        let mut expected = serde_json::to_value(&entry.receipt).unwrap();
        expected["connection_id"] = serde_json::json!(entry.connection_id);
        let wire = serde_json::to_value(ReceiptMessage::from(&entry)).unwrap();
        assert_eq!(wire, expected);
    }
}
