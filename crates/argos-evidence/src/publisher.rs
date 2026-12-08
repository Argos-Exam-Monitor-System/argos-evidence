use crate::journal::Receipt;
use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, ExchangeKind,
    options::{
        BasicPublishOptions, ConfirmSelectOptions, ExchangeDeclareOptions, QueueDeclareOptions,
    },
    types::FieldTable,
};
use std::time::Duration;
use tokio::sync::Mutex;

const EXCHANGE: &str = "argos.evidencias";
const QUEUE: &str = "api.evidencias.recebidas";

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

    async fn with_session(&self, receipt: Option<&Receipt>) -> Result<(), ()> {
        let mut slot = self.session.lock().await;
        let operation = async {
            if !slot.as_ref().is_some_and(|session| {
                session.connection.status().connected() && session.channel.status().connected()
            }) {
                *slot = Some(self.connect().await?);
            }
            if let Some(receipt) = receipt {
                let session = slot.as_ref().ok_or(())?;
                let payload = serde_json::to_vec(receipt).map_err(|_| ())?;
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
                            .with_message_id(receipt.evidence_id.to_string().into()),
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

    pub async fn publish(&self, receipt: &Receipt) -> Result<(), ()> {
        self.with_session(Some(receipt)).await
    }
    pub async fn healthy(&self) -> bool {
        self.with_session(None).await.is_ok()
    }
}
