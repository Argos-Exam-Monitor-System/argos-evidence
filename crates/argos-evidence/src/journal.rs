use crate::{auth::ProofClaims, error::ApiError};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

pub const READY: i64 = 0;
pub const WRITING: i64 = 1;
pub const STORED: i64 = 2;
pub const CONFIRMED: i64 = 3;
pub const UNCERTAIN: i64 = 4;
pub const COLLISION: i64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    pub evidence_id: Uuid,
    pub storage_key: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub received_at: String,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub receipt: Receipt,
    pub connection_id: Uuid,
    pub state: i64,
}

#[derive(Clone)]
pub struct Journal {
    db: Arc<Mutex<Connection>>,
    // A aplicação inteira mantém a trava. Duas instâncias não podem usar o mesmo estado.
    _writer_lock: Arc<File>,
}

impl Journal {
    pub fn open(directory: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        std::fs::create_dir_all(directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        }
        let writer_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("writer.lock"))?;
        writer_lock.try_lock()?;
        let db = Connection::open(directory.join("receipts.sqlite3"))?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS receipts (
                evidence_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                participation_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 5)
            );
            CREATE INDEX IF NOT EXISTS pending_receipts ON receipts(state);
            UPDATE receipts SET state=4 WHERE state=1;",
        )?;
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            _writer_lock: Arc::new(writer_lock),
        })
    }

    async fn run<T, F>(&self, action: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, ApiError> + Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = db.lock().map_err(|_| ApiError::unavailable())?;
            action(&mut db)
        })
        .await
        .map_err(|_| ApiError::unavailable())?
    }

    pub async fn reserve(
        &self,
        claims: ProofClaims,
        id: Uuid,
        hash: String,
        size: usize,
    ) -> Result<(Entry, bool), ApiError> {
        self.run(move |db| {
            let transaction = db.transaction().map_err(|_| ApiError::unavailable())?;
            let found: Option<(String, String, String, String, i64)> = transaction.query_row(
                "SELECT session_id, participation_id, connection_id, payload, state FROM receipts WHERE evidence_id=?1",
                [id.to_string()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
            ).optional().map_err(|_| ApiError::unavailable())?;
            if let Some((session, participation, connection, payload, state)) = found {
                if session != claims.session_id.to_string() || participation != claims.participation_id.to_string()
                    || connection != claims.connection_id.to_string() {
                    return Err(ApiError::new(StatusCode::FORBIDDEN, "evidence_scope_mismatch"));
                }
                let receipt: Receipt = serde_json::from_str(&payload).map_err(|_| ApiError::unavailable())?;
                if receipt.sha256 != hash || receipt.size_bytes != size {
                    return Err(ApiError::new(StatusCode::CONFLICT, "evidence_conflict"));
                }
                let connection_id = connection.parse().map_err(|_| ApiError::unavailable())?;
                return Ok((Entry { receipt, connection_id, state }, false));
            }
            let receipt = Receipt {
                evidence_id: id,
                storage_key: format!("sessoes/{}/{}/{id}.jpg", claims.session_id, claims.participation_id),
                sha256: hash,
                size_bytes: size,
                received_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            };
            let payload = serde_json::to_string(&receipt).map_err(|_| ApiError::unavailable())?;
            transaction.execute("INSERT INTO receipts VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![id.to_string(), claims.session_id.to_string(), claims.participation_id.to_string(), claims.connection_id.to_string(), payload]
            ).map_err(|_| ApiError::unavailable())?;
            transaction.commit().map_err(|_| ApiError::unavailable())?;
            Ok((Entry { receipt, connection_id: claims.connection_id, state: READY }, true))
        }).await
    }

    pub async fn set_state(&self, id: Uuid, state: i64) -> Result<(), ApiError> {
        self.run(move |db| {
            let updated = db
                .execute(
                    "UPDATE receipts SET state=?2 WHERE evidence_id=?1",
                    params![id.to_string(), state],
                )
                .map_err(|_| ApiError::unavailable())?;
            if updated != 1 {
                return Err(ApiError::unavailable());
            }
            Ok(())
        })
        .await
    }

    pub async fn get(&self, id: Uuid) -> Result<Entry, ApiError> {
        self.run(move |db| {
            db.query_row(
                "SELECT payload, state, connection_id FROM receipts WHERE evidence_id=?1",
                [id.to_string()],
                entry_from_row,
            )
            .map_err(|_| ApiError::unavailable())
        })
        .await
    }

    pub async fn pending(&self) -> Result<Vec<Entry>, ApiError> {
        self.run(move |db| {
            let mut query = db
                .prepare(
                    "SELECT payload, state, connection_id FROM receipts WHERE state=2 ORDER BY rowid LIMIT 32",
                )
                .map_err(|_| ApiError::unavailable())?;
            query
                .query_map([], entry_from_row)
                .map_err(|_| ApiError::unavailable())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ApiError::unavailable())
        })
        .await
    }

    /// Quantidade de recebimentos por estado, na ordem das constantes (0 a 5).
    pub async fn counts(&self) -> Result<[u64; 6], ApiError> {
        self.run(|db| {
            let mut query = db
                .prepare("SELECT state, count(*) FROM receipts GROUP BY state")
                .map_err(|_| ApiError::unavailable())?;
            let rows = query
                .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
                .map_err(|_| ApiError::unavailable())?;
            let mut counts = [0; 6];
            for row in rows {
                let (state, count) = row.map_err(|_| ApiError::unavailable())?;
                if let Some(slot) = usize::try_from(state)
                    .ok()
                    .and_then(|index| counts.get_mut(index))
                {
                    *slot = u64::try_from(count).unwrap_or(0);
                }
            }
            Ok(counts)
        })
        .await
    }

    pub async fn healthy(&self) -> bool {
        self.run(|db| {
            db.query_row("SELECT 1", [], |_| Ok(()))
                .map_err(|_| ApiError::unavailable())
        })
        .await
        .is_ok()
    }
}

fn entry_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    let payload: String = row.get(0)?;
    let connection_id: String = row.get(2)?;
    Ok(Entry {
        receipt: serde_json::from_str(&payload).map_err(|_| rusqlite::Error::InvalidQuery)?,
        state: row.get(1)?,
        connection_id: connection_id
            .parse()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn claims() -> ProofClaims {
        ProofClaims {
            session_id: Uuid::new_v4(),
            participation_id: Uuid::new_v4(),
            connection_id: Uuid::new_v4(),
            jti: Uuid::new_v4(),
            iat: 1,
            exp: 2,
        }
    }

    #[tokio::test]
    async fn durable_idempotence_conflicts_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let id = Uuid::new_v4();
        let claims = claims();
        let (entry, new) = journal
            .reserve(claims.clone(), id, "a".repeat(64), 100)
            .await
            .unwrap();
        assert!(new);
        assert_eq!(entry.connection_id, claims.connection_id);
        journal.set_state(id, STORED).await.unwrap();
        drop(journal);
        let journal = Journal::open(dir.path()).unwrap();
        let (again, new) = journal
            .reserve(claims.clone(), id, "a".repeat(64), 100)
            .await
            .unwrap();
        assert!(!new);
        assert_eq!(entry.receipt, again.receipt);
        assert_eq!(again.state, STORED);
        assert_eq!(journal.pending().await.unwrap().len(), 1);
        assert_eq!(
            journal
                .reserve(claims.clone(), id, "b".repeat(64), 100)
                .await
                .unwrap_err()
                .status,
            StatusCode::CONFLICT
        );
        let mut other = claims;
        other.connection_id = Uuid::new_v4();
        assert_eq!(
            journal
                .reserve(other, id, "a".repeat(64), 100)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(journal.counts().await.unwrap(), [0, 0, 1, 0, 0, 0]);
        journal.set_state(id, CONFIRMED).await.unwrap();
        assert!(journal.pending().await.unwrap().is_empty());
        assert_eq!(journal.counts().await.unwrap(), [0, 0, 0, 1, 0, 0]);
    }

    #[tokio::test]
    async fn restores_new_wire_origin_from_legacy_sqlite_without_rewriting_the_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let claims = claims();
        let pending = Uuid::new_v4();
        let confirmed = Uuid::new_v4();
        let hash = "a".repeat(64);
        let received_at = "2026-12-08T17:12:10.043Z";

        let legacy = |id| {
            serde_json::json!({
                "evidence_id": id,
                "storage_key": format!("sessoes/{}/{}/{id}.jpg", claims.session_id, claims.participation_id),
                "sha256": hash,
                "size_bytes": 100,
                "received_at": received_at,
            })
            .to_string()
        };
        let pending_payload = legacy(pending);
        {
            let db = journal.db.lock().unwrap();
            for (id, payload, state) in [
                (pending, pending_payload.clone(), STORED),
                (confirmed, legacy(confirmed), CONFIRMED),
            ] {
                db.execute(
                    "INSERT INTO receipts VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id.to_string(),
                        claims.session_id.to_string(),
                        claims.participation_id.to_string(),
                        claims.connection_id.to_string(),
                        payload,
                        state
                    ],
                )
                .unwrap();
            }
        }
        drop(journal);
        let journal = Journal::open(dir.path()).unwrap();
        let rows = journal.pending().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].receipt.evidence_id, pending);
        assert_eq!(rows[0].connection_id, claims.connection_id);

        let current = journal.get(pending).await.unwrap();
        let (resent, first) = journal
            .reserve(claims.clone(), pending, hash, 100)
            .await
            .unwrap();
        assert!(!first);
        assert_eq!(current.connection_id, claims.connection_id);
        assert_eq!(resent.connection_id, current.connection_id);
        assert_eq!(resent.receipt, current.receipt);
        assert_eq!(
            serde_json::from_str::<Receipt>(&pending_payload).unwrap(),
            current.receipt
        );
        assert_eq!(journal.get(confirmed).await.unwrap().state, CONFIRMED);
    }

    #[tokio::test]
    async fn interrupted_put_is_never_assumed_successful() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let id = Uuid::new_v4();
        journal
            .reserve(claims(), id, "a".repeat(64), 10)
            .await
            .unwrap();
        journal.set_state(id, WRITING).await.unwrap();
        assert!(
            Journal::open(dir.path()).is_err(),
            "segundo escritor deve ser recusado"
        );
        drop(journal);
        let journal = Journal::open(dir.path()).unwrap();
        assert_eq!(journal.get(id).await.unwrap().state, UNCERTAIN);
        assert!(journal.pending().await.unwrap().is_empty());
    }
}
