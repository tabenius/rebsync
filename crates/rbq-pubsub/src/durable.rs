//! Dedicated SQLite journal in a trusted, owner-private directory. Every
//! segment and its visibility boundary commit in the same transaction.
use super::*;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::path::Path;

pub struct Journal(Mutex<Connection>);
impl Journal {
    pub fn open(path: &Path, observe_only: bool) -> Result<Self> {
        let db = if observe_only {
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
        } else {
            Connection::open(path)?
        };
        db.busy_timeout(Duration::from_secs(2))?;
        if !observe_only {
            db.execute_batch("CREATE TABLE IF NOT EXISTS segments(id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS consumers(name TEXT NOT NULL, topic TEXT NOT NULL, cursor BLOB NOT NULL, PRIMARY KEY(name,topic));")?;
        }
        Self::version(&db)?;
        Ok(Self(Mutex::new(db)))
    }
    fn db(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("journal unavailable"))
    }
    fn version(db: &Connection) -> Result<u64> {
        Ok(
            db.query_row("SELECT coalesce(max(id),0) FROM segments", [], |row| {
                row.get(0)
            })?,
        )
    }
    pub fn resume(&self, name: &str, topic: &str) -> Result<Option<Cursor>> {
        ensure!(safe(name), "invalid consumer");
        topic_prefix(topic)?;
        let bytes: Option<Vec<u8>> = self
            .db()?
            .query_row(
                "SELECT cursor FROM consumers WHERE name=? AND topic=?",
                params![name, topic],
                |row| row.get(0),
            )
            .optional()?;
        bytes.map(|b| Ok(serde_json::from_slice(&b)?)).transpose()
    }
    /// Call only after a successful effect. On failure discard the
    /// subscription and reopen from resume(). External effects may repeat.
    pub fn acknowledge(&self, name: &str, cursor: &Cursor) -> Result<()> {
        ensure!(safe(name), "invalid consumer");
        topic_prefix(&cursor.topic)?;
        let mut db = self.db()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT cursor FROM consumers WHERE name=? AND topic=?",
                params![name, cursor.topic],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let previous: Cursor = serde_json::from_slice(&old)?;
            ensure!(
                previous.delivered.is_subset(&cursor.delivered),
                "stale cursor"
            );
        }
        tx.execute(
            "INSERT OR REPLACE INTO consumers VALUES(?,?,?)",
            params![name, cursor.topic, serde_json::to_vec(cursor)?],
        )?;
        tx.commit()?;
        Ok(())
    }
}
impl Repository for Journal {
    fn list(&self) -> Result<(u64, Vec<String>)> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let version = Self::version(&tx)?;
        let keys = tx
            .prepare("SELECT key FROM segments ORDER BY key")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        tx.commit()?;
        Ok((version, keys))
    }
    fn read(&self, key: &str) -> Result<Vec<u8>> {
        Ok(self
            .db()?
            .query_row("SELECT data FROM segments WHERE key=?", [key], |r| r.get(0))?)
    }
    fn append(&self, version: u64, objects: &[(String, Vec<u8>)]) -> Result<bool> {
        let mut db = self.db()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::version(&tx)? != version {
            return Ok(false);
        }
        for (key, bytes) in objects {
            ensure!(bytes.len() <= OBJECT_LIMIT, "oversized segment");
            let segment = Segment::from_bytes(bytes)?;
            let entries = segment.decode()?;
            ensure!(
                *key == format!("{}{}", topic_prefix(&entries[0].topic)?, segment.digest),
                "wrong segment key"
            );
            if tx.execute(
                "INSERT OR IGNORE INTO segments(key,data) VALUES (?,?)",
                params![key, bytes],
            )? == 0
            {
                let same: bool = tx.query_row(
                    "SELECT data=? FROM segments WHERE key=?",
                    params![bytes, key],
                    |r| r.get(0),
                )?;
                ensure!(same, "immutable conflict");
            }
        }
        tx.commit()?;
        Ok(true)
    }
    fn wait(&self, version: u64, timeout: Duration) -> Result<()> {
        if Self::version(&*self.db()?)? == version {
            std::thread::sleep(timeout.min(Duration::from_millis(100)))
        }
        Ok(())
    }
}
