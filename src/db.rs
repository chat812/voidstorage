use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use std::path::Path;

pub struct Database {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct SecretRow {
    pub id: i64,
    pub user_id: i64,
    pub store_msg_id: i64,
    pub label: Option<String>,
    pub stored_ts: String,
    pub fwd_from: Option<String>,
    pub tags: Option<String>,
    pub bundle_id: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ListRow {
    pub entry_id: i64,
    pub item_count: i64,
    pub label: Option<String>,
    pub stored_ts: String,
    pub fwd_from: Option<String>,
    pub tags: Option<String>,
}

impl Database {
    pub fn open(path: &Path) -> Self {
        let conn = Connection::open(path).expect("Failed to open database");
        let db = Database {
            conn: Mutex::new(conn),
        };
        db.init();
        db
    }

    fn init(&self) {
        let conn = self.conn.lock();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS secrets (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      INTEGER NOT NULL,
                store_msg_id INTEGER NOT NULL,
                label        TEXT,
                stored_ts    TEXT NOT NULL,
                fwd_from     TEXT,
                tags         TEXT,
                bundle_id    INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_user ON secrets(user_id);
            CREATE INDEX IF NOT EXISTS idx_bundle ON secrets(bundle_id);
            CREATE TABLE IF NOT EXISTS user_pins (
                user_id  INTEGER PRIMARY KEY,
                pin_hash TEXT NOT NULL
            );",
        )
        .expect("Failed to initialize database");

        // migrate: add columns if missing
        for col in &["tags TEXT", "bundle_id INTEGER"] {
            let _ = conn.execute_batch(&format!("ALTER TABLE secrets ADD COLUMN {col}"));
        }
    }

    // -----------------------------------------------------------------------
    // PIN helpers
    // -----------------------------------------------------------------------

    fn hash_pin(pin: &str) -> String {
        use rand::RngCore;
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let salt_hex = hex::encode(salt);

        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pin.as_bytes(), salt_hex.as_bytes(), 100_000, &mut out);
        format!("{}:{}", salt_hex, hex::encode(out))
    }

    fn verify_pin_hash(pin: &str, stored: &str) -> bool {
        let Some((salt, expected)) = stored.split_once(':') else {
            return false;
        };
        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pin.as_bytes(), salt.as_bytes(), 100_000, &mut out);
        hex::encode(out) == expected
    }

    pub fn set_pin(&self, user_id: i64, pin: &str) {
        let hash = Self::hash_pin(pin);
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO user_pins (user_id, pin_hash) VALUES (?1, ?2)
             ON CONFLICT(user_id) DO UPDATE SET pin_hash=excluded.pin_hash",
            params![user_id, hash],
        )
        .unwrap();
    }

    pub fn get_pin_hash(&self, user_id: i64) -> Option<String> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT pin_hash FROM user_pins WHERE user_id=?1",
            params![user_id],
            |row| row.get(0),
        )
        .ok()
    }

    pub fn verify_pin(&self, user_id: i64, pin: &str) -> bool {
        match self.get_pin_hash(user_id) {
            None => true,
            Some(h) => Self::verify_pin_hash(pin, &h),
        }
    }

    pub fn remove_pin(&self, user_id: i64) {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM user_pins WHERE user_id=?1", params![user_id])
            .unwrap();
    }

    // -----------------------------------------------------------------------
    // Secrets
    // -----------------------------------------------------------------------

    pub fn insert_secret(
        &self,
        user_id: i64,
        store_msg_id: i64,
        label: Option<&str>,
        fwd_from: Option<&str>,
    ) -> i64 {
        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO secrets (user_id, store_msg_id, label, stored_ts, fwd_from)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![user_id, store_msg_id, label, ts, fwd_from],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    pub fn set_bundle(&self, secret_ids: &[i64], bundle_id: i64) {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("UPDATE secrets SET bundle_id=?1 WHERE id=?2")
            .unwrap();
        for &sid in secret_ids {
            stmt.execute(params![bundle_id, sid]).unwrap();
        }
    }

    pub fn set_tags(&self, user_id: i64, secret_id: i64, tags: &[String]) -> bool {
        let conn = self.conn.lock();
        let exists: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM secrets WHERE id=?1 AND user_id=?2",
                params![secret_id, user_id],
                |row| row.get::<_, i64>(0),
            )
            .map(|c| c > 0)
            .unwrap_or(false);
        if !exists {
            return false;
        }
        let tags_str: Option<String> = if tags.is_empty() {
            None
        } else {
            Some(tags.join(","))
        };
        conn.execute(
            "UPDATE secrets SET tags=?1 WHERE id=?2",
            params![tags_str, secret_id],
        )
        .unwrap();
        true
    }

    pub fn count_secrets(&self, user_id: i64) -> i64 {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM (
                SELECT COALESCE(bundle_id, id) AS entry_id
                FROM secrets WHERE user_id=?1
                GROUP BY entry_id
            )",
            params![user_id],
            |row| row.get(0),
        )
        .unwrap_or(0)
    }

    pub fn list_secrets(&self, user_id: i64, offset: i64, limit: i64) -> Vec<ListRow> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT
                    COALESCE(bundle_id, id) AS entry_id,
                    COUNT(*)               AS item_count,
                    MIN(label)             AS label,
                    MIN(stored_ts)         AS stored_ts,
                    MIN(fwd_from)          AS fwd_from,
                    MIN(tags)              AS tags
                FROM secrets WHERE user_id=?1
                GROUP BY COALESCE(bundle_id, id)
                ORDER BY entry_id DESC LIMIT ?2 OFFSET ?3",
            )
            .unwrap();
        stmt.query_map(params![user_id, limit, offset], |row| {
            Ok(ListRow {
                entry_id: row.get(0)?,
                item_count: row.get(1)?,
                label: row.get(2)?,
                stored_ts: row.get(3)?,
                fwd_from: row.get(4)?,
                tags: row.get(5)?,
            })
        })
        .unwrap()
        .filter_map(|r| r.ok())
        .collect()
    }

    pub fn get_bundle_secrets(&self, user_id: i64, entry_id: i64) -> Vec<SecretRow> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, store_msg_id, label, stored_ts, fwd_from, tags, bundle_id
                 FROM secrets
                 WHERE user_id=?1
                   AND (bundle_id=?2 OR (id=?2 AND bundle_id IS NULL))
                 ORDER BY id ASC",
            )
            .unwrap();
        stmt.query_map(params![user_id, entry_id], |row| {
            Ok(SecretRow {
                id: row.get(0)?,
                user_id: row.get(1)?,
                store_msg_id: row.get(2)?,
                label: row.get(3)?,
                stored_ts: row.get(4)?,
                fwd_from: row.get(5)?,
                tags: row.get(6)?,
                bundle_id: row.get(7)?,
            })
        })
        .unwrap()
        .filter_map(|r| r.ok())
        .collect()
    }

    pub fn get_all_secrets(&self, user_id: i64) -> Vec<SecretRow> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, store_msg_id, label, stored_ts, fwd_from, tags, bundle_id
                 FROM secrets WHERE user_id=?1 ORDER BY id ASC",
            )
            .unwrap();
        stmt.query_map(params![user_id], |row| {
            Ok(SecretRow {
                id: row.get(0)?,
                user_id: row.get(1)?,
                store_msg_id: row.get(2)?,
                label: row.get(3)?,
                stored_ts: row.get(4)?,
                fwd_from: row.get(5)?,
                tags: row.get(6)?,
                bundle_id: row.get(7)?,
            })
        })
        .unwrap()
        .filter_map(|r| r.ok())
        .collect()
    }

    pub fn delete_secret(&self, user_id: i64, entry_id: i64) -> bool {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT id, bundle_id FROM secrets WHERE id=?1 AND user_id=?2",
                params![entry_id, user_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .ok();
        let Some((_id, bundle_id)) = row else {
            return false;
        };
        if let Some(bid) = bundle_id {
            conn.execute(
                "DELETE FROM secrets WHERE bundle_id=?1 AND user_id=?2",
                params![bid, user_id],
            )
            .unwrap();
        } else {
            conn.execute("DELETE FROM secrets WHERE id=?1", params![entry_id])
                .unwrap();
        }
        true
    }

    pub fn clear_secrets(&self, user_id: i64) -> usize {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM secrets WHERE user_id=?1", params![user_id])
            .unwrap()
    }

    pub fn search_secrets(&self, user_id: i64, query: &str, limit: i64) -> Vec<SecretRow> {
        let conn = self.conn.lock();
        let mut rows = Vec::new();

        if let Some(tag) = query.strip_prefix('#') {
            let tag = tag.to_lowercase();
            let mut stmt = conn
                .prepare(
                    "SELECT id, user_id, store_msg_id, label, stored_ts, fwd_from, tags, bundle_id
                     FROM secrets WHERE user_id=?1
                       AND (',' || tags || ',') LIKE ('%,' || ?2 || ',%')
                     ORDER BY id DESC LIMIT ?3",
                )
                .unwrap();
            let iter = stmt
                .query_map(params![user_id, tag, limit], |row| {
                    Ok(SecretRow {
                        id: row.get(0)?,
                        user_id: row.get(1)?,
                        store_msg_id: row.get(2)?,
                        label: row.get(3)?,
                        stored_ts: row.get(4)?,
                        fwd_from: row.get(5)?,
                        tags: row.get(6)?,
                        bundle_id: row.get(7)?,
                    })
                })
                .unwrap();
            for r in iter.flatten() {
                rows.push(r);
            }
        } else {
            let pattern = format!("%{query}%");
            let mut stmt = conn
                .prepare(
                    "SELECT id, user_id, store_msg_id, label, stored_ts, fwd_from, tags, bundle_id
                     FROM secrets WHERE user_id=?1 AND label LIKE ?2
                     ORDER BY id DESC LIMIT ?3",
                )
                .unwrap();
            let iter = stmt
                .query_map(params![user_id, pattern, limit], |row| {
                    Ok(SecretRow {
                        id: row.get(0)?,
                        user_id: row.get(1)?,
                        store_msg_id: row.get(2)?,
                        label: row.get(3)?,
                        stored_ts: row.get(4)?,
                        fwd_from: row.get(5)?,
                        tags: row.get(6)?,
                        bundle_id: row.get(7)?,
                    })
                })
                .unwrap();
            for r in iter.flatten() {
                rows.push(r);
            }
        }
        rows
    }
}
