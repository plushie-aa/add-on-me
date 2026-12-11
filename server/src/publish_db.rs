//! SQLite WAL persistence layer for per-server publishing state and audit logs.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use addon_shared::publish::{CollaboratorInfo, CollaboratorRequestInfo};
use anyhow::{bail, Context};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};

use crate::publish::{
    read_no_symlink, AuditEntry, PersistedState, PublishedAddonRecord, RegisteredAuthorKey, StoredSubmission,
};

pub(crate) const PUBLISH_DB_FILE: &str = "publish.db";
pub(crate) const LEGACY_STATE_JSON_FILE: &str = "state.json";

pub(crate) struct PublishDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl PublishDb {
    /// Opens (or creates) `state_dir/publish.db` in WAL mode and migrates legacy `state.json` if present.
    pub(crate) fn open(state_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("creating publish state dir {}", state_dir.display()))?;
        let db_path = state_dir.join(PUBLISH_DB_FILE);
        reject_symlink(&db_path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .with_context(|| format!("opening SQLite publish database {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -256;
             PRAGMA journal_size_limit = 1048576;
             PRAGMA mmap_size = 0;
             PRAGMA busy_timeout = 5000;",
        )
        .context("configuring SQLite WAL pragmas")?;

        init_schema(&conn)?;

        let db = PublishDb {
            path: db_path,
            conn: Mutex::new(conn),
        };
        db.maybe_migrate_legacy_json(state_dir)?;
        Ok(db)
    }

    /// Opens an existing `publish.db` read-only for offline consistency checks (`addon-server verify`).
    pub(crate) fn open_readonly(state_dir: &Path) -> anyhow::Result<Option<Self>> {
        let db_path = state_dir.join(PUBLISH_DB_FILE);
        match std::fs::symlink_metadata(&db_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to follow symlink {}", db_path.display());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", db_path.display())),
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)
            .with_context(|| format!("opening {} read-only", db_path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Some(PublishDb {
            path: db_path,
            conn: Mutex::new(conn),
        }))
    }

    /// Truncates the WAL and releases unused SQLite page cache memory.
    pub(crate) fn trim_memory(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA shrink_memory;",
        );
    }

    /// Runs SQLite's `PRAGMA integrity_check` and fails if any corruption is reported.
    pub(crate) fn integrity_check(&self) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("PRAGMA integrity_check")?;
        let rows: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        if rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok") {
            Ok(())
        } else {
            bail!(
                "SQLite integrity check failed for {}: {}",
                self.path.display(),
                rows.join("; ")
            )
        }
    }

    /// Loads the full state snapshot into memory on startup (or for offline verification).
    pub(crate) fn load_all(&self) -> anyhow::Result<PersistedState> {
        let conn = self.conn.lock().unwrap();
        let mut keys = BTreeMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT discord_id, public_key, username, registered_at, force_review_next
                 FROM author_keys",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    RegisteredAuthorKey {
                        public_key: row.get(1)?,
                        username: row.get(2)?,
                        registered_at: row.get(3)?,
                        force_review_next: row.get::<_, i64>(4)? != 0,
                    },
                ))
            })?;
            for row in rows {
                let (id, rec) = row?;
                keys.insert(id, rec);
            }
        }

        let mut addons = BTreeMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, name, version, release, path, owner_id, owner_name, metadata_json, collaborators_json
                 FROM published_addons",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })?;
            for row in rows {
                let (id, name, version, release, path, owner_id, owner_name, meta_json, collab_json) = row?;
                let meta: AddonMetadataBlob = serde_json::from_str(&meta_json)
                    .with_context(|| format!("parsing addon metadata_json for {id}"))?;
                let collaborators: Vec<CollaboratorInfo> = serde_json::from_str(&collab_json)
                    .with_context(|| format!("parsing collaborators_json for {id}"))?;
                addons.insert(
                    id.clone(),
                    PublishedAddonRecord {
                        id,
                        name,
                        version,
                        release: release.max(0) as u64,
                        path,
                        description: meta.description,
                        long_description: meta.long_description,
                        release_notes: meta.release_notes,
                        author: meta.author,
                        repo: meta.repo,
                        branch: meta.branch,
                        tags: meta.tags,
                        dependencies: meta.dependencies,
                        keywords: meta.keywords,
                        library: meta.library,
                        kofi: meta.kofi,
                        owner_id,
                        owner_name,
                        collaborators,
                    },
                );
            }
        }

        let mut submissions = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT data_json FROM submissions ORDER BY seq ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let json = row?;
                let sub: StoredSubmission = serde_json::from_str(&json).context("parsing stored submission JSON")?;
                submissions.push(sub);
            }
        }

        let mut collaborator_requests = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT data_json FROM collaborator_requests ORDER BY seq ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let json = row?;
                let req: CollaboratorRequestInfo =
                    serde_json::from_str(&json).context("parsing collaborator request JSON")?;
                collaborator_requests.push(req);
            }
        }

        let mut recent_sigs = BTreeMap::new();
        {
            let mut stmt = conn.prepare("SELECT sig_key, seen_at FROM replay_sigs")?;
            let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
            for row in rows {
                let (k, ts) = row?;
                recent_sigs.insert(k, ts);
            }
        }

        Ok(PersistedState {
            keys,
            addons,
            submissions,
            collaborator_requests,
            recent_sigs,
        })
    }

    /// Runs a single ACID `BEGIN IMMEDIATE` write transaction against SQLite WAL.
    pub(crate) fn write_tx<F>(&self, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut DbTx<'_>) -> anyhow::Result<()>,
    {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut wrapper = DbTx { tx };
        f(&mut wrapper)?;
        wrapper.tx.commit()?;
        Ok(())
    }

    /// Appends one structured audit event to the SQLite `audit_log` table.
    pub(crate) fn insert_audit_entry(&self, entry: &AuditEntry) -> anyhow::Result<()> {
        self.write_tx(|tx| tx.insert_audit(entry))
    }

    fn maybe_migrate_legacy_json(&self, state_dir: &Path) -> anyhow::Result<()> {
        let legacy_path = state_dir.join(LEGACY_STATE_JSON_FILE);
        let Some(bytes) = read_no_symlink(&legacy_path)? else {
            return Ok(());
        };
        let is_empty = {
            let conn = self.conn.lock().unwrap();
            let k: i64 = conn.query_row("SELECT COUNT(*) FROM author_keys", [], |r| r.get(0))?;
            let a: i64 = conn.query_row("SELECT COUNT(*) FROM published_addons", [], |r| r.get(0))?;
            let s: i64 = conn.query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?;
            let c: i64 = conn.query_row("SELECT COUNT(*) FROM collaborator_requests", [], |r| r.get(0))?;
            k == 0 && a == 0 && s == 0 && c == 0
        };
        if !is_empty {
            return Ok(());
        }
        let legacy: PersistedState = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing legacy {} during SQLite migration", legacy_path.display()))?;
        self.write_tx(|tx| {
            for (uid, key) in &legacy.keys {
                tx.upsert_key(uid, key)?;
            }
            for addon in legacy.addons.values() {
                tx.upsert_addon(addon)?;
            }
            for sub in &legacy.submissions {
                tx.upsert_submission(sub)?;
            }
            for cr in &legacy.collaborator_requests {
                tx.upsert_collab_request(cr)?;
            }
            for (sig_key, seen_at) in &legacy.recent_sigs {
                tx.put_replay_sig(sig_key, *seen_at)?;
            }
            Ok(())
        })?;
        let migrated_path = state_dir.join("state.json.migrated");
        if let Err(e) = std::fs::rename(&legacy_path, &migrated_path) {
            eprintln!(
                "publish db warning: migrated {} to {} but could not rename legacy file: {e}",
                legacy_path.display(),
                self.path.display()
            );
        }
        Ok(())
    }
}

pub(crate) struct DbTx<'a> {
    tx: rusqlite::Transaction<'a>,
}

impl DbTx<'_> {
    pub(crate) fn upsert_key(&mut self, user_id: &str, key: &RegisteredAuthorKey) -> anyhow::Result<()> {
        self.tx.execute(
            "INSERT INTO author_keys (discord_id, public_key, username, registered_at, force_review_next)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(discord_id) DO UPDATE SET
               public_key = excluded.public_key,
               username = excluded.username,
               registered_at = excluded.registered_at,
               force_review_next = excluded.force_review_next",
            params![
                user_id,
                key.public_key,
                key.username,
                key.registered_at,
                if key.force_review_next { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub(crate) fn upsert_addon(&mut self, addon: &PublishedAddonRecord) -> anyhow::Result<()> {
        let meta = AddonMetadataBlob {
            description: addon.description.clone(),
            long_description: addon.long_description.clone(),
            release_notes: addon.release_notes.clone(),
            author: addon.author.clone(),
            repo: addon.repo.clone(),
            branch: addon.branch.clone(),
            tags: addon.tags.clone(),
            dependencies: addon.dependencies.clone(),
            keywords: addon.keywords.clone(),
            library: addon.library,
            kofi: addon.kofi.clone(),
        };
        let meta_json = serde_json::to_string(&meta)?;
        let collab_json = serde_json::to_string(&addon.collaborators)?;
        self.tx.execute(
            "INSERT INTO published_addons
               (id, name, version, release, path, owner_id, owner_name, metadata_json, collaborators_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               version = excluded.version,
               release = excluded.release,
               path = excluded.path,
               owner_id = excluded.owner_id,
               owner_name = excluded.owner_name,
               metadata_json = excluded.metadata_json,
               collaborators_json = excluded.collaborators_json",
            params![
                addon.id,
                addon.name,
                addon.version,
                addon.release as i64,
                addon.path,
                addon.owner_id,
                addon.owner_name,
                meta_json,
                collab_json,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn delete_addon(&mut self, addon_id: &str) -> anyhow::Result<()> {
        self.tx
            .execute("DELETE FROM published_addons WHERE id = ?1", params![addon_id])?;
        Ok(())
    }

    pub(crate) fn upsert_submission(&mut self, sub: &StoredSubmission) -> anyhow::Result<()> {
        let data_json = serde_json::to_string(sub)?;
        let created_unix = addon_shared::parse_utc_timestamp_secs(&sub.created_at).unwrap_or(0);
        self.tx.execute(
            "INSERT INTO submissions
               (submission_id, addon_id, submitter_id, status, created_at, created_unix, zip_size, data_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(submission_id) DO UPDATE SET
               status = excluded.status,
               data_json = excluded.data_json",
            params![
                sub.submission_id,
                sub.addon_id,
                sub.submitter_id,
                sub.status,
                sub.created_at,
                created_unix,
                sub.zip_size as i64,
                data_json,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn delete_submission(&mut self, submission_id: &str) -> anyhow::Result<()> {
        self.tx.execute(
            "DELETE FROM submissions WHERE submission_id = ?1",
            params![submission_id],
        )?;
        Ok(())
    }

    pub(crate) fn upsert_collab_request(&mut self, cr: &CollaboratorRequestInfo) -> anyhow::Result<()> {
        let data_json = serde_json::to_string(cr)?;
        self.tx.execute(
            "INSERT INTO collaborator_requests
               (request_id, addon_id, owner_id, collaborator_id, status, data_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(request_id) DO UPDATE SET
               status = excluded.status,
               data_json = excluded.data_json",
            params![
                cr.request_id,
                cr.addon_id,
                cr.owner_id,
                cr.collaborator_id,
                cr.status,
                data_json,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn delete_collab_request(&mut self, request_id: &str) -> anyhow::Result<()> {
        self.tx.execute(
            "DELETE FROM collaborator_requests WHERE request_id = ?1",
            params![request_id],
        )?;
        Ok(())
    }

    pub(crate) fn put_replay_sig(&mut self, sig_key: &str, seen_at: i64) -> anyhow::Result<()> {
        self.tx.execute(
            "INSERT INTO replay_sigs (sig_key, seen_at) VALUES (?1, ?2)
             ON CONFLICT(sig_key) DO UPDATE SET seen_at = excluded.seen_at",
            params![sig_key, seen_at],
        )?;
        Ok(())
    }

    pub(crate) fn prune_replay_sigs(&mut self, cutoff_unix: i64, max_entries: usize) -> anyhow::Result<()> {
        self.tx
            .execute("DELETE FROM replay_sigs WHERE seen_at < ?1", params![cutoff_unix])?;
        self.tx.execute(
            "DELETE FROM replay_sigs WHERE sig_key IN (
               SELECT sig_key FROM replay_sigs ORDER BY seen_at ASC
               LIMIT MAX(0, (SELECT COUNT(*) FROM replay_sigs) - ?1)
             )",
            params![max_entries as i64],
        )?;
        Ok(())
    }

    pub(crate) fn insert_audit(&mut self, entry: &AuditEntry) -> anyhow::Result<()> {
        self.tx.execute(
            "INSERT INTO audit_log
               (timestamp, action, actor_id, actor_name, addon_id, target_id, outcome, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.timestamp,
                entry.action,
                entry.actor_id,
                entry.actor_name,
                entry.addon_id,
                entry.target_id,
                entry.outcome,
                entry.detail,
            ],
        )?;
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AddonMetadataBlob {
    #[serde(default)]
    description: String,
    #[serde(default)]
    long_description: String,
    #[serde(default)]
    release_notes: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    library: bool,
    #[serde(default)]
    kofi: Option<String>,
}

fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS author_keys (
            discord_id TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            username TEXT NOT NULL,
            registered_at TEXT NOT NULL,
            force_review_next INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS published_addons (
            id TEXT PRIMARY KEY COLLATE NOCASE,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            release INTEGER NOT NULL,
            path TEXT NOT NULL UNIQUE COLLATE NOCASE,
            owner_id TEXT NOT NULL,
            owner_name TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            collaborators_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_published_addons_owner ON published_addons(owner_id);
         CREATE TABLE IF NOT EXISTS submissions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id TEXT NOT NULL UNIQUE,
            addon_id TEXT NOT NULL COLLATE NOCASE,
            submitter_id TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            created_unix INTEGER NOT NULL,
            zip_size INTEGER NOT NULL,
            data_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions(status, created_unix);
         CREATE INDEX IF NOT EXISTS idx_submissions_submitter ON submissions(submitter_id);
         CREATE TABLE IF NOT EXISTS collaborator_requests (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL UNIQUE,
            addon_id TEXT NOT NULL COLLATE NOCASE,
            owner_id TEXT NOT NULL,
            collaborator_id TEXT NOT NULL,
            status TEXT NOT NULL,
            data_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_collab_status ON collaborator_requests(status);
         CREATE TABLE IF NOT EXISTS replay_sigs (
            sig_key TEXT PRIMARY KEY,
            seen_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_replay_sigs_seen ON replay_sigs(seen_at);
         CREATE TABLE IF NOT EXISTS audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            actor_name TEXT NOT NULL,
            addon_id TEXT,
            target_id TEXT,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_audit_log_addon ON audit_log(addon_id);
         CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(actor_id);",
    )
    .context("initializing SQLite publish schema")?;
    Ok(())
}

fn reject_symlink(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to follow symlink {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
}
