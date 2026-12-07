//! Local SQLite cache. Callers must redact before storing.
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};

pub struct Cache(Connection);

impl Cache {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Logs can be sensitive: the file is private before anything is written to it.
            std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute("CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, body TEXT NOT NULL)", [])?;
        Ok(Cache(conn))
    }

    pub fn default_path() -> Result<PathBuf> {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .context("neither XDG_CACHE_HOME nor HOME is set")?;
        Ok(base.join("cidiff/cache.db"))
    }

    pub fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.0.query_row("SELECT body FROM cache WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn put(&self, key: &str, body: &str) -> Result<()> {
        self.0.execute("INSERT OR REPLACE INTO cache VALUES (?1, ?2)", params![key, body])?;
        Ok(())
    }
}
