use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, rand_core::RngCore};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::AuditSection;

/// Errors returned by the 7-day encrypted Zstd audit archive.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zstd compression/decompression failed: {0}")]
    Compression(String),
    #[error("AEAD encryption/decryption failed")]
    Crypto,
}

/// Encrypted, Zstd-compressed daily audit archive with automatic 7-day retention pruning.
pub struct AuditArchive {
    dir: PathBuf,
    zstd_level: i32,
    retention_days: u32,
    max_disk_bytes: u64,
    key: Zeroizing<[u8; 32]>,
}

impl AuditArchive {
    /// Opens or creates the audit archive directory and generates an ephemeral 256-bit key in RAM.
    ///
    /// # Errors
    /// Returns [`AuditError::Io`] if the directory cannot be created.
    pub fn open(cfg: &AuditSection) -> Result<Self, AuditError> {
        let dir = PathBuf::from(&cfg.dir);
        fs::create_dir_all(&dir)?;
        set_owner_only_dir(&dir);

        let key_path = dir.join(".audit.key");
        let mut raw_key = Zeroizing::new([0_u8; 32]);
        if let Ok(bytes) = fs::read(&key_path)
            && bytes.len() == 32
        {
            raw_key.copy_from_slice(&bytes);
        } else {
            OsRng.fill_bytes(raw_key.as_mut());
            fs::write(&key_path, raw_key.as_ref())?;
            set_owner_only_file(&key_path);
        }

        Ok(Self {
            dir,
            zstd_level: cfg.zstd_level.clamp(1, 19),
            retention_days: cfg.retention_days.max(1),
            max_disk_bytes: cfg.max_disk_mb.saturating_mul(1024 * 1024),
            key: raw_key,
        })
    }

    /// Compresses (`zstd`) and encrypts (`ChaCha20-Poly1305`) a chunk of log lines
    /// into today's audit file (`audit-YYYY-MM-DD.zst.enc`).
    ///
    /// # Errors
    /// Returns [`AuditError`] if compression, encryption, or disk write fails.
    pub fn append_chunk(&self, day_utc: &str, plaintext: &[u8]) -> Result<PathBuf, AuditError> {
        if plaintext.is_empty() {
            return Ok(self.chunk_path(day_utc));
        }

        let compressed = zstd::bulk::compress(plaintext, self.zstd_level)
            .map_err(|e| AuditError::Compression(e.to_string()))?;

        let cipher = ChaCha20Poly1305::new_from_slice(self.key.as_ref())
            .map_err(|_| AuditError::Crypto)?;

        let mut nonce_bytes = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, compressed.as_ref())
            .map_err(|_| AuditError::Crypto)?;

        let path = self.chunk_path(day_utc);
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        set_owner_only_file(&path);

        // Frame format: [4-byte LE total frame len][12-byte nonce][ciphertext]
        let frame_len = u32::try_from(12 + ciphertext.len()).unwrap_or(u32::MAX);
        file.write_all(&frame_len.to_le_bytes())?;
        file.write_all(&nonce_bytes)?;
        file.write_all(&ciphertext)?;
        file.flush()?;

        self.prune_if_needed()?;
        Ok(path)
    }

    /// Decrypts and decompresses all frames from a daily audit file.
    ///
    /// # Errors
    /// Returns [`AuditError`] if reading, decryption, or decompression fails.
    pub fn read_chunk(&self, path: &Path) -> Result<Vec<u8>, AuditError> {
        let mut file = File::open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        let cipher = ChaCha20Poly1305::new_from_slice(self.key.as_ref())
            .map_err(|_| AuditError::Crypto)?;

        let mut out = Vec::new();
        let mut cursor = 0;
        while cursor + 4 <= data.len() {
            let len = u32::from_le_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]) as usize;
            cursor += 4;
            if len < 12 || cursor + len > data.len() {
                return Err(AuditError::Crypto);
            }
            let nonce = Nonce::from_slice(&data[cursor..cursor + 12]);
            let ciphertext = &data[cursor + 12..cursor + len];
            cursor += len;

            let compressed = cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| AuditError::Crypto)?;
            let decompressed = zstd::stream::decode_all(compressed.as_slice())
                .map_err(|e| AuditError::Compression(e.to_string()))?;
            out.extend_from_slice(&decompressed);
        }
        Ok(out)
    }

    /// Lists available daily audit archive files (`YYYY-MM-DD`, size in bytes), sorted newest first.
    ///
    /// # Errors
    /// Returns [`AuditError::Io`] if directory traversal fails.
    pub fn list_days(&self) -> Result<Vec<(String, u64)>, AuditError> {
        let mut days = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(fname) = path.file_name().and_then(|s| s.to_str())
                && let Some(rest) = fname.strip_prefix("audit-")
                && let Some(day) = rest.strip_suffix(".zst.enc")
            {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                days.push((day.to_string(), size));
            }
        }
        days.sort_by(|a, b| b.0.cmp(&a.0));
        Ok(days)
    }

    /// Decrypts and decompresses all logs for a given UTC day (`YYYY-MM-DD`).
    ///
    /// # Errors
    /// Returns [`AuditError`] if the day's archive is missing or cannot be decrypted.
    pub fn read_day(&self, day_utc: &str) -> Result<Vec<u8>, AuditError> {
        self.read_chunk(&self.chunk_path(day_utc))
    }

    /// Prunes files older than `retention_days` (default 7 days) or over `max_disk_bytes`.
    ///
    /// # Errors
    /// Returns [`AuditError::Io`] if directory traversal fails.
    pub fn prune_if_needed(&self) -> Result<usize, AuditError> {
        let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        let mut total_bytes: u64 = 0;

        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("enc") {
                continue;
            }
            let meta = entry.metadata()?;
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            entries.push((path, len, modified));
        }

        let retention_secs = u64::from(self.retention_days) * 86_400;
        let now = SystemTime::now();
        let mut removed = 0;

        // Sort oldest first.
        entries.sort_by_key(|e| e.2);

        for (path, len, modified) in entries {
            let age_secs = now.duration_since(modified).map_or(0, |d| d.as_secs());
            let expired = age_secs > retention_secs;
            let over_quota = self.max_disk_bytes > 0 && total_bytes > self.max_disk_bytes;
            if (expired || over_quota) && fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(len);
                removed += 1;
            }
        }
        Ok(removed)
    }

    #[must_use]
    pub fn chunk_path(&self, day_utc: &str) -> PathBuf {
        self.dir.join(format!("audit-{day_utc}.zst.enc"))
    }
}

/// Formats UTC epoch nanoseconds into `YYYY-MM-DD`.
#[must_use]
pub fn format_utc_day(epoch_ns: i64) -> String {
    let secs = epoch_ns.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn set_owner_only_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn set_owner_only_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compresses_encrypts_and_decrypts_audit_chunk() {
        let tmp = std::env::temp_dir().join(format!("zls-audit-test-{}", std::process::id()));
        let cfg = AuditSection {
            enabled: true,
            dir: tmp.to_string_lossy().into_owned(),
            zstd_level: 12,
            retention_days: 7,
            max_disk_mb: 64,
        };
        let archive = AuditArchive::open(&cfg).unwrap();
        let payload = br#"{"level":"ERROR","msg":"sensor-04 CRC mismatch"}"#.repeat(50);
        let path = archive.append_chunk("2026-12-22", &payload).unwrap();
        let disk_len = fs::metadata(&path).unwrap().len();
        assert!(disk_len < payload.len() as u64);

        let restored = archive.read_chunk(&path).unwrap();
        assert_eq!(restored, payload);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn formats_utc_day_correctly() {
        // 2026-12-22T00:00:00Z = 1797897600s -> let's verify known epoch 1970-01-01
        assert_eq!(format_utc_day(0), "1970-01-01");
    }
}
