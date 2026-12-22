use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use interprocess::local_socket::{
    GenericFilePath, GenericNamespaced, ListenerOptions, Stream, ToFsName, ToNsName,
    prelude::*,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use zerologstream_core::parser::build_log_entry;
use zerologstream_core::{BoundedRingBuffer, SourceKind};

/// Framed binary snapshot sent from `--daemon` to `--attach` clients.
#[derive(Debug, Serialize, Deserialize)]
pub struct IpcSnapshot {
    pub lines: Vec<(u16, i64, Vec<u8>)>,
    pub source_names: Vec<(String, SourceKind)>,
}

fn socket_name() -> Result<interprocess::local_socket::Name<'static>> {
    if GenericNamespaced::is_supported() {
        Ok("zerologstream.sock".to_ns_name::<GenericNamespaced>()?)
    } else {
        Ok("/tmp/zerologstream.sock".to_fs_name::<GenericFilePath>()?)
    }
}

/// Starts the IPC snapshot server for `--attach` clients using non-blocking drop-oldest framing.
pub fn spawn_ipc_server(store: Arc<RwLock<BoundedRingBuffer>>, cancel: CancellationToken) {
    std::thread::spawn(move || {
        #[cfg(unix)]
        let _ = std::fs::remove_file("/tmp/zerologstream.sock");

        let Ok(name) = socket_name() else { return };
        let Ok(listener) = ListenerOptions::new().name(name).create_sync() else {
            return;
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                "/tmp/zerologstream.sock",
                std::fs::Permissions::from_mode(0o600),
            );
        }

        while !cancel.is_cancelled() {
            if let Ok(mut conn) = listener.accept() {
                let snap = {
                    let guard = store.read();
                    let source_names = guard
                        .sources()
                        .iter()
                        .map(|s| (s.name.to_string(), s.kind))
                        .collect();
                    let lines = guard
                        .entries()
                        .iter()
                        .rev()
                        .take(500)
                        .rev()
                        .map(|e| (e.source_id, e.ingest_ts_ns, e.raw.to_vec()))
                        .collect();
                    IpcSnapshot {
                        lines,
                        source_names,
                    }
                };
                if let Ok(bytes) = postcard::to_allocvec(&snap) {
                    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                    let _ = conn.write_all(&len.to_le_bytes());
                    let _ = conn.write_all(&bytes);
                    let _ = conn.flush();
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
}

/// Connects as an `--attach` client and hydrates the local TUI ring buffer from the daemon.
///
/// # Errors
/// Returns an error if no running daemon IPC socket is found.
pub fn fetch_daemon_snapshot(store: &Arc<RwLock<BoundedRingBuffer>>) -> Result<()> {
    let name = socket_name()?;
    let mut conn = Stream::connect(name)?;
    let mut len_buf = [0_u8; 4];
    conn.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut payload = vec![0_u8; len.min(32 * 1024 * 1024)];
    conn.read_exact(&mut payload)?;

    let snap: IpcSnapshot = postcard::from_bytes(&payload)?;
    let mut guard = store.write();
    for (name, kind) in snap.source_names {
        guard.register_source(name, kind);
    }
    for (src_id, ts, raw) in snap.lines {
        let id = guard.allocate_id();
        guard.push(build_log_entry(id, ts, src_id, Bytes::from(raw)));
    }
    Ok(())
}
