//! Отдельный сервер внутри моста: тот же [`crate::VectServer`], что у
//! `--headless`, за трубой в памяти. Создаётся, когда GUI нет впервые, и
//! живёт до EOF stdin.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rmcp::ServiceExt as _;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream, WriteHalf};
use tokio::task::JoinHandle;

use super::{Bridge, lock};

/// Буфер трубы в каждую сторону.
const PIPE: usize = 1 << 20;

pub(super) struct Local {
    writer: tokio::sync::Mutex<WriteHalf<DuplexStream>>,
    /// Сервер уже видел `initialize` (клиента или повтор).
    greeted: AtomicBool,
    /// Чтение ответов сервера → stdout; кончается с сервером.
    reader: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Local {
    async fn write(&self, line: &str) {
        let mut w = self.writer.lock().await;
        let _ = w.write_all(line.as_bytes()).await;
        let _ = w.write_all(b"\n").await;
        let _ = w.flush().await;
    }

    /// EOF серверу и дождаться, пока он допишет свои ответы.
    pub(super) async fn shutdown(&self) {
        let _ = self.writer.lock().await.shutdown().await;
        let reader = lock(&self.reader).take();
        if let Some(reader) = reader {
            let _ = tokio::time::timeout(Duration::from_secs(5), reader).await;
        }
    }
}

impl Bridge {
    /// Встроенный сервер — создать при первой нужде; если клиент уже прошёл
    /// рукопожатие, а сервер его не видел, — повторить его.
    pub(super) async fn attach_local(self: &Arc<Self>) -> &Local {
        let local = self.local.get_or_init(|| async { self.spawn_local() }).await;
        let (init, initialized) = {
            let h = lock(&self.hello);
            (h.answered.then(|| h.init.clone()).flatten(), h.initialized.clone())
        };
        if let Some(init) = init
            && !local.greeted.swap(true, Ordering::AcqRel)
        {
            local.write(&self.replayed(&init)).await;
            if let Some(n) = initialized {
                local.write(&n).await;
            }
        }
        local
    }

    fn spawn_local(self: &Arc<Self>) -> Local {
        let (ours, theirs) = tokio::io::duplex(PIPE);
        let server = (self.local_server)();
        tokio::spawn(async move {
            match server.serve(theirs).await {
                Ok(running) => {
                    let _ = running.waiting().await;
                }
                Err(e) => tracing::warn!("the standalone server inside the bridge: {e}"),
            }
        });
        let (rd, wr) = tokio::io::split(ours);
        let me = Arc::clone(self);
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    me.emit(&line).await;
                }
            }
        });
        Local {
            writer: tokio::sync::Mutex::new(wr),
            greeted: AtomicBool::new(false),
            reader: std::sync::Mutex::new(Some(reader)),
        }
    }

    /// Строку — встроенному серверу (ответ придёт через чтение трубы).
    pub(super) async fn to_local(self: &Arc<Self>, line: &str, msg: &Value) {
        let local = self.attach_local().await;
        if msg.get("method").and_then(Value::as_str) == Some("initialize") {
            local.greeted.store(true, Ordering::Release);
            lock(&self.hello).answered = true;
        }
        local.write(line).await;
    }
}
