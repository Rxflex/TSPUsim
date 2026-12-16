//! A Unix datagram socket that takes link commands while `inline` runs:
//! `link-down`, `restore` or `degrade 0.9`, one per datagram.
//!
//! A thread receives them and stamps each with its arrival time, so a
//! command takes effect when it was sent even if no packet arrives soon.

use anyhow::{Context, Result};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tspu_core::device::LinkCommand;

type Inbox = Arc<Mutex<Vec<(LinkCommand, Duration)>>>;

pub struct Control {
    inbox: Inbox,
    path: PathBuf,
}

impl Control {
    pub fn bind(path: &Path, start: Instant) -> Result<Self> {
        let _ = std::fs::remove_file(path);
        let socket = UnixDatagram::bind(path).with_context(|| format!("cannot bind {}", path.display()))?;
        let inbox = Inbox::default();
        let sink = Arc::clone(&inbox);
        thread::spawn(move || {
            let mut buf = [0u8; 256];
            while let Ok(n) = socket.recv(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]);
                match text.trim().parse() {
                    Ok(command) => sink.lock().expect("inbox lock").push((command, start.elapsed())),
                    Err(e) => eprintln!("control: {e}"),
                }
            }
        });
        Ok(Self { inbox, path: path.to_owned() })
    }

    /// Commands received since the last call, with their arrival times.
    pub fn pending(&self) -> Vec<(LinkCommand, Duration)> {
        std::mem::take(&mut *self.inbox.lock().expect("inbox lock"))
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
