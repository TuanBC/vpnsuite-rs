//! How much may wait in the controller's channel.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use vpnsuite_backend::BackendEvent;
use vpnsuite_core_net::IpNet;

/// What may wait to be processed, so that an engine gone wild cannot fill the
/// memory: log lines and other events separately, so that a flood of lines does
/// not push out the events a connection needs.
pub(super) const MAX_WAITING_LOGS: usize = 5000;
pub(super) const MAX_WAITING_EVENTS: usize = 1000;
pub(super) const MAX_WAITING_BYTES: usize = 4 * 1024 * 1024;

/// Count and size of what waits in the channel.
#[derive(Default)]
pub(super) struct Queue {
    count: AtomicUsize,
    pub(super) bytes: AtomicUsize,
}

impl Queue {
    /// Whether there is room. If so, `size` is taken.
    fn take(&self, size: usize, max_count: usize) -> bool {
        if self.count.load(Ordering::Relaxed) >= max_count
            || self.bytes.load(Ordering::Relaxed) + size > MAX_WAITING_BYTES
        {
            return false;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(size, Ordering::Relaxed);
        true
    }

    fn release(&self, size: usize) {
        self.count.fetch_sub(1, Ordering::Relaxed);
        self.bytes.fetch_sub(size, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Waiting {
    pub(super) logs: Queue,
    pub(super) events: Queue,
}

impl Waiting {
    fn queue(&self, event: &BackendEvent) -> (&Queue, usize, usize) {
        match event {
            BackendEvent::Log(_) | BackendEvent::Note(..) => (&self.logs, size_of_event(event), MAX_WAITING_LOGS),
            _ => (&self.events, size_of_event(event), MAX_WAITING_EVENTS),
        }
    }

    /// The last event of a session is never refused.
    pub(super) fn admit(&self, event: &BackendEvent) -> bool {
        let (queue, size, max) = self.queue(event);
        let exit = matches!(event, BackendEvent::Exit(_));
        exit || queue.take(size, max)
    }

    pub(super) fn done(&self, event: &BackendEvent) {
        if !matches!(event, BackendEvent::Exit(_)) {
            let (queue, size, _) = self.queue(event);
            queue.release(size);
        }
    }
}

/// Roughly the memory an event holds, from what a server can make long.
pub(super) fn size_of_event(event: &BackendEvent) -> usize {
    let held = match event {
        BackendEvent::Log(text) | BackendEvent::Note(_, text) => text.len(),
        BackendEvent::Fatal(failure) => failure.message.len(),
        BackendEvent::Challenge { question, cookie } => question.text.len() + cookie.as_ref().map_or(0, |c| c.0.len()),
        BackendEvent::Connected { endpoint, transport, servers } => {
            endpoint.len() + transport.len() + servers.len() * size_of::<IpAddr>()
        }
        BackendEvent::Tunnel { config, .. } | BackendEvent::BringUp { config, .. } => {
            (config.routes.len() + config.excluded.len()) * size_of::<IpNet>()
        }
        BackendEvent::Resolve { host, .. } => host.len(),
        BackendEvent::OpenUrl { url } => url.0.len(),
        _ => 0,
    };
    held + size_of::<BackendEvent>()
}
