use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_CAPACITY: usize = 200;
const MAX_MESSAGE_CHARS: usize = 200;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct EventEntry {
    pub timestamp_ms: u64,
    pub level: &'static str,
    pub category: &'static str,
    pub message: String,
}

#[derive(Clone)]
pub struct EventLog {
    capacity: usize,
    entries: Arc<Mutex<VecDeque<EventEntry>>>,
}

impl Default for EventLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl EventLog {
    pub fn with_capacity(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        Self {
            capacity: bounded,
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(bounded))),
        }
    }

    pub fn record(&self, level: &'static str, category: &'static str, message: impl AsRef<str>) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let sanitized: String = message
            .as_ref()
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(MAX_MESSAGE_CHARS)
            .collect();
        let entry = EventEntry {
            timestamp_ms,
            level,
            category,
            message: sanitized,
        };
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn recent(&self) -> Vec<EventEntry> {
        self.entries
            .lock()
            .map(|guard| guard.iter().rev().cloned().collect())
            .unwrap_or_default()
    }
}

/// Map any request path to a fixed privacy-safe route category.
/// Never include vault IDs, snapshot digests, tokens, or raw URLs in logs.
pub fn route_category(path: &str) -> &'static str {
    if path.starts_with("/v1/enroll/") {
        "enroll"
    } else if path == "/v1/pair" {
        "pair"
    } else if path == "/v1/backups" || path.starts_with("/v1/backups/") {
        "backups"
    } else if path.starts_with("/v1/relay/") {
        "relay"
    } else if path == "/v1/stream" {
        "stream"
    } else if path == "/v1/appearance" {
        "appearance"
    } else if path == "/v1/remote-access" {
        "remote-access"
    } else if path.starts_with("/v1/manage/") || path == "/v1/hub-name" {
        "manage"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_entries_when_full() {
        let log = EventLog::with_capacity(3);
        for index in 0..5 {
            log.record("info", "test", format!("event-{index}"));
        }
        let entries = log.recent();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].message, "event-4");
        assert_eq!(entries[1].message, "event-3");
        assert_eq!(entries[2].message, "event-2");
    }

    #[test]
    fn messages_are_bounded_and_stripped_of_control_characters() {
        let log = EventLog::with_capacity(4);
        let raw = format!("hello\r\nworld\t{}", "x".repeat(300));
        log.record("warn", "gateway", raw);
        let entry = &log.recent()[0];
        assert_eq!(entry.message.chars().count(), MAX_MESSAGE_CHARS);
        assert!(!entry.message.contains('\n'));
        assert!(!entry.message.contains('\r'));
        assert!(!entry.message.contains('\t'));
    }

    #[test]
    fn route_category_redacts_identifiers_and_unknown_paths() {
        assert_eq!(route_category("/v1/backups/abcdef1234567890"), "backups");
        assert_eq!(route_category("/v1/relay/secret-mailbox-id"), "relay");
        assert_eq!(route_category("/v1/enroll/request"), "enroll");
        assert_eq!(route_category("/v1/pair"), "pair");
        assert_eq!(route_category("/v1/remote-access"), "remote-access");
        assert_eq!(route_category("/v1/appearance"), "appearance");
        assert_eq!(route_category("/unexpected?token=secret"), "other");
    }
}
