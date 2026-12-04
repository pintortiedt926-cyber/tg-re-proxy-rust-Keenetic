//! Bounded replay history and long-poll capacity rotation for Cloudflare HTTP/2 channels.
//!
//! Pure state machine isolated from async I/O so every edge case from upstream
//! `tg_re_proxy/tests/test_cf_h2.py` can be tested deterministically:
//! - Plaintext/handshake packets (`auth_key_id == 0x00*8`) are **never** stored or replayed.
//! - Packets larger than `REPLAY_HISTORY_BYTES` (`64 KiB`) are never retained.
//! - Changing `auth_key_id` (`body[..8]`) flushes previous replay history.
//! - Unsent uploads (`sent_since` not yet recorded) are never duplicated or cancelled.
//! - Active response body downloads (`receiving`) pause recovery and are protected from eviction.
//! - Distinct replies (`reply[..24]`) reset the packet's attempt counter; duplicate replies do not.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::protocol::native_frame::is_plaintext_mtproto;

/// Unique request identifier within an [`crate::transport::cf_h2::HttpChannel`].
pub type ReqId = u64;

/// Maximum retained bytes per channel replay history (`64 KiB`).
pub const REPLAY_HISTORY_BYTES: usize = 64 * 1024;
/// Maximum retained encrypted packets per channel replay history.
pub const REPLAY_HISTORY_PACKETS: usize = 16;
/// Maximum simultaneous in-flight replay requests per channel.
pub const MAX_CHANNEL_REPLAYS: usize = 2;
/// Maximum replay attempts per packet without receiving a distinct reply.
pub const REPLAY_MAX_ATTEMPTS: u32 = 3;

/// Timing knobs governing bounded replay (overridable in fast unit/wire tests).
#[derive(Clone, Copy, Debug)]
pub struct ReplayTiming {
    /// Idle pause after progress before replaying the latest idle receiver packet.
    pub idle: Duration,
    /// Minimum elapsed time after `upload_complete` before a pending request is overdue.
    pub request: Duration,
    /// Periodic recovery tick interval.
    pub check: Duration,
    /// Maximum age of a packet eligible for replay.
    pub max_age: Duration,
    /// Minimum age of a pending replay slot before it may be cancelled and replaced.
    pub slot: Duration,
    /// Minimum delay between consecutive replay attempts for the same packet.
    pub retry: Duration,
}

impl Default for ReplayTiming {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(1),
            request: Duration::from_secs(3),
            check: Duration::from_millis(250),
            max_age: Duration::from_secs(30),
            slot: Duration::from_secs(30),
            retry: Duration::from_secs(2),
        }
    }
}

/// Action selected by [`ReplayTracker::next_recovery_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryAction {
    /// Optional stuck replay request ID to cancel before dispatching the new replay.
    pub cancel_first: Option<ReqId>,
    /// Exact encrypted MTProto packet body to replay.
    pub body: Bytes,
}

#[derive(Debug)]
struct ReplayPacket {
    sent_at: Instant,
    body: Bytes,
    sequence: u64,
    attempts: u32,
    last_attempt_at: Option<Instant>,
    pending_replay: Option<ReqId>,
    originals: HashSet<ReqId>,
    retired: bool,
    reply_id: Option<[u8; 24]>,
}

impl ReplayPacket {
    fn replayed(&self) -> bool {
        self.last_attempt_at.is_some() || self.attempts > 0
    }
}

/// Per-channel replay and overdue-capacity state machine.
#[derive(Debug)]
pub struct ReplayTracker {
    timing: ReplayTiming,
    next_sequence: u64,
    replay_key: Option<[u8; 8]>,
    history: Vec<ReplayPacket>,
    pending: HashSet<ReqId>,
    replay_pending: HashSet<ReqId>,
    sent_since: HashMap<ReqId, Instant>,
    receiving: HashSet<ReqId>,
    last_progress: Instant,
}

impl ReplayTracker {
    /// Creates a new tracker initialized at `now`.
    #[must_use]
    pub fn new(timing: ReplayTiming, now: Instant) -> Self {
        Self {
            timing,
            next_sequence: 0,
            replay_key: None,
            history: Vec::new(),
            pending: HashSet::new(),
            replay_pending: HashSet::new(),
            sent_since: HashMap::new(),
            receiving: HashSet::new(),
            last_progress: now,
        }
    }

    /// Returns the number of requests currently receiving HTTP response bodies.
    #[must_use]
    pub fn receiving_count(&self) -> usize {
        self.receiving.len()
    }

    /// Returns the oldest `sent_since` timestamp among pending uploaded requests.
    #[must_use]
    pub fn oldest_sent(&self) -> Option<Instant> {
        self.sent_since.values().copied().min()
    }

    /// Records a newly started original (native) request.
    ///
    /// Plaintext packets (`body[..8] == 0`) and packets exceeding `REPLAY_HISTORY_BYTES`
    /// are tracked in `pending` but **never** stored in replay history.
    pub fn start_original(&mut self, id: ReqId, body: &Bytes, now: Instant) {
        self.pending.insert(id);
        self.next_sequence += 1;
        if body.len() < 8 || is_plaintext_mtproto(body) {
            return;
        }
        let key: [u8; 8] = body[..8].try_into().expect("checked len >= 8");
        if self.replay_key != Some(key) {
            self.history.clear();
            self.replay_key = Some(key);
        }
        if body.len() > REPLAY_HISTORY_BYTES {
            return;
        }
        if let Some(pkt) = self.history.iter_mut().find(|e| e.body == *body) {
            pkt.originals.insert(id);
        } else {
            let mut originals = HashSet::new();
            originals.insert(id);
            self.history.push(ReplayPacket {
                sent_at: now,
                body: body.clone(),
                sequence: self.next_sequence,
                attempts: 0,
                last_attempt_at: None,
                pending_replay: None,
                originals,
                retired: false,
                reply_id: None,
            });
        }
        self.trim_history(now);
    }

    /// Validates and records a replay request for `body`. Returns `false` if the
    /// packet is no longer eligible (expired, already pending replay, backpressure, etc.).
    pub fn start_replay(
        &mut self,
        id: ReqId,
        body: &Bytes,
        now: Instant,
        native_backpressure: bool,
    ) -> bool {
        let Some(idx) = self.history.iter().position(|e| e.body == *body) else {
            return false;
        };
        if self.history[idx].pending_replay.is_some()
            || !self.is_replay_due(idx, now, native_backpressure)
        {
            return false;
        }
        self.pending.insert(id);
        self.replay_pending.insert(id);
        let pkt = &mut self.history[idx];
        pkt.attempts += 1;
        pkt.last_attempt_at = Some(now);
        pkt.pending_replay = Some(id);
        true
    }

    /// Marks that request `id`'s full HTTP/2 body finished uploading at `now`.
    pub fn mark_upload_complete(&mut self, id: ReqId, now: Instant) {
        if self.pending.contains(&id) {
            self.sent_since.insert(id, now);
        }
    }

    /// Marks that response headers arrived for request `id` at `now`.
    pub fn mark_response_started(&mut self, id: ReqId, now: Instant) {
        if self.pending.contains(&id) {
            self.receiving.insert(id);
            self.last_progress = now;
        }
    }

    /// Updates `last_progress` when response body bytes arrive or finish writing natively.
    pub fn mark_progress(&mut self, now: Instant) {
        self.last_progress = now;
    }

    /// Records a non-empty completed reply for request `id`.
    /// A distinct 24-byte reply prefix refreshes `attempts` back to `0`.
    pub fn record_reply(&mut self, id: ReqId, reply: &[u8], now: Instant) {
        self.last_progress = now;
        if reply.is_empty() {
            return;
        }
        let mut rid = [0u8; 24];
        let copy_len = reply.len().min(24);
        rid[..copy_len].copy_from_slice(&reply[..copy_len]);
        if let Some(pkt) = self
            .history
            .iter_mut()
            .find(|e| e.originals.contains(&id) || e.pending_replay == Some(id))
        {
            if pkt.reply_id != Some(rid) {
                pkt.reply_id = Some(rid);
                pkt.attempts = 0;
            }
        }
    }

    /// Clears tracking state when request `id` finishes or is cancelled.
    pub fn finish_request(&mut self, id: ReqId) {
        self.pending.remove(&id);
        self.sent_since.remove(&id);
        self.replay_pending.remove(&id);
        self.receiving.remove(&id);
        for pkt in &mut self.history {
            pkt.originals.remove(&id);
            if pkt.pending_replay == Some(id) {
                pkt.pending_replay = None;
            }
        }
    }

    /// Selects an overdue request to cancel when freeing upload capacity.
    ///
    /// Prefers overdue replay requests first, then oldest overdue retained encrypted
    /// originals (marking the entry `retired` so recovery replays it later).
    /// Never selects an unsent upload, a receiving body, a plaintext packet, or an
    /// unretained oversized packet.
    pub fn pick_capacity_victim(&mut self, now: Instant) -> Option<ReqId> {
        let mut pairs: Vec<(ReqId, Instant)> =
            self.sent_since.iter().map(|(&id, &t)| (id, t)).collect();
        pairs.sort_by_key(|&(id, sent)| (!self.replay_pending.contains(&id), sent));

        for (id, sent) in pairs {
            if self.receiving.contains(&id)
                || now.saturating_duration_since(sent) < self.timing.request
            {
                continue;
            }
            if self.replay_pending.contains(&id) {
                self.sent_since.remove(&id);
                return Some(id);
            }
            if let Some(pkt) = self.history.iter_mut().find(|e| e.originals.contains(&id)) {
                if now.saturating_duration_since(pkt.sent_at) <= self.timing.max_age {
                    pkt.retired = true;
                    self.sent_since.remove(&id);
                    return Some(id);
                }
            }
        }
        None
    }

    /// Computes the highest-priority bounded replay action due at `now`, if any.
    #[must_use]
    pub fn next_recovery_action(
        &self,
        now: Instant,
        native_backpressure: bool,
    ) -> Option<RecoveryAction> {
        if native_backpressure || self.history.is_empty() {
            return None;
        }
        let mut indices: Vec<usize> = (0..self.history.len()).collect();
        indices.sort_by_key(|&i| {
            let overdue = self.overdue_original(&self.history[i], now);
            let seq = self.history[i].sequence;
            (!overdue, if overdue { seq as i128 } else { -(seq as i128) })
        });

        for idx in indices {
            if !self.is_replay_due(idx, now, native_backpressure) {
                continue;
            }
            let entry = &self.history[idx];
            let mut replace = entry.pending_replay;
            if replace.is_none() && self.replay_pending.len() >= MAX_CHANNEL_REPLAYS {
                replace = self
                    .replay_pending
                    .iter()
                    .copied()
                    .find(|id| !self.receiving.contains(id));
                replace?;
            }
            if let Some(rep_id) = replace {
                let sent = self.sent_since.get(&rep_id).copied();
                if self.receiving.contains(&rep_id)
                    || sent.is_none_or(|t| now.saturating_duration_since(t) < self.timing.slot)
                {
                    continue;
                }
            }
            return Some(RecoveryAction {
                cancel_first: replace,
                body: entry.body.clone(),
            });
        }
        None
    }

    /// Clears all state on channel close.
    pub fn clear(&mut self) {
        self.history.clear();
        self.pending.clear();
        self.replay_pending.clear();
        self.sent_since.clear();
        self.receiving.clear();
    }

    fn overdue_original(&self, entry: &ReplayPacket, now: Instant) -> bool {
        entry.retired
            || entry.originals.iter().any(|id| {
                !self.receiving.contains(id)
                    && self
                        .sent_since
                        .get(id)
                        .is_some_and(|&t| now.saturating_duration_since(t) >= self.timing.request)
            })
    }

    fn is_replay_due(&self, idx: usize, now: Instant, native_backpressure: bool) -> bool {
        let entry = &self.history[idx];
        let is_latest = idx + 1 == self.history.len();
        if now
            .checked_duration_since(entry.sent_at)
            .is_none_or(|age| age > self.timing.max_age)
        {
            return false;
        }
        let limit = if !entry.originals.is_empty() || entry.retired || is_latest {
            REPLAY_MAX_ATTEMPTS
        } else {
            0
        };
        if entry.attempts >= limit || native_backpressure {
            return false;
        }
        if entry.originals.iter().any(|id| self.receiving.contains(id)) {
            return false;
        }
        if entry
            .pending_replay
            .is_some_and(|id| self.receiving.contains(&id))
        {
            return false;
        }
        if entry.replayed()
            && entry
                .last_attempt_at
                .is_some_and(|t| now.saturating_duration_since(t) < self.timing.retry)
        {
            return false;
        }
        if self.overdue_original(entry, now) {
            return true;
        }
        if !is_latest
            || self
                .pending
                .iter()
                .any(|&id| Some(id) != entry.pending_replay)
        {
            return false;
        }
        if entry.replayed() && now.saturating_duration_since(self.last_progress) < self.timing.idle
        {
            return false;
        }
        true
    }

    fn trim_history(&mut self, now: Instant) {
        let mut retained: usize = self.history.iter().map(|e| e.body.len()).sum();
        while self.history.len() > REPLAY_HISTORY_PACKETS || retained > REPLAY_HISTORY_BYTES {
            let victim_idx = self
                .history
                .iter()
                .position(|e| {
                    e.originals.is_empty()
                        && !(e.retired
                            && e.attempts < REPLAY_MAX_ATTEMPTS
                            && now.saturating_duration_since(e.sent_at) <= self.timing.max_age)
                })
                .unwrap_or(0);
            let removed = self.history.remove(victim_idx);
            retained -= removed.body.len();
        }
    }
}
