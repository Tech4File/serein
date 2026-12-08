//! Per-stream flow control for one QUIC connection (RFC 9000 §4.1).
//!
//! Connection-level accounting lives in [`crate::flow_control`]; this module is
//! the second, independent promise every QUIC endpoint makes:
//!
//! * **Inbound** — we advertise `initial_max_stream_data_uni` per stream and
//!   `initial_max_streams_uni` in total. A peer that sends past either bound has
//!   violated the transport contract, so the connection is closed instead of
//!   quietly buffering. Because this endpoint delivers frames to its owner
//!   immediately, "consumed" and "received" are the same thing, so the receive
//!   window is extended by one window as soon as half of it is used and a
//!   `MAX_STREAM_DATA` frame is queued — that is exactly the §4.1 advice.
//! * **Outbound** — the peer's `initial_max_stream_data_uni` and
//!   `initial_max_streams_uni` are the only credit we may spend, raised solely by
//!   `MAX_STREAM_DATA` and `MAX_STREAMS`, both of which may only grow. When a send
//!   does not fit we queue `STREAM_DATA_BLOCKED` / `STREAMS_BLOCKED` so the peer
//!   knows why the stream stopped (§4.1).
//!
//! Everything here is accounting: no payload is stored, no stream data is copied,
//! the per-stream map is bounded by [`MAX_TRACKED_STREAMS`], and every queue is
//! bounded so a hostile peer cannot grow memory through flow control.

use std::collections::{BTreeMap, BTreeSet};

/// Hard bound on per-stream state. Past this the connection is closed rather than
/// tracking more streams, so one peer can never expand our heap through streams.
pub const MAX_TRACKED_STREAMS: usize = 256;

/// Per-stream receive window advertised in `initial_max_stream_data_uni`.
pub const DEFAULT_STREAM_WINDOW: u64 = 1024 * 1024;

/// Peer-initiated unidirectional streams we accept before a `MAX_STREAMS` update.
pub const DEFAULT_MAX_STREAMS_UNI: u64 = 16;

/// Why per-stream flow control refused something.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamFlowError {
    /// The peer opened more streams than our advertised `initial_max_streams_uni`.
    StreamsExhausted { limit: u64, opened: u64 },
    /// The peer sent STREAM data past the per-stream limit we granted.
    StreamDataExceeded {
        stream_id: u64,
        limit: u64,
        needed: u64,
    },
    /// A `MAX_STREAM_DATA` frame tried to lower a stream's send limit (§4.1).
    PeerStreamLimitRegressed {
        stream_id: u64,
        current: u64,
        offered: u64,
    },
    /// A `MAX_STREAMS` frame tried to lower the stream count limit.
    PeerStreamsRegressed { current: u64, offered: u64 },
    /// The peer's transport parameters regressed on a repeat.
    PeerParameterRegressed,
    /// The per-stream table is full; the connection is closed, not grown.
    TooManyStreams { limit: usize },
    /// An offset + length that cannot be represented.
    OffsetOverflow { stream_id: u64 },
}

impl core::fmt::Display for StreamFlowError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StreamsExhausted { limit, opened } => write!(
                f,
                "peer opened {opened} streams but we advertised initial_max_streams_uni={limit}"
            ),
            Self::StreamDataExceeded {
                stream_id,
                limit,
                needed,
            } => write!(
                f,
                "stream {stream_id} needs offset {needed} but we granted {limit}"
            ),
            Self::PeerStreamLimitRegressed {
                stream_id,
                current,
                offered,
            } => write!(
                f,
                "peer lowered stream {stream_id} limit ({offered} < {current})"
            ),
            Self::PeerStreamsRegressed { current, offered } => {
                write!(f, "peer lowered its MAX_STREAMS ({offered} < {current})")
            }
            Self::PeerParameterRegressed => f.write_str("peer lowered a stream parameter"),
            Self::TooManyStreams { limit } => {
                write!(f, "per-stream state limit of {limit} reached")
            }
            Self::OffsetOverflow { stream_id } => {
                write!(f, "stream {stream_id} offset/length overflowed")
            }
        }
    }
}

impl std::error::Error for StreamFlowError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StreamState {
    /// Highest offset the peer has reached on this stream, plus one.
    received_end: u64,
    /// Receive window granted to the peer on this stream.
    granted: u64,
    /// Highest offset we have sent on this stream, plus one.
    sent_end: u64,
    /// Per-stream send credit the peer has given us.
    peer_granted: u64,
    /// Both sides finished with the stream.
    closed: bool,
}

/// Per-stream flow-control accounting for both directions of one connection.
#[derive(Clone, Debug)]
pub struct StreamFlowControl {
    local_window: u64,
    local_max_streams: u64,
    opened_by_peer: u64,
    peer_window: u64,
    peer_window_known: bool,
    peer_max_streams: u64,
    peer_max_streams_known: bool,
    opened_by_us: u64,
    streams: BTreeMap<u64, StreamState>,
    pending_max_stream_data: BTreeMap<u64, u64>,
    pending_max_streams: Option<u64>,
    /// Highest `MAX_STREAMS` value the peer has ever advertised. Only a value below this is a
    /// protocol violation; anything at or above it is a retransmission or a raise.
    peer_max_streams_advertised: u64,
    pending_stream_data_blocked: BTreeSet<u64>,
    pending_streams_blocked: bool,
}

impl StreamFlowControl {
    /// Create the accounting with the values we advertise to the peer. Nothing may
    /// be sent until the peer's parameters are validated.
    pub fn new(local_window: u64, local_max_streams: u64) -> Self {
        Self {
            local_window,
            local_max_streams,
            opened_by_peer: 0,
            peer_window: 0,
            peer_window_known: false,
            peer_max_streams: 0,
            peer_max_streams_known: false,
            opened_by_us: 0,
            streams: BTreeMap::new(),
            pending_max_stream_data: BTreeMap::new(),
            pending_max_streams: None,
            peer_max_streams_advertised: 0,
            pending_stream_data_blocked: BTreeSet::new(),
            pending_streams_blocked: false,
        }
    }

    /// Our advertised per-stream receive window.
    pub fn local_window(&self) -> u64 {
        self.local_window
    }

    /// Our current `MAX_STREAMS` limit for peer-initiated streams.
    pub fn local_max_streams(&self) -> u64 {
        self.local_max_streams
    }

    /// Peer-initiated streams we have accepted.
    pub fn opened_by_peer(&self) -> u64 {
        self.opened_by_peer
    }

    /// Per-stream send credit granted by the peer, once known.
    pub fn peer_window(&self) -> u64 {
        self.peer_window
    }

    /// Whether the peer's stream parameters have been learned from TLS.
    pub fn peer_known(&self) -> bool {
        self.peer_window_known && self.peer_max_streams_known
    }

    /// Streams we have opened towards the peer.
    /// How many streams the peer has allowed us to open, once it has told us.
    pub fn peer_max_streams(&self) -> u64 {
        self.peer_max_streams
    }

    pub fn opened_by_us(&self) -> u64 {
        self.opened_by_us
    }

    /// Per-stream send credit the peer has granted for one stream, if tracked.
    pub fn stream_peer_granted(&self, stream_id: u64) -> Option<u64> {
        self.streams.get(&stream_id).map(|state| state.peer_granted)
    }

    /// Highest offset-plus-one the peer has reached on one stream.
    pub fn stream_received_end(&self, stream_id: u64) -> Option<u64> {
        self.streams.get(&stream_id).map(|state| state.received_end)
    }

    /// Streams currently carrying state.
    pub fn tracked_streams(&self) -> usize {
        self.streams.len()
    }

    /// Read the peer's `initial_max_stream_data_uni` and `initial_max_streams_uni`
    /// once TLS has validated its transport parameters. Repeats are idempotent;
    /// a regression is a protocol violation, exactly like a shrinking frame.
    pub fn set_peer_parameters(
        &mut self,
        window: u64,
        max_streams: u64,
    ) -> Result<(), StreamFlowError> {
        if self.peer_window_known && window < self.peer_window {
            return Err(StreamFlowError::PeerParameterRegressed);
        }
        if self.peer_max_streams_known && max_streams < self.peer_max_streams {
            return Err(StreamFlowError::PeerParameterRegressed);
        }
        self.peer_window = window;
        self.peer_window_known = true;
        self.peer_max_streams = max_streams;
        self.peer_max_streams_known = true;
        // Streams that were created before the parameters were known only had the
        // zero-credit placeholder; give them the credit the peer actually granted.
        for state in self.streams.values_mut() {
            state.peer_granted = state.peer_granted.max(window);
        }
        self.pending_stream_data_blocked.clear();
        Ok(())
    }

    /// Charge inbound STREAM payload for one stream (RFC 9000 §4.1). Both the
    /// per-stream window and our stream-count limit are enforced before anything is
    /// handed to the owner, and a closed stream stays closed.
    pub fn on_received(
        &mut self,
        stream_id: u64,
        offset: u64,
        length: u64,
        fin: bool,
    ) -> Result<(), StreamFlowError> {
        let end = offset
            .checked_add(length)
            .ok_or(StreamFlowError::OffsetOverflow { stream_id })?;
        if !self.streams.contains_key(&stream_id) {
            if self.opened_by_peer >= self.local_max_streams {
                return Err(StreamFlowError::StreamsExhausted {
                    limit: self.local_max_streams,
                    opened: self.opened_by_peer.saturating_add(1),
                });
            }
            if self.streams.len() >= MAX_TRACKED_STREAMS {
                return Err(StreamFlowError::TooManyStreams {
                    limit: MAX_TRACKED_STREAMS,
                });
            }
            self.opened_by_peer = self.opened_by_peer.saturating_add(1);
            self.streams.insert(
                stream_id,
                StreamState {
                    received_end: 0,
                    granted: self.local_window,
                    sent_end: 0,
                    peer_granted: self.peer_window,
                    closed: false,
                },
            );
        }
        let state = self
            .streams
            .get_mut(&stream_id)
            .ok_or(StreamFlowError::TooManyStreams {
                limit: MAX_TRACKED_STREAMS,
            })?;
        if end > state.granted {
            return Err(StreamFlowError::StreamDataExceeded {
                stream_id,
                limit: state.granted,
                needed: end,
            });
        }
        state.received_end = state.received_end.max(end);
        // §4.1: extend the window once half of it is used, so the peer is never
        // starved and never told to wait.
        if state.received_end.saturating_mul(2) >= state.granted {
            state.granted = state.granted.saturating_add(self.local_window);
            self.pending_max_stream_data.insert(stream_id, state.granted);
        }
        if fin && !state.closed {
            state.closed = true;
            // A finished stream frees one slot for the peer (§4.1 MAX_STREAMS).
            self.local_max_streams = self.local_max_streams.saturating_add(1);
            self.pending_max_streams = Some(self.local_max_streams);
            self.streams.remove(&stream_id);
        }
        Ok(())
    }

    /// Charge outbound STREAM payload against the peer's per-stream window. The
    /// quota is only spent when the whole charge fits, so a refused send never
    /// partially spends the budget. A stream we have not opened yet must fit the
    /// peer's `initial_max_streams_uni`.
    pub fn try_send(
        &mut self,
        stream_id: u64,
        offset: u64,
        length: u64,
    ) -> Result<(), StreamFlowError> {
        let end = offset
            .checked_add(length)
            .ok_or(StreamFlowError::OffsetOverflow { stream_id })?;
        let known_window = if self.peer_window_known {
            self.peer_window
        } else {
            0
        };
        let new_stream = !self.streams.contains_key(&stream_id);
        if new_stream {
            if self.peer_max_streams_known && self.opened_by_us >= self.peer_max_streams {
                self.pending_streams_blocked = true;
                return Err(StreamFlowError::StreamsExhausted {
                    limit: self.peer_max_streams,
                    opened: self.opened_by_us.saturating_add(1),
                });
            }
            if self.streams.len() >= MAX_TRACKED_STREAMS {
                return Err(StreamFlowError::TooManyStreams {
                    limit: MAX_TRACKED_STREAMS,
                });
            }
            self.opened_by_us = self.opened_by_us.saturating_add(1);
            self.streams.insert(
                stream_id,
                StreamState {
                    received_end: 0,
                    granted: self.local_window,
                    sent_end: 0,
                    peer_granted: known_window,
                    closed: false,
                },
            );
        }
        let state = self
            .streams
            .get_mut(&stream_id)
            .ok_or(StreamFlowError::TooManyStreams {
                limit: MAX_TRACKED_STREAMS,
            })?;
        if end > state.peer_granted {
            self.pending_stream_data_blocked.insert(stream_id);
            return Err(StreamFlowError::StreamDataExceeded {
                stream_id,
                limit: state.peer_granted,
                needed: end,
            });
        }
        state.sent_end = state.sent_end.max(end);
        Ok(())
    }

    /// Apply a `MAX_STREAM_DATA` frame. The limit may only grow (§4.1).
    pub fn on_max_stream_data(
        &mut self,
        stream_id: u64,
        maximum: u64,
    ) -> Result<(), StreamFlowError> {
        if let Some(state) = self.streams.get_mut(&stream_id) {
            if maximum < state.peer_granted {
                return Err(StreamFlowError::PeerStreamLimitRegressed {
                    stream_id,
                    current: state.peer_granted,
                    offered: maximum,
                });
            }
            state.peer_granted = maximum;
            self.pending_stream_data_blocked.remove(&stream_id);
        } else if !self.peer_window_known || maximum > self.peer_window {
            // A frame for a stream we have not opened raises the default credit.
            self.peer_window = maximum;
            self.peer_window_known = true;
        }
        Ok(())
    }

    /// Apply a `MAX_STREAMS` frame. The limit may only grow.
    ///
    /// This is a monotonic counter, not an event: a retransmission, a duplicated frame or a
    /// frame that was raised and lowered by the sender's own accounting must never be treated
    /// as a violation. Only an explicit `MAX_STREAMS` that is lower than the last one *newly*
    /// advertised is a protocol error — a re-advertisement of anything the peer already
    /// promised is simply absorbed.
    pub fn on_max_streams(&mut self, maximum: u64) -> Result<(), StreamFlowError> {
        if maximum < self.peer_max_streams_advertised {
            return Err(StreamFlowError::PeerStreamsRegressed {
                current: self.peer_max_streams,
                offered: maximum,
            });
        }
        self.peer_max_streams_advertised = maximum;
        if maximum < self.peer_max_streams {
            return Err(StreamFlowError::PeerStreamsRegressed {
                current: self.peer_max_streams,
                offered: maximum,
            });
        }
        self.peer_max_streams = maximum;
        self.peer_max_streams_known = true;
        self.pending_streams_blocked = false;
        Ok(())
    }

    /// `MAX_STREAM_DATA` frames owed to the peer, oldest stream first.
    pub fn take_max_stream_data(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.pending_max_stream_data)
            .into_iter()
            .collect()
    }

    /// A `MAX_STREAMS` frame owed to the peer, if our limit grew.
    pub fn take_max_streams(&mut self) -> Option<u64> {
        self.pending_max_streams.take()
    }

    /// Streams for which a `STREAM_DATA_BLOCKED` frame is owed.
    pub fn take_stream_data_blocked(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.pending_stream_data_blocked)
            .into_iter()
            .collect()
    }

    /// Whether a `STREAMS_BLOCKED` frame is owed.
    pub fn take_streams_blocked(&mut self) -> bool {
        std::mem::take(&mut self.pending_streams_blocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_stream_data_is_capped_per_stream() {
        let mut flow = StreamFlowControl::new(1_000, 4);
        assert_eq!(flow.on_received(2, 0, 600, false), Ok(()));
        // Half the window is used, so one more window is granted and owed as a frame.
        assert_eq!(flow.take_max_stream_data(), vec![(2, 2_000)]);
        assert!(flow.take_max_stream_data().is_empty(), "queued once");
        // A gap does not grant extra room: the limit is on the highest offset.
        assert_eq!(
            flow.on_received(2, 2_001, 0, false),
            Err(StreamFlowError::StreamDataExceeded {
                stream_id: 2,
                limit: 2_000,
                needed: 2_001
            })
        );
        assert!(flow.on_received(2, u64::MAX, 2, false).is_err());
    }

    #[test]
    fn the_peer_cannot_open_more_streams_than_we_advertised() {
        let mut flow = StreamFlowControl::new(1_000, 2);
        assert_eq!(flow.on_received(2, 0, 1, false), Ok(()));
        assert_eq!(flow.on_received(6, 0, 1, false), Ok(()));
        assert_eq!(
            flow.on_received(10, 0, 1, false),
            Err(StreamFlowError::StreamsExhausted {
                limit: 2,
                opened: 3
            })
        );
        // Finishing one stream frees exactly one slot and owes a MAX_STREAMS frame.
        assert_eq!(flow.on_received(2, 1, 0, true), Ok(()));
        assert_eq!(flow.take_max_streams(), Some(3));
        assert_eq!(flow.on_received(10, 0, 1, false), Ok(()));
    }

    #[test]
    fn outbound_stream_data_needs_peer_credit_and_never_regresses() {
        let mut flow = StreamFlowControl::new(1_000, 4);
        // Unknown peer parameters mean no credit at all.
        assert!(flow.try_send(2, 0, 1).is_err());
        assert_eq!(
            flow.take_stream_data_blocked(),
            vec![2],
            "the peer is told why we stopped"
        );
        flow.set_peer_parameters(500, 1).unwrap();
        assert_eq!(flow.try_send(2, 0, 500), Ok(()));
        assert_eq!(
            flow.try_send(2, 500, 1),
            Err(StreamFlowError::StreamDataExceeded {
                stream_id: 2,
                limit: 500,
                needed: 501
            })
        );
        assert_eq!(flow.take_stream_data_blocked(), vec![2]);
        // MAX_STREAM_DATA opens the window, and may not close it again.
        flow.on_max_stream_data(2, 900).unwrap();
        assert_eq!(flow.try_send(2, 500, 400), Ok(()));
        assert_eq!(
            flow.on_max_stream_data(2, 899),
            Err(StreamFlowError::PeerStreamLimitRegressed {
                stream_id: 2,
                current: 900,
                offered: 899
            })
        );
        // A second stream needs a second stream slot.
        assert_eq!(
            flow.try_send(6, 0, 1),
            Err(StreamFlowError::StreamsExhausted {
                limit: 1,
                opened: 2
            })
        );
        flow.on_max_streams(2).unwrap();
        assert_eq!(flow.try_send(6, 0, 1), Ok(()));
        assert_eq!(
            flow.on_max_streams(1),
            Err(StreamFlowError::PeerStreamsRegressed {
                current: 2,
                offered: 1
            })
        );
    }

    #[test]
    fn per_stream_state_stays_bounded() {
        let mut flow = StreamFlowControl::new(1_000, u64::MAX);
        for index in 0..MAX_TRACKED_STREAMS as u64 {
            let stream_id = 2 + index * 4;
            assert!(flow.on_received(stream_id, 0, 1, false).is_ok());
        }
        assert_eq!(flow.tracked_streams(), MAX_TRACKED_STREAMS);
        assert_eq!(
            flow.on_received(2 + MAX_TRACKED_STREAMS as u64 * 4, 0, 1, false),
            Err(StreamFlowError::TooManyStreams {
                limit: MAX_TRACKED_STREAMS
            })
        );
    }

    #[test]
    fn peer_parameters_may_not_regress() {
        let mut flow = StreamFlowControl::new(1_000, 4);
        flow.set_peer_parameters(4_000, 8).unwrap();
        flow.set_peer_parameters(4_000, 8).unwrap();
        assert_eq!(
            flow.set_peer_parameters(3_999, 8),
            Err(StreamFlowError::PeerParameterRegressed)
        );
        assert_eq!(
            flow.set_peer_parameters(4_000, 7),
            Err(StreamFlowError::PeerParameterRegressed)
        );
        assert!(flow.peer_known());
    }

    #[test]
    fn max_streams_is_monotonic_and_a_withdrawal_is_refused() {
        let mut flow = StreamFlowControl::new(1_000, 1);
        // Re-advertising the same value is idempotent — this is what a peer's own accounting
        // or a repeat frame looks like, and it must never fail a call.
        flow.on_max_streams(9).unwrap();
        flow.on_max_streams(9).unwrap();
        // A raise grows the credit. (Stream 6 still needs its own per-stream window, which is
        // what `MAX_STREAM_DATA` carries; this test is only about the stream-count limit.)
        flow.on_max_streams(12).unwrap();
        // RFC 9000 §4.6: a peer may never reduce a limit it already granted.
        assert_eq!(flow.on_max_streams(1), Err(StreamFlowError::PeerStreamsRegressed {
            current: 12,
            offered: 1,
        }));
        // ...and the refusal leaves the granted credit intact.
        assert_eq!(flow.peer_max_streams(), 12);
    }
}
