//! Bounded QUIC bidirectional stream credit and final-size accounting.
//! This is separate from the unidirectional control-stream accounting: QUIC
//! advertises separate counts and directional initial stream windows.
use std::collections::BTreeMap;

const MAX_TRACKED: usize = 1024;
const MAX_VARINT: u64 = (1u64 << 62) - 1;
const MAX_STREAM_COUNT: u64 = 1u64 << 60;
pub const DEFAULT_MAX_BIDI: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BidiError {
    InvalidStream,
    UnopenedLocalStream,
    StreamLimit,
    WindowExceeded,
    FinalSize,
    Overflow,
    Capacity,
}

#[derive(Debug, Clone)]
struct Stream {
    received: u64,
    sent: u64,
    receive_limit: u64,
    send_limit: u64,
    receive_final: Option<u64>,
    send_final: Option<u64>,
    credit_returned: bool,
    received_reset: bool,
}

#[derive(Debug, Clone)]
pub struct BidiFlow {
    is_client: bool,
    local_window: u64,
    local_max_streams: u64,
    peer_local_window: u64,
    peer_remote_window: u64,
    peer_max_streams: u64,
    peer_known: bool,
    streams: BTreeMap<u64, Stream>,
    pending_window: BTreeMap<u64, u64>,
    pending_max: Option<u64>,
}

impl BidiFlow {
    pub fn new(is_client: bool, window: u64, max_streams: u64) -> Self {
        Self {
            is_client,
            local_window: window,
            local_max_streams: max_streams,
            peer_local_window: 0,
            peer_remote_window: 0,
            peer_max_streams: 0,
            peer_known: false,
            streams: BTreeMap::new(),
            pending_window: BTreeMap::new(),
            pending_max: None,
        }
    }
    pub fn received_end(&self, id: u64) -> u64 {
        self.streams.get(&id).map_or(0, |stream| stream.received)
    }
    pub fn sent_end(&self, id: u64) -> u64 {
        self.streams.get(&id).map_or(0, |stream| stream.sent)
    }
    pub fn peer_known(&self) -> bool {
        self.peer_known
    }
    /// `peer_local` limits streams initiated by the peer; `peer_remote` limits
    /// streams initiated by us (RFC 9000 transport parameter naming).
    pub fn set_peer(
        &mut self,
        peer_local: u64,
        peer_remote: u64,
        max_streams: u64,
    ) -> Result<(), BidiError> {
        if max_streams > MAX_STREAM_COUNT || peer_local > MAX_VARINT || peer_remote > MAX_VARINT {
            return Err(BidiError::Overflow);
        }
        if self.peer_known {
            // Transport parameters are immutable, not a flow-control update.
            if (peer_local, peer_remote, max_streams)
                != (
                    self.peer_local_window,
                    self.peer_remote_window,
                    self.peer_max_streams,
                )
            {
                return Err(BidiError::InvalidStream);
            }
            return Ok(());
        }
        self.peer_local_window = peer_local;
        self.peer_remote_window = peer_remote;
        self.peer_max_streams = max_streams;
        self.peer_known = true;
        Ok(())
    }
    fn local_initiated(&self, id: u64) -> Result<bool, BidiError> {
        if id > MAX_VARINT || id & 2 != 0 {
            return Err(BidiError::InvalidStream);
        }
        Ok((id & 1 == 0) == self.is_client)
    }
    fn ensure(&mut self, id: u64, receiving: bool) -> Result<(), BidiError> {
        let local = self.local_initiated(id)?;
        if self.streams.contains_key(&id) {
            return Ok(());
        }
        if local && receiving {
            return Err(BidiError::UnopenedLocalStream);
        }
        let ordinal = id / 4 + 1;
        if local && (!self.peer_known || ordinal > self.peer_max_streams)
            || !local && ordinal > self.local_max_streams
        {
            return Err(BidiError::StreamLimit);
        }
        if self.streams.len() >= MAX_TRACKED {
            return Err(BidiError::Capacity);
        }
        self.streams.insert(
            id,
            Stream {
                received: 0,
                sent: 0,
                receive_limit: self.local_window,
                send_limit: if local {
                    self.peer_remote_window
                } else {
                    self.peer_local_window
                },
                receive_final: None,
                send_final: None,
                credit_returned: false,
                received_reset: false,
            },
        );
        Ok(())
    }
    fn end(offset: u64, length: u64) -> Result<u64, BidiError> {
        let end = offset.checked_add(length).ok_or(BidiError::Overflow)?;
        if end > MAX_VARINT {
            return Err(BidiError::Overflow);
        }
        Ok(end)
    }
    pub fn received(
        &mut self,
        id: u64,
        offset: u64,
        length: u64,
        fin: bool,
    ) -> Result<(), BidiError> {
        let end = Self::end(offset, length)?;
        self.ensure(id, true)?;
        let s = self.streams.get_mut(&id).ok_or(BidiError::InvalidStream)?;
        if end > s.receive_limit {
            return Err(BidiError::WindowExceeded);
        }
        if s.receive_final.is_some_and(|f| end > f || fin && end != f) || fin && end < s.received {
            return Err(BidiError::FinalSize);
        }
        s.received = s.received.max(end);
        if fin {
            s.receive_final = Some(end);
        }
        if s.receive_final.is_none() && s.received.saturating_mul(2) >= s.receive_limit {
            s.receive_limit = s
                .receive_limit
                .saturating_add(self.local_window)
                .min(MAX_VARINT);
            self.pending_window.insert(id, s.receive_limit);
        }
        self.maybe_return_credit(id);
        Ok(())
    }
    pub fn reset_received(&mut self, id: u64, final_size: u64) -> Result<(), BidiError> {
        self.received(id, final_size, 0, true)?;
        self.streams
            .get_mut(&id)
            .ok_or(BidiError::InvalidStream)?
            .received_reset = true;
        Ok(())
    }
    pub fn was_reset(&self, id: u64) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|stream| stream.received_reset)
    }
    pub fn send(&mut self, id: u64, offset: u64, length: u64, fin: bool) -> Result<(), BidiError> {
        let end = Self::end(offset, length)?;
        self.ensure(id, false)?;
        let s = self.streams.get_mut(&id).ok_or(BidiError::InvalidStream)?;
        if end > s.send_limit {
            return Err(BidiError::WindowExceeded);
        }
        if s.send_final.is_some_and(|f| end > f || fin && end != f) || fin && end < s.sent {
            return Err(BidiError::FinalSize);
        }
        s.sent = s.sent.max(end);
        if fin {
            s.send_final = Some(end);
        }
        self.maybe_return_credit(id);
        Ok(())
    }
    fn maybe_return_credit(&mut self, id: u64) {
        let local = match self.local_initiated(id) {
            Ok(v) => v,
            Err(_) => return,
        };
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        // A FIN can precede missing bytes; application stream reassembly handles
        // gaps, but do not return a peer stream slot solely on an out-of-order FIN.
        // Credit is conservatively retained until the owner explicitly retires it.
        if local {
            s.credit_returned = true;
        }
    }
    /// Retire a peer stream only when its reassembler and sender confirm both
    /// directions are complete; retain a tombstone for late retransmissions.
    pub fn retire_peer_stream(&mut self, id: u64) -> Result<(), BidiError> {
        if self.local_initiated(id)? {
            return Err(BidiError::InvalidStream);
        }
        let s = self.streams.get_mut(&id).ok_or(BidiError::InvalidStream)?;
        if s.send_final.is_none() || s.receive_final.is_none() {
            return Err(BidiError::FinalSize);
        }
        if !s.credit_returned {
            s.credit_returned = true;
            self.local_max_streams = self
                .local_max_streams
                .saturating_add(1)
                .min(MAX_STREAM_COUNT);
            self.pending_max = Some(self.local_max_streams);
        }
        Ok(())
    }
    pub fn on_max_stream_data(&mut self, id: u64, maximum: u64) -> Result<(), BidiError> {
        if maximum > MAX_VARINT {
            return Err(BidiError::Overflow);
        }
        let s = self.streams.get_mut(&id).ok_or(BidiError::InvalidStream)?;
        // Older/reordered MAX_STREAM_DATA frames are ignored, not regressions.
        s.send_limit = s.send_limit.max(maximum);
        Ok(())
    }
    pub fn on_max_streams(&mut self, maximum: u64) -> Result<(), BidiError> {
        if maximum > MAX_STREAM_COUNT {
            return Err(BidiError::Overflow);
        }
        self.peer_max_streams = self.peer_max_streams.max(maximum);
        Ok(())
    }
    pub fn take_window_updates(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.pending_window)
            .into_iter()
            .collect()
    }
    pub fn take_max_streams(&mut self) -> Option<u64> {
        self.pending_max.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_initiator_windows_and_limits_are_enforced() {
        let mut f = BidiFlow::new(true, 100, 2);
        f.set_peer(30, 10, 1).unwrap();
        assert_eq!(f.send(0, 0, 11, false), Err(BidiError::WindowExceeded));
        assert_eq!(f.send(0, 0, 10, true), Ok(()));
        assert_eq!(f.send(4, 0, 1, false), Err(BidiError::StreamLimit));
        assert_eq!(f.received(1, 0, 1, true), Ok(()));
        assert_eq!(f.send(1, 0, 30, true), Ok(()));
        assert_eq!(f.retire_peer_stream(1), Ok(()));
        assert_eq!(f.take_max_streams(), Some(3));
        assert_eq!(f.retire_peer_stream(1), Ok(()));
        assert_eq!(f.take_max_streams(), None);
    }
    #[test]
    fn final_size_reordering_and_unopened_streams_are_safe() {
        let mut f = BidiFlow::new(false, 100, 16);
        f.set_peer(100, 100, 16).unwrap();
        assert_eq!(
            f.received(1, 0, 1, false),
            Err(BidiError::UnopenedLocalStream)
        );
        assert_eq!(f.received(0, 10, 2, true), Ok(()));
        assert_eq!(f.received(0, 0, 10, false), Ok(()));
        assert_eq!(f.received(0, 12, 1, false), Err(BidiError::FinalSize));
        assert_eq!(f.received(0, 0, 11, true), Err(BidiError::FinalSize));
        assert_eq!(f.send(0, 0, 1, true), Ok(()));
        assert_eq!(f.send(0, 1, 1, false), Err(BidiError::FinalSize));
    }
    #[test]
    fn missing_credit_and_stale_updates_are_safe() {
        let mut f = BidiFlow::new(true, 100, 1);
        f.set_peer(0, 0, 0).unwrap();
        assert_eq!(f.send(0, 0, 1, false), Err(BidiError::StreamLimit));
        f.on_max_streams(1).unwrap();
        assert_eq!(f.send(0, 0, 1, false), Err(BidiError::WindowExceeded));
        f.on_max_stream_data(0, 20).unwrap();
        f.on_max_stream_data(0, 5).unwrap();
        assert_eq!(f.send(0, 0, 20, true), Ok(()));
    }
}
