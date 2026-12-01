/// Maximum handshake CRYPTO stream prefix retained per encryption level.
pub const MAX_CRYPTO_STREAM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoReassemblyError {
    OffsetOverflow,
    StreamLimit,
    ConflictingOverlap,
    FailedClosed,
}

/// Bounded offset-based CRYPTO stream reassembly. The caller provides only
/// authenticated CRYPTO frame fragments and forwards returned contiguous bytes
/// to the corresponding TLS encryption level. Instances are per direction and
/// per packet-number space; cap their count at the connection table boundary.
pub struct CryptoReassembler {
    bytes: Vec<u8>,
    present: Vec<u8>,
    delivered: usize,
    failed: bool,
}

impl Default for CryptoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoReassembler {
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            present: Vec::new(),
            delivered: 0,
            failed: false,
        }
    }

    /// Insert a fragment and return only newly contiguous bytes starting at the
    /// current delivery cursor. Matching duplicates are harmless; conflicting
    /// overlap and out-of-range offsets permanently fail this stream.
    pub fn insert(
        &mut self,
        offset: u64,
        fragment: &[u8],
    ) -> Result<Vec<u8>, CryptoReassemblyError> {
        if self.failed {
            return Err(CryptoReassemblyError::FailedClosed);
        }
        let start = usize::try_from(offset).map_err(|_| {
            self.failed = true;
            CryptoReassemblyError::OffsetOverflow
        })?;
        let end = start.checked_add(fragment.len()).ok_or_else(|| {
            self.failed = true;
            CryptoReassemblyError::OffsetOverflow
        })?;
        if end > MAX_CRYPTO_STREAM_BYTES {
            self.failed = true;
            return Err(CryptoReassemblyError::StreamLimit);
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.present.resize(end, 0);
        }
        for (index, byte) in fragment.iter().copied().enumerate() {
            let position = start + index;
            if self.present[position] != 0 && self.bytes[position] != byte {
                self.failed = true;
                return Err(CryptoReassemblyError::ConflictingOverlap);
            }
            self.bytes[position] = byte;
            self.present[position] = 1;
        }
        let mut contiguous_end = self.delivered;
        while contiguous_end < self.present.len() && self.present[contiguous_end] != 0 {
            contiguous_end += 1;
        }
        let newly_contiguous = self.bytes[self.delivered..contiguous_end].to_vec();
        self.delivered = contiguous_end;
        Ok(newly_contiguous)
    }

    pub fn delivered_offset(&self) -> u64 {
        self.delivered as u64
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
mod reassembly_tests {
    use super::*;

    #[test]
    fn crypto_reassembly_delivers_out_of_order_fragments_once() {
        let mut stream = CryptoReassembler::new();
        assert!(stream.insert(5, b"world").unwrap().is_empty());
        assert_eq!(stream.insert(0, b"hello").unwrap(), b"helloworld");
        assert!(stream.insert(5, b"world").unwrap().is_empty());
        assert_eq!(stream.delivered_offset(), 10);
    }

    #[test]
    fn crypto_reassembly_rejects_conflicting_overlap_and_fails_closed() {
        let mut stream = CryptoReassembler::new();
        assert_eq!(stream.insert(0, b"hello").unwrap(), b"hello");
        assert_eq!(
            stream.insert(1, b"X"),
            Err(CryptoReassemblyError::ConflictingOverlap)
        );
        assert!(stream.is_failed());
        assert_eq!(
            stream.insert(5, b"!"),
            Err(CryptoReassemblyError::FailedClosed)
        );
    }

    #[test]
    fn crypto_reassembly_bounds_sparse_offsets_before_growth() {
        let mut stream = CryptoReassembler::new();
        assert_eq!(
            stream.insert(MAX_CRYPTO_STREAM_BYTES as u64, b"x"),
            Err(CryptoReassemblyError::StreamLimit)
        );
        assert!(stream.is_failed());
        let mut overflow = CryptoReassembler::new();
        assert_eq!(
            overflow.insert(u64::MAX, b"x"),
            Err(CryptoReassemblyError::OffsetOverflow)
        );
    }
}

/// Maximum reassembled MOQT control-stream bytes retained by this adapter.
pub const MAX_QUIC_STREAM_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamReassemblyError {
    FailedClosed,
    OffsetOverflow,
    StreamLimit,
    ConflictingOverlap,
    FinalSizeMismatch,
    DataBeyondFinalSize,
}

/// Bounded QUIC STREAM reassembly for one direction of one stream. It tracks
/// FIN/final-size consistency and returns newly contiguous bytes only.
pub struct StreamReassembler {
    bytes: Vec<u8>,
    present: Vec<u8>,
    delivered: usize,
    final_size: Option<usize>,
    failed: bool,
}

impl Default for StreamReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamReassembler {
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            present: Vec::new(),
            delivered: 0,
            final_size: None,
            failed: false,
        }
    }

    pub fn insert(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<Vec<u8>, StreamReassemblyError> {
        if self.failed {
            return Err(StreamReassemblyError::FailedClosed);
        }
        let start = usize::try_from(offset)
            .map_err(|_| self.poison(StreamReassemblyError::OffsetOverflow))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| self.poison(StreamReassemblyError::OffsetOverflow))?;
        if end > MAX_QUIC_STREAM_BUFFER_BYTES {
            return Err(self.poison(StreamReassemblyError::StreamLimit));
        }
        if self.final_size.is_some_and(|size| end > size) {
            return Err(self.poison(StreamReassemblyError::DataBeyondFinalSize));
        }
        if fin {
            if self.final_size.is_some_and(|size| size != end) {
                return Err(self.poison(StreamReassemblyError::FinalSizeMismatch));
            }
            if self
                .present
                .get(end..)
                .is_some_and(|tail| tail.iter().any(|value| *value != 0))
            {
                return Err(self.poison(StreamReassemblyError::FinalSizeMismatch));
            }
            self.final_size = Some(end);
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.present.resize(end, 0);
        }
        for (i, byte) in data.iter().copied().enumerate() {
            let pos = start + i;
            if self.present[pos] != 0 && self.bytes[pos] != byte {
                return Err(self.poison(StreamReassemblyError::ConflictingOverlap));
            }
            self.bytes[pos] = byte;
            self.present[pos] = 1;
        }
        let mut contiguous = self.delivered;
        while contiguous < self.present.len() && self.present[contiguous] != 0 {
            contiguous += 1;
        }
        let newly = self.bytes[self.delivered..contiguous].to_vec();
        self.delivered = contiguous;
        Ok(newly)
    }

    pub fn delivered_offset(&self) -> u64 {
        self.delivered as u64
    }
    pub fn final_size(&self) -> Option<u64> {
        self.final_size.map(|size| size as u64)
    }
    pub fn is_finished(&self) -> bool {
        self.final_size == Some(self.delivered)
    }
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    fn poison(&mut self, error: StreamReassemblyError) -> StreamReassemblyError {
        self.failed = true;
        error
    }
}

#[cfg(test)]
mod stream_reassembly_tests {
    use super::*;

    #[test]
    fn stream_reassembles_fragments_and_marks_fin_after_holes_close() {
        let mut stream = StreamReassembler::new();
        assert!(stream.insert(3, b"def", true).unwrap().is_empty());
        assert!(!stream.is_finished());
        assert_eq!(stream.insert(0, b"abc", false).unwrap(), b"abcdef");
        assert!(stream.is_finished());
        assert_eq!(stream.final_size(), Some(6));
    }

    #[test]
    fn stream_rejects_conflicting_fin_and_data_after_final_size() {
        let mut stream = StreamReassembler::new();
        stream.insert(0, b"abc", true).unwrap();
        assert_eq!(
            stream.insert(3, b"d", false),
            Err(StreamReassemblyError::DataBeyondFinalSize)
        );
        let mut mismatch = StreamReassembler::new();
        mismatch.insert(0, b"abc", true).unwrap();
        assert_eq!(
            mismatch.insert(0, b"ab", true),
            Err(StreamReassemblyError::FinalSizeMismatch)
        );
    }

    #[test]
    fn stream_checks_overlap_and_rejects_sparse_limit_before_growth() {
        let mut overlap = StreamReassembler::new();
        overlap.insert(0, b"abc", false).unwrap();
        assert_eq!(
            overlap.insert(1, b"X", false),
            Err(StreamReassemblyError::ConflictingOverlap)
        );
        let mut bounded = StreamReassembler::new();
        assert_eq!(
            bounded.insert(MAX_QUIC_STREAM_BUFFER_BYTES as u64, b"x", false),
            Err(StreamReassemblyError::StreamLimit)
        );
        assert!(bounded.is_failed());
    }
}
