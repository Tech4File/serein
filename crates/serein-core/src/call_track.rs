//! Canonical MOQT call-track identity shared by the relay and endpoint code.
//! Track names carry public routing context only; they never contain keys or
//! media plaintext. Authorization against current call membership is separate.

use crate::quic::moqt::FullTrackName;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum CallMediaKind {
    Audio = 1,
    Video = 2,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CallTrack {
    pub call_id: [u8; 16],
    pub membership_epoch: u64,
    pub sender_device_id: [u8; 16],
    pub media_kind: CallMediaKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallTrackError {
    InvalidIdentity,
    InvalidEpoch,
    InvalidName,
    InvalidMoqtName,
}

impl CallTrack {
    pub fn new(
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        media_kind: CallMediaKind,
    ) -> Result<Self, CallTrackError> {
        if call_id.iter().all(|byte| *byte == 0) || sender_device_id.iter().all(|byte| *byte == 0) {
            return Err(CallTrackError::InvalidIdentity);
        }
        if membership_epoch == 0 {
            return Err(CallTrackError::InvalidEpoch);
        }
        Ok(Self {
            call_id,
            membership_epoch,
            sender_device_id,
            media_kind,
        })
    }

    pub fn to_full_track_name(self) -> Result<FullTrackName, CallTrackError> {
        FullTrackName::new(
            vec![
                b"serein".to_vec(),
                b"calls".to_vec(),
                uuid_text(self.call_id).into_bytes(),
                self.membership_epoch.to_string().into_bytes(),
                uuid_text(self.sender_device_id).into_bytes(),
            ],
            match self.media_kind {
                CallMediaKind::Audio => b"audio".to_vec(),
                CallMediaKind::Video => b"video".to_vec(),
            },
        )
        .map_err(|_| CallTrackError::InvalidMoqtName)
    }

    pub fn from_full_track_name(name: &FullTrackName) -> Result<Self, CallTrackError> {
        if name.namespace.len() != 5
            || name.namespace[0].as_slice() != b"serein"
            || name.namespace[1].as_slice() != b"calls"
        {
            return Err(CallTrackError::InvalidName);
        }
        let call_id = parse_uuid(&name.namespace[2]).ok_or(CallTrackError::InvalidName)?;
        let epoch_text =
            core::str::from_utf8(&name.namespace[3]).map_err(|_| CallTrackError::InvalidName)?;
        let membership_epoch = epoch_text
            .parse::<u64>()
            .map_err(|_| CallTrackError::InvalidEpoch)?;
        if membership_epoch == 0 || membership_epoch.to_string() != epoch_text {
            return Err(CallTrackError::InvalidEpoch);
        }
        let sender_device_id = parse_uuid(&name.namespace[4]).ok_or(CallTrackError::InvalidName)?;
        let media_kind = match name.name.as_slice() {
            b"audio" => CallMediaKind::Audio,
            b"video" => CallMediaKind::Video,
            _ => return Err(CallTrackError::InvalidName),
        };
        Self::new(call_id, membership_epoch, sender_device_id, media_kind)
    }
}

/// Sender-scoped room track for endpoint sender-key group media. This is
/// deliberately a different namespace from the recipient-bound 1:1 `calls`
/// track: one signed group frame is uploaded once and fanned out unchanged to
/// every authorized subscriber for that sender/kind/profile in the epoch.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RoomCallTrack {
    pub call_id: [u8; 16],
    pub membership_epoch: u64,
    pub sender_device_id: [u8; 16],
    pub media_kind: CallMediaKind,
    /// Codec profile in the indicated media kind (1 = Opus/VP8, 2 = PCM16/H.264).
    pub codec_profile: u16,
}

impl RoomCallTrack {
    pub fn new(
        call_id: [u8; 16],
        membership_epoch: u64,
        sender_device_id: [u8; 16],
        media_kind: CallMediaKind,
        codec_profile: u16,
    ) -> Result<Self, CallTrackError> {
        if call_id.iter().all(|byte| *byte == 0) || sender_device_id.iter().all(|byte| *byte == 0) {
            return Err(CallTrackError::InvalidIdentity);
        }
        if membership_epoch == 0 {
            return Err(CallTrackError::InvalidEpoch);
        }
        if !matches!(codec_profile, 1 | 2) {
            return Err(CallTrackError::InvalidName);
        }
        Ok(Self {
            call_id,
            membership_epoch,
            sender_device_id,
            media_kind,
            codec_profile,
        })
    }

    pub fn to_full_track_name(self) -> Result<FullTrackName, CallTrackError> {
        let kind = match self.media_kind {
            CallMediaKind::Audio => "audio",
            CallMediaKind::Video => "video",
        };
        FullTrackName::new(
            vec![
                b"serein".to_vec(),
                b"rooms".to_vec(),
                uuid_text(self.call_id).into_bytes(),
                self.membership_epoch.to_string().into_bytes(),
                uuid_text(self.sender_device_id).into_bytes(),
            ],
            format!("{kind}/{}", self.codec_profile).into_bytes(),
        )
        .map_err(|_| CallTrackError::InvalidMoqtName)
    }

    pub fn from_full_track_name(name: &FullTrackName) -> Result<Self, CallTrackError> {
        if name.namespace.len() != 5
            || name.namespace[0].as_slice() != b"serein"
            || name.namespace[1].as_slice() != b"rooms"
        {
            return Err(CallTrackError::InvalidName);
        }
        let call_id = parse_uuid(&name.namespace[2]).ok_or(CallTrackError::InvalidName)?;
        let epoch_text =
            core::str::from_utf8(&name.namespace[3]).map_err(|_| CallTrackError::InvalidName)?;
        let membership_epoch = epoch_text
            .parse::<u64>()
            .map_err(|_| CallTrackError::InvalidEpoch)?;
        if membership_epoch == 0 || membership_epoch.to_string() != epoch_text {
            return Err(CallTrackError::InvalidEpoch);
        }
        let sender_device_id = parse_uuid(&name.namespace[4]).ok_or(CallTrackError::InvalidName)?;
        let (kind, profile) = match name.name.as_slice() {
            value if value.starts_with(b"audio/") => (CallMediaKind::Audio, &value[6..]),
            value if value.starts_with(b"video/") => (CallMediaKind::Video, &value[6..]),
            _ => return Err(CallTrackError::InvalidName),
        };
        let codec_profile = match profile {
            b"1" => 1,
            b"2" => 2,
            _ => return Err(CallTrackError::InvalidName),
        };
        Self::new(
            call_id,
            membership_epoch,
            sender_device_id,
            kind,
            codec_profile,
        )
    }
}

fn uuid_text(bytes: [u8; 16]) -> String {
    let mut output = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            output.push('-');
        }
        use core::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn parse_uuid(text: &[u8]) -> Option<[u8; 16]> {
    if text.len() != 36 {
        return None;
    }
    let mut output = [0u8; 16];
    let mut cursor = 0usize;
    let mut index = 0usize;
    for (group_index, group_bytes) in [8usize, 4, 4, 4, 12].into_iter().enumerate() {
        if group_index != 0 {
            if text.get(cursor) != Some(&b'-') {
                return None;
            }
            cursor += 1;
        }
        for _ in 0..(group_bytes / 2) {
            let high = hex(*text.get(cursor)?)?;
            let low = hex(*text.get(cursor + 1)?)?;
            output[index] = high << 4 | low;
            index += 1;
            cursor += 2;
        }
    }
    if cursor != text.len()
        || output.iter().all(|byte| *byte == 0)
        || uuid_text(output).as_bytes() != text
    {
        return None;
    }
    Some(output)
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_track_names_bind_call_epoch_sender_and_kind() {
        let track = CallTrack::new([1; 16], 42, [2; 16], CallMediaKind::Video).unwrap();
        let name = track.to_full_track_name().unwrap();
        assert_eq!(name.namespace[0], b"serein");
        assert_eq!(name.namespace[1], b"calls");
        assert_eq!(name.name, b"video");
        assert_eq!(CallTrack::from_full_track_name(&name), Ok(track));

        let mut wrong_epoch = name.clone();
        wrong_epoch.namespace[3] = b"042".to_vec();
        assert_eq!(
            CallTrack::from_full_track_name(&wrong_epoch),
            Err(CallTrackError::InvalidEpoch)
        );
        let mut uppercase_id = name.clone();
        uppercase_id.namespace[2][0] = b'A';
        assert_eq!(
            CallTrack::from_full_track_name(&uppercase_id),
            Err(CallTrackError::InvalidName)
        );
        let mut wrong_kind = name;
        wrong_kind.name = b"screen".to_vec();
        assert_eq!(
            CallTrack::from_full_track_name(&wrong_kind),
            Err(CallTrackError::InvalidName)
        );
    }

    #[test]
    fn rejects_nil_ids_and_zero_epoch() {
        assert_eq!(
            CallTrack::new([0; 16], 1, [1; 16], CallMediaKind::Audio),
            Err(CallTrackError::InvalidIdentity)
        );
        assert_eq!(
            CallTrack::new([1; 16], 1, [0; 16], CallMediaKind::Audio),
            Err(CallTrackError::InvalidIdentity)
        );
        assert_eq!(
            CallTrack::new([1; 16], 0, [2; 16], CallMediaKind::Audio),
            Err(CallTrackError::InvalidEpoch)
        );
    }
}
