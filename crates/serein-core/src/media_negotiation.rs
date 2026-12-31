//! Explicit media-mode negotiation for calls.
//!
//! A call is *requested* in a mode by the caller; the answering device states what it
//! can actually carry when it accepts. Nothing may stay labelled "video" unless the
//! answerer said it can do video, because a call that carries audio under a video label
//! is exactly the kind of claim this product must never make.
//!
//! The accept body is one byte:
//!
//! * `1` — accept as requested.
//! * `2` — accept this call as **audio only** (this device has no video media path).
//!
//! Downgrading an audio-only request is meaningless and rejected: a device that cannot
//! carry the audio it was already asked for should decline, not negotiate.
use crate::call_media::MediaKind;

/// Accept the call in the mode the caller requested.
pub const ACCEPT_AS_REQUESTED: u8 = 1;
/// Accept the call, dropping video. Only valid for a video request.
pub const ACCEPT_AUDIO_ONLY: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NegotiationError {
    /// The accept byte is not a known intent.
    InvalidIntent,
    /// Audio-only was requested for a call that was already audio-only.
    DowngradeOfAudioCall,
}

impl NegotiationError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidIntent => "call accept intent is not recognized",
            Self::DowngradeOfAudioCall => "only a video call can be accepted as audio-only",
        }
    }
}

/// The mode both endpoints will actually carry, plus whether that is a downgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedMode {
    pub mode: MediaKind,
    /// True when the caller asked for video and the answerer accepted audio only.
    /// Both endpoints must surface this; it is never silent.
    pub downgraded_from_video: bool,
}

/// Decode the one-byte accept intent from a control body.
pub fn parse_accept_intent(body: &[u8]) -> Result<u8, NegotiationError> {
    match body {
        [ACCEPT_AS_REQUESTED] => Ok(ACCEPT_AS_REQUESTED),
        [ACCEPT_AUDIO_ONLY] => Ok(ACCEPT_AUDIO_ONLY),
        _ => Err(NegotiationError::InvalidIntent),
    }
}

/// Resolve the mode a call will carry once the answerer has stated its intent.
///
/// `offered` is the mode the call was created with. The answerer can only ever *lower*
/// it, and only from video to audio: a lower offer (audio) can never be raised to video,
/// because the caller's own media path was explicitly set up for audio.
pub fn negotiate_accept(
    offered: MediaKind,
    intent: u8,
) -> Result<NegotiatedMode, NegotiationError> {
    match intent {
        ACCEPT_AS_REQUESTED => Ok(NegotiatedMode {
            mode: offered,
            downgraded_from_video: false,
        }),
        ACCEPT_AUDIO_ONLY => match offered {
            MediaKind::Video => Ok(NegotiatedMode {
                mode: MediaKind::Audio,
                downgraded_from_video: true,
            }),
            MediaKind::Audio => Err(NegotiationError::DowngradeOfAudioCall),
        },
        _ => Err(NegotiationError::InvalidIntent),
    }
}

/// Whether a device that answers with this intent needs its media pipeline re-pointed.
pub fn requires_mode_change(offered: MediaKind, negotiated: NegotiatedMode) -> bool {
    offered != negotiated.mode
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepting_as_requested_keeps_the_offered_mode() {
        for offered in [MediaKind::Audio, MediaKind::Video] {
            let negotiated = negotiate_accept(offered, ACCEPT_AS_REQUESTED).unwrap();
            assert_eq!(negotiated.mode, offered);
            assert!(!negotiated.downgraded_from_video);
            assert!(!requires_mode_change(offered, negotiated));
        }
    }

    #[test]
    fn a_video_call_answered_audio_only_downgrades_explicitly() {
        let negotiated = negotiate_accept(MediaKind::Video, ACCEPT_AUDIO_ONLY).unwrap();
        assert_eq!(negotiated.mode, MediaKind::Audio);
        assert!(negotiated.downgraded_from_video);
        assert!(requires_mode_change(MediaKind::Video, negotiated));
    }

    #[test]
    fn an_audio_call_cannot_be_accepted_as_audio_only() {
        assert_eq!(
            negotiate_accept(MediaKind::Audio, ACCEPT_AUDIO_ONLY),
            Err(NegotiationError::DowngradeOfAudioCall)
        );
    }

    #[test]
    fn unknown_accept_bytes_and_bodies_are_rejected() {
        assert_eq!(parse_accept_intent(&[1]), Ok(1));
        assert_eq!(parse_accept_intent(&[2]), Ok(2));
        for body in [&[][..], &[0][..], &[3][..], &[1, 1][..], &[0xff][..]] {
            assert_eq!(
                parse_accept_intent(body),
                Err(NegotiationError::InvalidIntent),
                "body {body:?} must not parse"
            );
        }
        assert_eq!(
            negotiate_accept(MediaKind::Video, 3),
            Err(NegotiationError::InvalidIntent)
        );
        assert_eq!(
            negotiate_accept(MediaKind::Video, 0),
            Err(NegotiationError::InvalidIntent)
        );
    }

    #[test]
    fn negotiation_never_raises_the_offered_mode() {
        // Audio stays audio for every valid intent; video can only fall back to audio.
        for intent in [ACCEPT_AS_REQUESTED, ACCEPT_AUDIO_ONLY] {
            if let Ok(negotiated) = negotiate_accept(MediaKind::Audio, intent) {
                assert_eq!(negotiated.mode, MediaKind::Audio);
            }
            if let Ok(negotiated) = negotiate_accept(MediaKind::Video, intent) {
                assert!(matches!(
                    negotiated.mode,
                    MediaKind::Audio | MediaKind::Video
                ));
            }
        }
    }
}
