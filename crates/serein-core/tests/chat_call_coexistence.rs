//! Functional coexistence only: this is not a live call or security review.
use serein_core::call_key_schedule::derive_call_layer_secrets;
use serein_core::call_media::{CallMediaContext, CallMediaSession, MediaKind};
use serein_core::ratchet::{derive_directional_chains, SymmetricRatchet};

fn chat_pair(seed: u8, session: u8) -> (SymmetricRatchet, SymmetricRatchet) {
    let id = [session; 16];
    let (forward, reverse) = derive_directional_chains(&[seed; 32], &id, 0).unwrap();
    (
        SymmetricRatchet::new(id, 0, forward, reverse).unwrap(),
        SymmetricRatchet::new(id, 1, reverse, forward).unwrap(),
    )
}

#[test]
fn interleaved_two_layer_chat_and_audio_video_call_keep_independent_state() {
    let (mut chat1_tx, mut chat1_rx) = chat_pair(0x11, 0x21);
    let (mut chat2_tx, mut chat2_rx) = chat_pair(0x12, 0x22);
    let keys = derive_call_layer_secrets(
        &[0x31; 32],
        &[0x32; 32],
        &[0x41; 16],
        1,
        &[0x51; 32],
        &[0x52; 32],
    )
    .unwrap();
    let make_call = |kind, codec_profile| {
        CallMediaSession::new(
            keys.layer1(),
            keys.layer2(),
            CallMediaContext {
                call_id: [0x41; 16],
                sender_device_id: [0x61; 16],
                recipient_device_id: [0x62; 16],
                direction: 0,
                media_kind: kind,
                codec_profile,
            },
        )
        .unwrap()
    };
    let mut audio_tx = make_call(MediaKind::Audio, 2);
    let mut audio_rx = make_call(MediaKind::Audio, 2);
    let mut video_tx = make_call(MediaKind::Video, 1);
    let mut video_rx = make_call(MediaKind::Video, 1);

    for n in 1..=3_u8 {
        let before = [
            chat1_tx.snapshot(),
            chat1_rx.snapshot(),
            chat2_tx.snapshot(),
            chat2_rx.snapshot(),
        ];
        let audio = audio_tx.encrypt(&[n; 640]).unwrap();
        let video = video_tx.encrypt(&[n; 1024]).unwrap();
        assert_eq!(audio_rx.decrypt(&audio).unwrap(), vec![n; 640]);
        assert_eq!(video_rx.decrypt(&video).unwrap(), vec![n; 1024]);
        assert_eq!(
            before,
            [
                chat1_tx.snapshot(),
                chat1_rx.snapshot(),
                chat2_tx.snapshot(),
                chat2_rx.snapshot()
            ]
        );

        let message = [n; 32];
        let (inner_header, inner) = chat1_tx.encrypt(&[n; 12], &message, b"chat-inner").unwrap();
        let (outer_header, outer) = chat2_tx
            .encrypt(&[n + 10; 12], &inner, b"chat-outer")
            .unwrap();
        let opened_inner = chat2_rx
            .decrypt(outer_header, &[n + 10; 12], &outer, b"chat-outer")
            .unwrap();
        assert_eq!(
            chat1_rx
                .decrypt(inner_header, &[n; 12], &opened_inner, b"chat-inner")
                .unwrap(),
            message
        );
    }
}
