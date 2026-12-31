#!/usr/bin/env bash
# Host C ABI link/runtime smoke for the Rust static library and ratchet handles.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
cargo build --manifest-path "$ROOT/crates/serein-core/Cargo.toml" --locked --release
ARCHIVE="${CARGO_TARGET_DIR:-$ROOT/target}/release/libserein_core.a"
[[ -s "$ARCHIVE" ]] || { echo "Rust static library is missing: $ARCHIVE" >&2; exit 2; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/ffi-smoke.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "serein_core.h"

int main(int argc, char **argv) {
    if (argc != 2 || strcmp((const char *)serein_core_version(), argv[1]) != 0) return 10;
    const uint8_t username[] = "serein_user";
    if (serein_core_validate_username(username, sizeof(username) - 1) != 1) return 11;
    const uint8_t bootstrap[32] = {1};
    const uint8_t session[16] = {2};
    uint8_t chains[64] = {0};
    if (serein_core_ratchet_derive_chains(bootstrap, session, 0, chains) != 1) return 12;
    SereinRatchet *alice = serein_core_ratchet_new(session, 0, chains, chains + 32);
    SereinRatchet *bob = serein_core_ratchet_new(session, 1, chains + 32, chains);
    if (alice == NULL || bob == NULL) return 13;
    const uint8_t nonce[12] = {3};
    const uint8_t plaintext[] = "linked C ABI ratchet";
    const uint8_t aad[] = "session smoke";
    uint8_t header[SEREIN_RATCHET_HEADER_LEN] = {0};
    uint8_t ciphertext[sizeof(plaintext) + 16] = {0};
    uint8_t opened[sizeof(plaintext)] = {0};
    intptr_t sealed = serein_core_ratchet_encrypt(alice, nonce, plaintext, sizeof(plaintext) - 1,
        aad, sizeof(aad) - 1, header, sizeof(header), ciphertext, sizeof(ciphertext));
    if (sealed != (intptr_t)(sizeof(plaintext) - 1 + 16)) return 14;
    intptr_t clear_len = serein_core_ratchet_decrypt(bob, header, nonce, ciphertext, (size_t)sealed,
        aad, sizeof(aad) - 1, opened, sizeof(opened));
    if (clear_len != (intptr_t)(sizeof(plaintext) - 1) || memcmp(opened, plaintext, (size_t)clear_len) != 0) return 15;
    serein_core_ratchet_free(alice);
    serein_core_ratchet_free(bob);

    uint8_t public_shares[64] = {0};
    for (size_t i = 0; i < 32; ++i) { public_shares[i] = 0x31; public_shares[i + 32] = 0x72; }
    uint8_t setup_body[66] = {0};
    uint8_t setup_phase = 0;
    uint8_t setup_payload[104] = {0};
    intptr_t setup_len = serein_core_call_setup_body_encode(1, 1, public_shares, sizeof(public_shares), setup_body, sizeof(setup_body));
    if (setup_len != 66 || setup_body[0] != 1 || setup_body[1] != 1) return 16;
    intptr_t setup_payload_len = serein_core_call_setup_body_decode(1, setup_body, (size_t)setup_len,
        &setup_phase, setup_payload, sizeof(setup_payload));
    if (setup_phase != 1 || setup_payload_len != 64 || memcmp(setup_payload, public_shares, sizeof(public_shares)) != 0) return 17;

    /* Exercise the shared lifecycle gate through the actual exported C ABI.
       Trust gates here are test-driver assertions, not authenticated transport. */
    const uint8_t call_id[16] = {1}, local_device[16] = {2}, peer_device[16] = {3}, sibling_device[16] = {4};
    SereinCallLifecycle *call = serein_core_call_lifecycle_new(call_id, local_device);
    if (call == NULL || serein_core_call_lifecycle_phase(call) != 0) return 26;
    if (serein_core_call_lifecycle_invite_delivered(call, peer_device) != 1) return 27;
    if (serein_core_call_lifecycle_answer_won(call, sibling_device) != -3) return 28;
    if (serein_core_call_lifecycle_answer_won(call, peer_device) != 1) return 29;
    if (serein_core_call_lifecycle_media_ready(call, 10) != -4) return 30;
    if (serein_core_call_lifecycle_peer_identity_verified(call) != 1) return 31;
    if (serein_core_call_lifecycle_epoch_verified(call, 1, 1) != 1) return 32;
    if (serein_core_call_lifecycle_layer1_confirmed(call) != 1 || serein_core_call_lifecycle_layer2_confirmed(call) != 1) return 33;
    if (serein_core_call_lifecycle_media_ready(call, 10) != -4 || serein_core_call_lifecycle_mutual_media_ready(call) != 0) return 33;
    if (serein_core_call_lifecycle_mutual_media_confirmed(call) != 1 || serein_core_call_lifecycle_mutual_media_ready(call) != 1) return 33;
    if (serein_core_call_lifecycle_media_ready(call, 10) != 1 || serein_core_call_lifecycle_phase(call) != 3) return 34;
    if (serein_core_call_lifecycle_connected_elapsed_ms(call, 15) != 5) return 35;
    if (serein_core_call_lifecycle_begin_reconnect(call, 20) != 1 || serein_core_call_lifecycle_phase(call) != 4) return 36;
    if (serein_core_call_lifecycle_connected_elapsed_ms(call, 90) != -1) return 37;
    if (serein_core_call_lifecycle_end(call, 1, 90) != 1 || serein_core_call_lifecycle_phase(call) != 5) return 38;
    serein_core_call_lifecycle_free(call);

    /* Reconnect resume is fail-closed: gates are cleared by begin_reconnect, so a
     * bare resume is refused and only a fully re-armed lifecycle may resume. */
    SereinCallLifecycle *resume = serein_core_call_lifecycle_new(call_id, local_device);
    if (resume == NULL) return 39;
    if (serein_core_call_lifecycle_invite_delivered(resume, peer_device) != 1) return 40;
    if (serein_core_call_lifecycle_answer_won(resume, peer_device) != 1) return 41;
    if (serein_core_call_lifecycle_peer_identity_verified(resume) != 1) return 42;
    if (serein_core_call_lifecycle_epoch_verified(resume, 1, 1) != 1) return 43;
    if (serein_core_call_lifecycle_layer1_confirmed(resume) != 1) return 44;
    if (serein_core_call_lifecycle_layer2_confirmed(resume) != 1) return 45;
    if (serein_core_call_lifecycle_mutual_media_confirmed(resume) != 1) return 45;
    if (serein_core_call_lifecycle_media_ready(resume, 10) != 1) return 46;
    if (serein_core_call_lifecycle_begin_reconnect(resume, 20) != 1) return 47;
    if (serein_core_call_lifecycle_resume_connected(resume, 30) != -4) return 48;
    if (serein_core_call_lifecycle_peer_identity_verified(resume) != 1) return 49;
    if (serein_core_call_lifecycle_epoch_verified(resume, 1, 1) != 1) return 50;
    if (serein_core_call_lifecycle_layer1_confirmed(resume) != 1) return 51;
    if (serein_core_call_lifecycle_layer2_confirmed(resume) != 1) return 52;
    if (serein_core_call_lifecycle_resume_connected(resume, 30) != -4) return 52;
    if (serein_core_call_lifecycle_mutual_media_confirmed(resume) != 1) return 52;
    if (serein_core_call_lifecycle_resume_connected(resume, 30) != 1) return 53;
    if (serein_core_call_lifecycle_phase(resume) != 3) return 54;
    /* 10 ms of pre-reconnect media plus 10 ms after resume. */
    if (serein_core_call_lifecycle_connected_elapsed_ms(resume, 40) != 20) return 55;
    serein_core_call_lifecycle_free(resume);

    /* Two native ABI endpoints exchange the exact shared-core readiness bodies.
       Transport signature verification and actual microphone audio are not simulated here. */
    {
        uint8_t na[32] = {11}, nb[32] = {12}, a_body[128], b_body[128];
        SereinMediaReadiness *a = serein_core_media_readiness_new(2, 16000, 640, na);
        SereinMediaReadiness *b = serein_core_media_readiness_new(2, 16000, 640, nb);
        if (!a || !b) return 70;
        intptr_t al = serein_core_media_readiness_declare_body(a, a_body, sizeof(a_body));
        intptr_t bl = serein_core_media_readiness_declare_body(b, b_body, sizeof(b_body));
        if (al <= 2 || bl <= 2 || a_body[0] != 1 || a_body[1] != 1) return 71;
        if (serein_core_media_readiness_accept(a, b_body[1], b_body + 2, (size_t)bl - 2) != 1) return 72;
        if (serein_core_media_readiness_accept(b, a_body[1], a_body + 2, (size_t)al - 2) != 1) return 73;
        if (serein_core_media_readiness_proof_body(a, 1, a_body, sizeof(a_body)) >= 0) return 74;
        if (serein_core_media_readiness_local_ready(a, 1, 1) != 1 ||
            serein_core_media_readiness_local_ready(b, 1, 1) != 1) return 75;
        if (serein_core_media_readiness_proof_body(a, 0, a_body, sizeof(a_body)) >= 0) return 76;
        al = serein_core_media_readiness_proof_body(a, 1, a_body, sizeof(a_body));
        bl = serein_core_media_readiness_proof_body(b, 1, b_body, sizeof(b_body));
        if (al <= 2 || bl <= 2 || a_body[1] != 2 || b_body[1] != 2) return 77;
        if (serein_core_media_readiness_status(a) & 4) return 78;
        if (serein_core_media_readiness_accept(a, b_body[1], b_body + 2, (size_t)bl - 2) != 1 ||
            serein_core_media_readiness_accept(b, a_body[1], a_body + 2, (size_t)al - 2) != 1) return 79;
        if (!(serein_core_media_readiness_status(a) & 4) || !(serein_core_media_readiness_status(b) & 4)) return 80;
        if (serein_core_media_readiness_accept(a, b_body[1], b_body + 2, (size_t)bl - 2) >= 0) return 81;
        serein_core_media_readiness_free(a); serein_core_media_readiness_free(b);
    }

    /* The shared audio-profile rule every client build consumes. */
    if (serein_core_call_audio_profile(SEREIN_CALL_PLATFORM_WEB, SEREIN_CALL_PLATFORM_ANDROID) != SEREIN_CALL_AUDIO_PROFILE_OPUS) return 56;
    if (serein_core_call_audio_profile(SEREIN_CALL_PLATFORM_WEB, SEREIN_CALL_PLATFORM_IOS) != SEREIN_CALL_AUDIO_PROFILE_PCM16) return 57;
    if (serein_core_call_audio_profile(SEREIN_CALL_PLATFORM_IOS, SEREIN_CALL_PLATFORM_ANDROID) != SEREIN_CALL_AUDIO_PROFILE_PCM16) return 58;
    if (serein_core_call_audio_profile(200, SEREIN_CALL_PLATFORM_WEB) != SEREIN_CALL_AUDIO_PROFILE_OPUS) return 59;
    if (serein_core_call_audio_frame_bytes(SEREIN_CALL_AUDIO_PROFILE_PCM16) != SEREIN_CALL_PCM16_FRAME_BYTES) return 60;
    if (serein_core_call_audio_frame_bytes(SEREIN_CALL_AUDIO_PROFILE_OPUS) != 0) return 61;
    if (serein_core_call_media_profiles(SEREIN_CALL_PLATFORM_WEB, SEREIN_CALL_PLATFORM_WEB, 3, 3) != 0x0101) return 65;
    if (serein_core_call_media_profiles(SEREIN_CALL_PLATFORM_IOS, SEREIN_CALL_PLATFORM_ANDROID, 2, 2) != 0x0202) return 65;
    if (serein_core_call_media_audio_profile(0x0202) != 2 || serein_core_call_media_video_profile(0x0202) != 2) return 65;
    if (serein_core_call_media_audio_profile(0x0301) != 0 || serein_core_call_media_video_profile(1) != 0) return 65;

    /* The canonical H.264 gate accepts only SPS/PPS/IDR before P slices. These
       structural fixtures are not a substitute for native codec conformance. */
    {
        const uint8_t sps[] = {0x67, 66, 0xc0, 30, 0xda, 0x02, 0x80, 0xf4, 0x40};
        const uint8_t pps[] = {0x68, 0xce};
        const uint8_t idr[] = {0x65, 0x88};
        const uint8_t delta[] = {0x41, 0x9a};
        uint8_t au[64], framed[67], opened[64];
        size_t au_len = 0, opened_len = 0;
        uint8_t is_key = 0;
#define APPEND_AVCC_NAL(nal) do { \
        size_t n = sizeof(nal); \
        au[au_len++] = 0; au[au_len++] = 0; au[au_len++] = 0; au[au_len++] = (uint8_t)n; \
        memcpy(au + au_len, nal, n); au_len += n; \
    } while (0)
        APPEND_AVCC_NAL(sps); APPEND_AVCC_NAL(pps); APPEND_AVCC_NAL(idr);
        if (serein_core_video_frame_encode(SEREIN_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15,
            1, au, au_len, framed, sizeof(framed)) != (intptr_t)(au_len + 3)) return 65;
        SereinVideoReceive *receiver = serein_core_video_receive_new(SEREIN_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15);
        if (!receiver || serein_core_video_receive_demand(receiver) != 1) return 65;
        if (serein_core_video_receive_accept(receiver, framed, au_len + 3,
            &opened_len, &is_key, opened, sizeof(opened)) != 1 || !is_key) return 65;
        au_len = 0; APPEND_AVCC_NAL(delta);
        if (serein_core_video_frame_encode(2, 0, au, au_len, framed, sizeof(framed)) != (intptr_t)(au_len + 3)) return 65;
        if (serein_core_video_receive_accept(receiver, framed, au_len + 3,
            &opened_len, &is_key, opened, sizeof(opened)) != 1 || is_key) return 65;
        if (serein_core_video_receive_note_failure(receiver) != 1 ||
            serein_core_video_receive_accept(receiver, framed, au_len + 3,
            &opened_len, &is_key, opened, sizeof(opened)) != 0) return 65;
        serein_core_video_receive_free(receiver);
#undef APPEND_AVCC_NAL
    }

    /* Reconnect proof verification: the symbol must resolve and link from the
       static library the Android/iOS clients consume, and it must fail closed
       without a session handle. Tag generation and the matching compare are
       covered by Rust unit tests and by the WebAssembly export test. */
    {
        const uint8_t rejoin_nonce[32] = {5};
        const uint8_t rejoin_tag[32] = {6};
        if (serein_core_call_media_verify_rejoin(NULL, rejoin_nonce, rejoin_tag) != -1) return 62;
        if (serein_core_call_media_verify_rejoin(NULL, NULL, rejoin_tag) != -1) return 63;
        if (serein_core_call_media_verify_rejoin(NULL, rejoin_nonce, NULL) != -1) return 64;
    }

    /* Media-session creation deliberately has no raw-secret C ABI. Rust unit
       tests exercise frame encryption; this smoke verifies fail-closed setup. */

    const uint8_t invalid_16[16] = {0};
    const uint8_t invalid_32[32] = {0};
    const uint8_t invalid_signing_key[65] = {0};
    if (serein_core_call_handshake_transcript_new(invalid_16, 1, invalid_32, 1,
        invalid_16, invalid_32, invalid_32, invalid_signing_key,
        invalid_16, invalid_32, invalid_32, invalid_signing_key) != NULL) return 22;
    if (serein_server_identity_bootstrap(NULL, 0, NULL, SEREIN_SERVER_IDENTITY_PIN_LEN) != 0) return 23;
    if (serein_server_identity_update(NULL, 0, NULL, SEREIN_SERVER_IDENTITY_PIN_LEN) != 0) return 24;
    if (serein_server_identity_verify_proof(NULL, 0, NULL, 32, NULL, 64) != 0) return 25;
    puts("Rust static C ABI, ratchet, server-identity and fail-closed call-handshake smoke passed.");
    return 0;
}
C
cc -std=c11 -Wall -Wextra -Werror -I"$ROOT/crates/serein-core/include" "$TMP/ffi-smoke.c" "$ARCHIVE" -ldl -lpthread -lm -o "$TMP/ffi-smoke"
"$TMP/ffi-smoke" "$VERSION"
