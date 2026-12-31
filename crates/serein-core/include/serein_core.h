#ifndef SEREIN_CORE_H
#define SEREIN_CORE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
enum {
    SEREIN_PASSWORD_REQ_LENGTH = 1u << 0,
    SEREIN_PASSWORD_REQ_ASCII_UPPER = 1u << 1,
    SEREIN_PASSWORD_REQ_ASCII_LOWER = 1u << 2,
    SEREIN_PASSWORD_REQ_ASCII_DIGIT = 1u << 3,
    SEREIN_PASSWORD_REQ_UTF8_LIMIT = 1u << 4,
    SEREIN_PASSWORD_REQ_ALL = (1u << 5) - 1,
    SEREIN_MAX_MESSAGE_CHARACTERS = 4000,
    SEREIN_MESSAGE_COUNTER_WARNING_CHARACTERS = 3600
};
uint32_t serein_core_max_message_characters(void);
uint32_t serein_core_message_warning_characters(void);
/* Counts UTF-8 Unicode scalar values; returns UINT32_MAX for invalid input. */
uint32_t serein_core_message_character_count(const uint8_t *data, size_t len);
uint8_t serein_core_registration_password_requirements(const uint8_t *data, size_t len);
uint8_t serein_core_validate_username(const uint8_t *data, size_t len);
uint8_t serein_core_validate_email(const uint8_t *data, size_t len);
uint8_t serein_core_validate_ciphertext(const uint8_t *iv, size_t iv_len, const uint8_t *cipher, size_t cipher_len);
int64_t serein_core_history_page_limit(int64_t requested);
const uint8_t *serein_core_version(void);
uint8_t *serein_core_alloc(size_t len);
void serein_core_dealloc(uint8_t *data, size_t len);

/* Development ratchet foundation: directional symmetric chains + AES-256-GCM.
 * Not a complete Double Ratchet until the DH/key-establishment layer is integrated.
 * Snapshot bytes contain secrets and must be locally AEAD-encrypted before storage. */
#define SEREIN_RATCHET_HEADER_LEN 22
#define SEREIN_RATCHET_MAX_SKIPPED_PER_CHAIN 1000
#define SEREIN_RATCHET_MAX_SKIPPED_PER_SESSION 2000
#define SEREIN_RATCHET_MAX_PLAINTEXT_BYTES 32768
#define SEREIN_RATCHET_MAX_AAD_BYTES 4096
typedef struct SereinRatchet SereinRatchet;
int32_t serein_core_ratchet_derive_chains(const uint8_t bootstrap_secret[32], const uint8_t session_id[16],
                                           uint8_t initiator_direction, uint8_t output[64]);
int32_t serein_core_ratchet_root_step(const uint8_t root_key[32], const uint8_t dh_output[32], uint8_t output[64]);
SereinRatchet *serein_core_ratchet_new(const uint8_t session_id[16], uint8_t send_direction,
                                        const uint8_t send_chain_key[32], const uint8_t receive_chain_key[32]);
SereinRatchet *serein_core_ratchet_restore(const uint8_t *snapshot, size_t snapshot_len);
void serein_core_ratchet_free(SereinRatchet *handle);
size_t serein_core_ratchet_snapshot_len(const SereinRatchet *handle);
intptr_t serein_core_ratchet_snapshot(const SereinRatchet *handle, uint8_t *out, size_t out_capacity);
/* Encrypt returns ciphertext bytes written; decrypt returns plaintext bytes written.
 * Negative results indicate invalid arguments (-1), invalid state/input (-2/-3),
 * session/direction/replay failure (-4), authentication failure (-5), internal
 * counter/KDF failure (-6), or skipped-key bounds (-7). */
intptr_t serein_core_ratchet_encrypt(SereinRatchet *handle, const uint8_t nonce[12],
                                     const uint8_t *plaintext, size_t plaintext_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *header_out, size_t header_capacity,
                                     uint8_t *ciphertext_out, size_t ciphertext_capacity);
intptr_t serein_core_ratchet_decrypt(SereinRatchet *handle, const uint8_t *header, const uint8_t nonce[12],
                                     const uint8_t *ciphertext, size_t ciphertext_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *plaintext_out, size_t plaintext_capacity);

/* Development X25519 Double Ratchet foundation; session establishment and
 * peer authentication are not provided. Bootstrap secrets and snapshots are
 * sensitive: never persist or transmit them in plaintext. */
#define SEREIN_DOUBLE_RATCHET_HEADER_LEN 58
typedef struct SereinDoubleRatchet SereinDoubleRatchet;
int32_t serein_core_double_ratchet_public_from_private(const uint8_t private_key[32], uint8_t public_key_out[32]);
SereinDoubleRatchet *serein_core_double_ratchet_new_initiator(const uint8_t session_id[16], uint8_t send_direction,
                                                               const uint8_t bootstrap_secret[32],
                                                               const uint8_t local_dh_private[32],
                                                               const uint8_t remote_dh_public[32]);
SereinDoubleRatchet *serein_core_double_ratchet_new_responder(const uint8_t session_id[16], uint8_t send_direction,
                                                               const uint8_t bootstrap_secret[32],
                                                               const uint8_t local_dh_private[32],
                                                               const uint8_t remote_dh_public[32]);
void serein_core_double_ratchet_free(SereinDoubleRatchet *handle);
size_t serein_core_double_ratchet_snapshot_len(const SereinDoubleRatchet *handle);
intptr_t serein_core_double_ratchet_snapshot(const SereinDoubleRatchet *handle, uint8_t *out, size_t out_capacity);
SereinDoubleRatchet *serein_core_double_ratchet_restore(const uint8_t *snapshot, size_t snapshot_len);
/* Encrypt/decrypt return byte count or negative result: -1 invalid pointer/range,
 * -2 invalid state/input, -4 session/direction/replay, -5 authentication,
 * -6 counter/KDF, -7 skipped-key bound. Callers must guarantee unique AES-GCM
 * nonces and provide fresh OS-CSPRNG DH private bytes when needed. */
intptr_t serein_core_double_ratchet_encrypt(SereinDoubleRatchet *handle, const uint8_t nonce[12],
                                             const uint8_t *plaintext, size_t plaintext_len,
                                             const uint8_t *aad, size_t aad_len,
                                             const uint8_t *new_local_dh_private_or_null,
                                             uint8_t *header_out, size_t header_capacity,
                                             uint8_t *ciphertext_out, size_t ciphertext_capacity);
intptr_t serein_core_double_ratchet_decrypt(SereinDoubleRatchet *handle, const uint8_t *header, const uint8_t nonce[12],
                                             const uint8_t *ciphertext, size_t ciphertext_len,
                                             const uint8_t *aad, size_t aad_len,
                                             const uint8_t new_local_dh_private[32],
                                             uint8_t *plaintext_out, size_t plaintext_capacity);

#define SEREIN_PACKET_HEADER_LEN 37
#define SEREIN_MAX_UDP_PACKET_LEN 1232
#define SEREIN_MAX_PACKET_PAYLOAD (SEREIN_MAX_UDP_PACKET_LEN - SEREIN_PACKET_HEADER_LEN)

typedef struct SereinPacketView {
    const uint8_t *sender_id;
    const uint8_t *receiver_id;
    uint8_t payload_type;
    const uint8_t *payload;
    size_t payload_len;
} SereinPacketView;

/* Payload type values: 1=text, 2=audio, 3=video, 4=control.
 * This framing provides no encryption, authentication, replay protection, or reliability.
 * Packet-view pointers borrow packet memory; keep it alive and unchanged while in use.
 * Input/output regions must be valid and non-overlapping where output is mutable. */
uint8_t serein_core_packet_view(const uint8_t *packet, size_t packet_len, SereinPacketView *out_view);
intptr_t serein_core_packet_encode(const uint8_t *sender_id, const uint8_t *receiver_id,
                                   uint8_t payload_type, const uint8_t *payload, size_t payload_len,
                                   uint8_t *output, size_t output_capacity);

/* Signed endpoint call-control envelope v1. Sign private-key operations stay in
 * platform keystores; these functions return canonical signing bytes, assemble
 * signed wire messages, and verify them against a caller-pinned P-256 SEC1 key.
 * Replay guard is volatile and must be recreated only for a new call/epoch. */
typedef struct SignedCallControl SignedCallControl;
typedef struct CallControlReplayGuard CallControlReplayGuard;

/* Volatile client lifecycle gate. These FFI transitions are controller hooks,
 * not wire authentication: only call them after the transport and shared-core
 * trust checks named by each gate have actually passed. Phases: Creating=0,
 * Ringing=1, Connecting=2, Connected=3, Reconnecting=4, Ended=5. Timer APIs
 * take caller-supplied monotonic milliseconds, never wall-clock timestamps. */
typedef struct SereinCallLifecycle SereinCallLifecycle;
SereinCallLifecycle *serein_core_call_lifecycle_new(const uint8_t call_id[16], const uint8_t local_device_id[16]);
void serein_core_call_lifecycle_free(SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_phase(const SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_invite_delivered(SereinCallLifecycle *handle, const uint8_t device_id[16]);
int32_t serein_core_call_lifecycle_answer_won(SereinCallLifecycle *handle, const uint8_t device_id[16]);
int32_t serein_core_call_lifecycle_peer_identity_verified(SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_epoch_verified(SereinCallLifecycle *handle, uint64_t expected_epoch, uint64_t peer_epoch);
int32_t serein_core_call_lifecycle_layer1_confirmed(SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_layer2_confirmed(SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_media_ready(SereinCallLifecycle *handle, uint64_t monotonic_ms);
/* Record the peer's signed mutual media-readiness proof for this session. Local
 * readiness alone can never reach Connected: this gate fails with -4 until both
 * key layers are confirmed, and `media_ready` fails with -4 until it is set. */
int32_t serein_core_call_lifecycle_mutual_media_confirmed(SereinCallLifecycle *handle);
/* 1 when the mutual media proof is held, 0 otherwise (including a null handle). */
int32_t serein_core_call_lifecycle_mutual_media_ready(const SereinCallLifecycle *handle);
int32_t serein_core_call_lifecycle_begin_reconnect(SereinCallLifecycle *handle, uint64_t monotonic_ms);
/* Resume a reconnecting call. Every setup gate must be re-armed from fresh
 * verified evidence first, otherwise this fails with -4 (NotReady). */
int32_t serein_core_call_lifecycle_resume_connected(SereinCallLifecycle *handle, uint64_t monotonic_ms);
int32_t serein_core_call_lifecycle_end(SereinCallLifecycle *handle, uint8_t reason, uint64_t monotonic_ms);
int64_t serein_core_call_lifecycle_connected_elapsed_ms(const SereinCallLifecycle *handle, uint64_t monotonic_ms);
/* Mutual media readiness (kind 11). Both endpoints declare the profile they run,
 * then each proves it decoded the other's audio. Bodies are ordinary versioned
 * setup bodies, so they travel inside the signed call-control envelope. */
typedef struct SereinMediaReadiness SereinMediaReadiness;
#define SEREIN_CALL_CONTROL_MEDIA_READY 11
#define SEREIN_MEDIA_READY_DECLARE_PHASE 1
#define SEREIN_MEDIA_READY_PROOF_PHASE 2
#define SEREIN_MEDIA_READY_STATUS_LOCAL 1
#define SEREIN_MEDIA_READY_STATUS_PEER_PROVEN 2
#define SEREIN_MEDIA_READY_STATUS_MUTUAL 4
SereinMediaReadiness *serein_core_media_readiness_new(uint8_t profile, uint32_t sample_rate,
    uint16_t frame_bytes, const uint8_t nonce[32]);
void serein_core_media_readiness_free(SereinMediaReadiness *handle);
intptr_t serein_core_media_readiness_declare_body(const SereinMediaReadiness *handle,
    uint8_t *output, size_t capacity);
intptr_t serein_core_media_readiness_proof_body(SereinMediaReadiness *handle, uint32_t decoded_frames,
    uint8_t *output, size_t capacity);
int32_t serein_core_media_readiness_local_ready(SereinMediaReadiness *handle, uint8_t encoder_started,
    uint8_t decoder_ready);
int32_t serein_core_media_readiness_accept(SereinMediaReadiness *handle, uint8_t phase,
    const uint8_t *payload, size_t payload_len);
int32_t serein_core_media_readiness_status(const SereinMediaReadiness *handle);
intptr_t serein_core_media_readiness_nonce(const SereinMediaReadiness *handle, uint8_t *output,
    size_t capacity);
/* Video frame plane. A frame is version(1) || profile(1) || flags(1) || payload, and
 * the header travels inside the encrypted media object so a relay can neither flip the
 * keyframe bit nor relabel the profile. The receiver refuses delta frames until a
 * keyframe arrives, so a decoder can never start mid-GOP. */
#define SEREIN_VIDEO_FRAME_VERSION 1
#define SEREIN_VIDEO_FRAME_HEADER_BYTES 3
#define SEREIN_VIDEO_PROFILE_VP8_640X480_15 1
#define SEREIN_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15 2
#define SEREIN_VIDEO_FLAG_KEYFRAME 1
#define SEREIN_VIDEO_STATUS_SYNCHRONIZED 1
#define SEREIN_VIDEO_STATUS_WANTS_KEYFRAME 2
#define SEREIN_VIDEO_MAX_FRAME_BYTES (96u * 1024u)
#define SEREIN_VIDEO_MAX_H264_ACCESS_UNIT_BYTES (64u * 1024u)
typedef struct SereinVideoReceive SereinVideoReceive;
SereinVideoReceive *serein_core_video_receive_new(uint8_t profile);
void serein_core_video_receive_free(SereinVideoReceive *handle);
intptr_t serein_core_video_frame_encode(uint8_t profile, uint8_t keyframe,
    const uint8_t *payload, size_t payload_len, uint8_t *output, size_t capacity);
/* 1 accepted and copied, 0 waiting for a keyframe, -7 output too small
 * (required length returned; receiver state unchanged), other negative on error. */
int32_t serein_core_video_receive_accept(SereinVideoReceive *handle, const uint8_t *frame,
    size_t frame_len, size_t *payload_len_out, uint8_t *keyframe_out, uint8_t *output,
    size_t capacity);
int32_t serein_core_video_receive_note_failure(SereinVideoReceive *handle);
int32_t serein_core_video_receive_status(const SereinVideoReceive *handle);
/* 0 = none, 1 = first keyframe, 2 = after decode failure, 3 = periodic refresh, -1 = null. */
int32_t serein_core_video_receive_demand(const SereinVideoReceive *handle);
int32_t serein_core_video_receive_counters(const SereinVideoReceive *handle, uint64_t *out);

/* Complete call-control kind space. Every binding re-declares these numbers, so a
 * platform that narrows them silently drops whole features (rejoin, membership,
 * mutual media readiness); test/call-control-kind-parity.test.cjs pins them. */
#define SEREIN_CALL_CONTROL_KEY_SHARE 1
#define SEREIN_CALL_CONTROL_KEY_CONFIRMATION 2
#define SEREIN_CALL_CONTROL_REKEY_SHARE 3
#define SEREIN_CALL_CONTROL_CREATE_CALL 4
#define SEREIN_CALL_CONTROL_ACCEPT_CALL 5
#define SEREIN_CALL_CONTROL_DECLINE_CALL 6
#define SEREIN_CALL_CONTROL_LEAVE_CALL 7
#define SEREIN_CALL_CONTROL_END_CALL 8
#define SEREIN_CALL_CONTROL_REJOIN_PROOF 9
#define SEREIN_CALL_CONTROL_ADD_MEMBER 10
#define SEREIN_CALL_CONTROL_KEYFRAME_REQUEST 12
#define SEREIN_CALL_CONTROL_MAX_BODY_BYTES (64u * 1024u)
/* Versioned call-setup bodies: kind 1 phase 1=two public shares plus an optional
 * nonzero video-capability byte (audio-only legacy bodies remain exactly 64 bytes),
 * kind 1 phase 2=transcript hash + DER signature, kind 2 phase 1=confirmation. */
intptr_t serein_core_call_setup_body_encode(uint8_t kind, uint8_t phase, const uint8_t *payload,
    size_t payload_len, uint8_t *output, size_t capacity);
intptr_t serein_core_call_setup_body_decode(uint8_t kind, const uint8_t *body, size_t body_len,
    uint8_t *phase_out, uint8_t *payload_out, size_t capacity);
intptr_t serein_core_call_control_signing_bytes(uint8_t kind, const uint8_t call_id[16], uint64_t epoch,
    const uint8_t sender_device[16], const uint8_t recipient_device[16], const uint8_t nonce[32],
    const uint8_t *body, size_t body_len, uint8_t *output, size_t capacity);
intptr_t serein_core_call_control_encode(uint8_t kind, const uint8_t call_id[16], uint64_t epoch,
    const uint8_t sender_device[16], const uint8_t recipient_device[16], const uint8_t nonce[32],
    const uint8_t *body, size_t body_len, const uint8_t *signature_der, size_t signature_len,
    uint8_t *output, size_t capacity);
SignedCallControl *serein_core_call_control_decode(const uint8_t *wire, size_t wire_len);
int32_t serein_core_call_control_metadata(const SignedCallControl *handle, uint8_t *kind,
    uint8_t call_id_out[16], uint64_t *epoch, uint8_t sender_device_out[16],
    uint8_t recipient_device_out[16], uint8_t nonce_out[32]);
size_t serein_core_call_control_body_len(const SignedCallControl *handle);
intptr_t serein_core_call_control_body_copy(const SignedCallControl *handle, uint8_t *output, size_t capacity);
void serein_core_call_control_free(SignedCallControl *handle);
CallControlReplayGuard *serein_core_call_control_replay_guard_new(const uint8_t call_id[16], uint64_t epoch,
    const uint8_t local_device[16], const uint8_t peer_device[16]);
int32_t serein_core_call_control_replay_guard_verify(CallControlReplayGuard *guard,
    const SignedCallControl *envelope, const uint8_t sender_public_sec1[65], const uint8_t pinned_fingerprint[32]);
void serein_core_call_control_replay_guard_free(CallControlReplayGuard *guard);

/* Two-party signed call setup primitive. Audio-only v1 canonical bytes remain
 * compatible; a selected video profile uses the separate v2 signing domain.
 * This is not a network protocol or a usable calling feature. Endpoint code
 * supplies fresh CSPRNG
 * X25519 private inputs and externally signs the exact canonical transcript
 * with its pinned P-256 device-signing key. It verifies both signatures,
 * derives two independent endpoint-only secrets, and requires two-layer key
 * confirmation before media-session creation. The caller remains responsible for
 * authenticated directory/pin policy, one-time call/nonce freshness, and
 * transporting setup messages. Not group calling or post-quantum security.
 */
/* Versioned call cipher-suite registry and negotiation.
 * Suite 2 (v2_aes256gcm_chacha20poly1305, preferred default) uses Layer 1
 * AES-256-GCM + Layer 2 ChaCha20-Poly1305 with independent keys across Web
 * (WASM), Android, and iOS (implemented = 1, distinct_algorithms = 1).
 * Suite 1 (legacy_v1_dual_aes256gcm) uses two separate keys, both AES-256-GCM
 * (implemented = 1, distinct_algorithms = 0), retained for explicit v1 compat. */
#define SEREIN_CALL_SUITE_LEGACY_V1_AES256GCM_DUAL 1
#define SEREIN_CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305 2
#define SEREIN_CALL_SUITE_BIT_LEGACY_V1 (1u << 0)
#define SEREIN_CALL_SUITE_BIT_V2_AES_CHACHA (1u << 1)
uint16_t serein_core_call_suite_supported_mask(void);
uint16_t serein_core_call_suite_known_mask(void);
uint8_t serein_core_call_suite_is_implemented(uint16_t suite_id);
uint8_t serein_core_call_suite_distinct_algorithms(uint16_t suite_id);
/* Returns positive suite ID, or -1 empty mask, -2 unknown bit, -3 unimplemented
 * mutual suite, -4 no mutual suite. */
int32_t serein_core_call_suite_negotiate(uint16_t local_mask, uint16_t peer_mask);

typedef struct SereinCallMediaSession SereinCallMediaSession;
typedef struct SereinCallHandshakeTranscript SereinCallHandshakeTranscript;
typedef struct SereinCallEphemeralKeys SereinCallEphemeralKeys;
typedef struct SereinEstablishedCallHandshake SereinEstablishedCallHandshake;
SereinCallHandshakeTranscript *serein_core_call_handshake_transcript_new(
    const uint8_t call_id[16], uint64_t membership_epoch, const uint8_t relay_nonce[32],
    uint16_t media_profile, const uint8_t initiator_device_id[16],
    const uint8_t initiator_layer1_public[32], const uint8_t initiator_layer2_public[32],
    const uint8_t initiator_signing_public_sec1[65], const uint8_t responder_device_id[16],
    const uint8_t responder_layer1_public[32], const uint8_t responder_layer2_public[32],
    const uint8_t responder_signing_public_sec1[65]);
SereinCallHandshakeTranscript *serein_core_call_handshake_transcript_new_with_suite(
    const uint8_t call_id[16], uint64_t membership_epoch, const uint8_t relay_nonce[32],
    uint16_t media_profile, uint16_t cipher_suite, const uint8_t initiator_device_id[16],
    const uint8_t initiator_layer1_public[32], const uint8_t initiator_layer2_public[32],
    const uint8_t initiator_signing_public_sec1[65], const uint8_t responder_device_id[16],
    const uint8_t responder_layer1_public[32], const uint8_t responder_layer2_public[32],
    const uint8_t responder_signing_public_sec1[65]);
SereinCallHandshakeTranscript *serein_core_call_handshake_transcript_for_room(
    const uint8_t call_id[16], uint64_t membership_epoch, const uint8_t relay_nonce[32],
    uint16_t media_profile, const uint8_t room_commitment[32],
    const uint8_t initiator_device_id[16],
    const uint8_t initiator_layer1_public[32], const uint8_t initiator_layer2_public[32],
    const uint8_t initiator_signing_public_sec1[65], const uint8_t responder_device_id[16],
    const uint8_t responder_layer1_public[32], const uint8_t responder_layer2_public[32],
    const uint8_t responder_signing_public_sec1[65]);
SereinCallHandshakeTranscript *serein_core_call_handshake_transcript_for_room_with_suite(
    const uint8_t call_id[16], uint64_t membership_epoch, const uint8_t relay_nonce[32],
    uint16_t media_profile, uint16_t cipher_suite, const uint8_t room_commitment[32],
    const uint8_t initiator_device_id[16],
    const uint8_t initiator_layer1_public[32], const uint8_t initiator_layer2_public[32],
    const uint8_t initiator_signing_public_sec1[65], const uint8_t responder_device_id[16],
    const uint8_t responder_layer1_public[32], const uint8_t responder_layer2_public[32],
    const uint8_t responder_signing_public_sec1[65]);
uint16_t serein_core_call_handshake_transcript_suite(const SereinCallHandshakeTranscript *handle);
uint16_t serein_core_call_handshake_suite(const SereinEstablishedCallHandshake *handle);
size_t serein_core_call_handshake_transcript_len(const SereinCallHandshakeTranscript *handle);
intptr_t serein_core_call_handshake_transcript_copy(const SereinCallHandshakeTranscript *handle,
    uint8_t *output, size_t capacity);
void serein_core_call_handshake_transcript_free(SereinCallHandshakeTranscript *handle);
SereinCallEphemeralKeys *serein_core_call_handshake_ephemeral_new(
    const uint8_t layer1_private[32], const uint8_t layer2_private[32]);
int32_t serein_core_call_handshake_ephemeral_public(const SereinCallEphemeralKeys *handle,
    uint8_t layer1_out[32], uint8_t layer2_out[32]);
void serein_core_call_handshake_ephemeral_free(SereinCallEphemeralKeys *handle);
/* role is 0=initiator, 1=responder; signature inputs are canonical DER, 8..72 bytes. */
SereinEstablishedCallHandshake *serein_core_call_handshake_establish(
    const SereinCallEphemeralKeys *ephemeral, const SereinCallHandshakeTranscript *transcript,
    uint8_t role, const uint8_t local_device_id[16],
    const uint8_t initiator_signing_public_sec1[65], const uint8_t *initiator_signature_der,
    size_t initiator_signature_len, const uint8_t responder_signing_public_sec1[65],
    const uint8_t *responder_signature_der, size_t responder_signature_len);
int32_t serein_core_call_handshake_make_confirmation(
    const SereinEstablishedCallHandshake *handle, uint8_t output[64]);
int32_t serein_core_call_handshake_verify_confirmation(
    SereinEstablishedCallHandshake *handle, const uint8_t confirmation[64]);
/* Construct the media session inside shared core only after both confirmations;
 * raw app-E2EE secrets do not cross this ABI. */
SereinCallMediaSession *serein_core_call_handshake_media_session_new(
    const SereinEstablishedCallHandshake *handle, const uint8_t sender_device_id[16],
    const uint8_t recipient_device_id[16], uint8_t direction, uint8_t media_kind);
void serein_core_call_handshake_free(SereinEstablishedCallHandshake *handle);

/* Two-layer media-frame protection. Handles are created only by the confirmed
 * handshake API above; raw media secrets never cross this ABI. Returned plaintext
 * is caller-owned. */
#define SEREIN_CALL_MEDIA_VERSION 1
#define SEREIN_CALL_MEDIA_SUITE_V2_VERSION 2
#define SEREIN_CALL_MEDIA_HEADER_LEN 69
#define SEREIN_CALL_MEDIA_MAX_AUDIO_FRAME_BYTES (64u * 1024u)
#define SEREIN_CALL_MEDIA_MAX_VIDEO_FRAME_BYTES (2u * 1024u * 1024u - SEREIN_CALL_MEDIA_HEADER_LEN - 32u)
#define SEREIN_CALL_MEDIA_KIND_AUDIO 1
#define SEREIN_CALL_MEDIA_KIND_VIDEO 2
/* Encrypt assigns an increasing sequence. On insufficient output capacity it
 * returns -5 WITHOUT consuming a sequence. Other errors: -1 invalid arguments,
 * -2 invalid state, -3 bounds, -4 sequence exhausted. */
intptr_t serein_core_call_media_encrypt(SereinCallMediaSession *handle,
    const uint8_t *encoded_frame, size_t encoded_frame_len,
    uint8_t *wire_out, size_t wire_capacity);
/* Decrypt checks call/track binding, both AEAD layers and a 64-frame replay
 * window; receive state commits only after both tags authenticate. Errors:
 * -1 invalid arguments, -2 invalid state, -3 malformed/bounds, -4 replay,
 * -5 call/track mismatch, -6 authentication, -7 output too small,
 * -8 unsupported/unimplemented suite version. */
intptr_t serein_core_call_media_decrypt(SereinCallMediaSession *handle,
    const uint8_t *wire_frame, size_t wire_frame_len,
    uint8_t *encoded_frame_out, size_t output_capacity);
uint16_t serein_core_call_media_suite(const SereinCallMediaSession *handle);
void serein_core_call_media_free(SereinCallMediaSession *handle);
/* Reconnect ("rejoin") proof for this direction/track. Derives a 32-byte tag from
 * both endpoint media keys, bound to the full media context and to a fresh
 * 32-byte nonce. Peer tags are compared with the matching session on the other
 * side; a matching tag proves the peer still holds the same call keys.
 * Returns 1 on success, -1 for a null argument, -2 on a poisoned lock, -3 for an
 * all-zero nonce. */
int32_t serein_core_call_media_rejoin_tag(SereinCallMediaSession *handle,
                                          const uint8_t nonce[32],
                                          uint8_t output[32]);
/* Verify a peer reconnect proof with the shared-core derived key. Constant-time
 * compare lives in the bundle, so no client binding compares tags itself.
 * Returns 1 match, 0 mismatch, -1 null argument, -2 poisoned lock, -3 zero nonce. */
int32_t serein_core_call_media_verify_rejoin(SereinCallMediaSession *handle,
                                             const uint8_t nonce[32],
                                             const uint8_t peer_tag[32]);

/* Negotiated call audio profiles (shared by every client build). */
#define SEREIN_CALL_AUDIO_PROFILE_OPUS  1
#define SEREIN_CALL_AUDIO_PROFILE_PCM16 2
#define SEREIN_CALL_PLATFORM_UNKNOWN 0
#define SEREIN_CALL_PLATFORM_WEB     1
#define SEREIN_CALL_PLATFORM_ANDROID 2
#define SEREIN_CALL_PLATFORM_IOS     3
#define SEREIN_CALL_PCM16_SAMPLE_RATE    16000
#define SEREIN_CALL_PCM16_FRAME_SAMPLES  320
#define SEREIN_CALL_PCM16_FRAME_BYTES    640

/* Deterministic, symmetric profile selection: any iOS endpoint forces PCM16,
 * everything else keeps Opus. Out-of-range platform bytes are treated as unknown. */
int32_t serein_core_call_audio_profile(uint8_t local_platform, uint8_t peer_platform);
/* PCM16 frame size in bytes for the profile, or 0 when the profile is Opus. */
uint32_t serein_core_call_audio_frame_bytes(uint16_t profile);

#define SEREIN_CALL_VIDEO_CAP_VP8 1
#define SEREIN_CALL_VIDEO_CAP_H264_BASELINE_AVCC 2
/* Inputs must describe the exact endpoint pair. Pass zero video masks for an
 * audio-only call. Result: low byte audio, high byte video (zero if absent). */
uint16_t serein_core_call_media_profiles(uint8_t local_platform, uint8_t peer_platform,
    uint8_t local_video_capabilities, uint8_t peer_video_capabilities);
uint16_t serein_core_call_media_audio_profile(uint16_t packed);
uint16_t serein_core_call_media_video_profile(uint16_t packed);

/* Ciphertext-only packetization for relay objects capped at 900 bytes. The
 * packetizer writes repeated u64_be object_id + u16_be packet_length + packet
 * records. A reassembler is
 * volatile and per subscribed sender track; push requires output capacity at least
 * equal to the frame length declared in that packet's header. */
#define SEREIN_CALL_PACKET_OBJECT_MAX_BYTES 900
#define SEREIN_CALL_PACKET_FRAGMENT_HEADER_BYTES 20
#define SEREIN_CALL_PACKET_SCMF_HEADER_BYTES 69
#define SEREIN_CALL_PACKET_FRAGMENT_PAYLOAD_BYTES 811
#define SEREIN_CALL_PACKET_MAX_FRAME_BYTES (2u * 1024u * 1024u)
typedef struct SereinCallPacketReassembler SereinCallPacketReassembler;
intptr_t serein_core_call_packetize(const uint8_t *encrypted_frame, size_t frame_len,
    uint64_t first_object_id, uint8_t *records_out, size_t records_capacity);
/* Frame packet records for the relay and extract only an exact subscribed track. */
intptr_t serein_core_call_media_objects_encode(const uint8_t *records, size_t records_len,
    uint8_t media_kind, const uint8_t call_id[16], uint64_t epoch, const uint8_t sender_id[16],
    uint8_t *output, size_t capacity);
intptr_t serein_core_call_media_object_extract(const uint8_t *object, size_t object_len,
    uint8_t media_kind, const uint8_t call_id[16], uint64_t epoch, const uint8_t sender_id[16],
    uint8_t *output, size_t capacity);
SereinCallPacketReassembler *serein_core_call_packet_reassembler_new(void);
intptr_t serein_core_call_packet_reassembler_push(SereinCallPacketReassembler *handle,
    const uint8_t *packet, size_t packet_len, uint64_t object_id, uint64_t monotonic_ms,
    uint8_t *frame_out, size_t frame_capacity);
void serein_core_call_packet_reassembler_free(SereinCallPacketReassembler *handle);

/* Staged endpoint sender-key room runtime. Handles are volatile and never expose
 * raw sender keys or call secrets. Candidate/commit bodies are canonical room-control
 * encodings. Key envelopes are produced by the confirmed pairwise room handshake.
 * Negative error codes: -1 null/invalid argument, -2 invalid state, -3 malformed or
 * oversized input, -4 wrong pair/duplicate/unpinned key, -5 invalid candidate or proof
 * set, -6 unauthorized track, -7 media context/authentication, -8 output too small,
 * -9 replay, -10 invalid signature, -11 sequence exhausted. */
#define SEREIN_CALL_ROOM_SEALED_KEYS_BYTES 177
#define SEREIN_CALL_ROOM_MAX_DEVICES 8
#define SEREIN_CALL_ROOM_SIGNING_BYTES 146
#define SEREIN_CALL_ROOM_FRAME_HEADER_BYTES 88
#define SEREIN_CALL_ROOM_FRAME_TAG_BYTES 16
#define SEREIN_CALL_ROOM_FRAME_SIGNATURE_MAX_BYTES 72
typedef struct SereinRoomMediaRuntime SereinRoomMediaRuntime;
SereinRoomMediaRuntime *serein_core_call_room_new(const uint8_t call_id[16],
    const uint8_t local_device_id[16], uint64_t epoch, const uint8_t commitment[32]);
SereinRoomMediaRuntime *serein_core_call_room_new_with_suite(const uint8_t call_id[16],
    const uint8_t local_device_id[16], uint64_t epoch, const uint8_t commitment[32],
    uint16_t cipher_suite);
uint16_t serein_core_call_room_suite(const SereinRoomMediaRuntime *handle);
int32_t serein_core_call_room_tip(const SereinRoomMediaRuntime *handle,
    uint64_t *epoch_out, uint8_t commitment_out[32]);
/* pin_block: u8 count || count * (device_id[16] || signing_public_sec1[65]).
 * Candidate body is canonical room-candidate wire bytes with the pinned fingerprints.
 * local layers are fresh CSPRNG sender-key layers copied into zeroizing core storage. */
int32_t serein_core_call_room_stage(SereinRoomMediaRuntime *handle,
    const uint8_t *candidate_body, size_t candidate_body_len,
    const uint8_t *pin_block, size_t pin_block_len,
    const uint8_t local_layer1_private[32], const uint8_t local_layer2_private[32],
    uint64_t *target_epoch_out, uint8_t target_commitment_out[32]);
intptr_t serein_core_call_room_wrap_for(SereinRoomMediaRuntime *handle,
    const uint8_t peer_device_id[16], const SereinEstablishedCallHandshake *pair,
    const uint8_t nonce1[12], const uint8_t nonce2[12],
    uint8_t *envelope_out, size_t envelope_capacity);
int32_t serein_core_call_room_install_from(SereinRoomMediaRuntime *handle,
    const uint8_t peer_device_id[16], const SereinEstablishedCallHandshake *pair,
    const uint8_t *envelope, size_t envelope_len);
intptr_t serein_core_call_room_ready_signing_bytes(const SereinRoomMediaRuntime *handle,
    uint8_t *output, size_t capacity);
int32_t serein_core_call_room_abort(SereinRoomMediaRuntime *handle,
    uint64_t target_epoch, const uint8_t target_commitment[32]);
/* signatures: u8 count || count * (device_id[16] || fixed_p256_signature[64]). */
int32_t serein_core_call_room_commit(SereinRoomMediaRuntime *handle,
    uint64_t target_epoch, const uint8_t target_commitment[32],
    const uint8_t *signatures, size_t signatures_len);
/* Converts platform-produced DER ECDSA to fixed 64-byte r||s for readiness proofs. */
int32_t serein_core_call_room_p256_fixed_signature(const uint8_t *der, size_t der_len,
    uint8_t fixed_out[64]);
/* Seals an already-encoded frame but leaves it unsigned: returns the sealed frame
 * length, writes exact signing bytes (SEREIN_CALL_ROOM_SIGNING_BYTES) for the local
 * pinned device key, and consumes the media sequence even if signing is abandoned. */
intptr_t serein_core_call_room_seal_for_signature(SereinRoomMediaRuntime *handle,
    uint8_t media_kind, uint16_t codec_profile,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed_out, size_t sealed_capacity,
    uint8_t *signing_out, size_t signing_capacity);
intptr_t serein_core_call_room_attach_signature(const SereinRoomMediaRuntime *handle,
    const uint8_t *sealed_frame, size_t sealed_frame_len,
    const uint8_t *signature_der, size_t signature_len,
    uint8_t *output, size_t output_capacity);
intptr_t serein_core_call_room_open(SereinRoomMediaRuntime *handle,
    uint8_t media_kind, uint16_t codec_profile, const uint8_t sender_device_id[16],
    const uint8_t *frame, size_t frame_len,
    uint8_t *plaintext_out, size_t plaintext_capacity);
void serein_core_call_room_free(SereinRoomMediaRuntime *handle);

/* Sender-key room packetization and public SRGM track header helpers. */
#define SEREIN_CALL_ROOM_MEDIA_OBJECT_HEADER_BYTES 48
#define SEREIN_CALL_ROOM_MEDIA_OBJECT_MAX_BYTES 948
#define SEREIN_CALL_ROOM_PACKET_OBJECT_MAX_BYTES 900
typedef struct SereinRoomPacketReassembler SereinRoomPacketReassembler;
intptr_t serein_core_call_room_packetize(const uint8_t *signed_frame, size_t frame_len,
    uint64_t first_object_id, uint8_t *records_out, size_t records_capacity);
intptr_t serein_core_call_room_media_objects_encode(const uint8_t *records, size_t records_len,
    uint8_t media_kind, uint16_t codec_profile, const uint8_t call_id[16], uint64_t epoch,
    const uint8_t sender_id[16], uint8_t *output, size_t capacity);
intptr_t serein_core_call_room_media_object_extract(const uint8_t *object, size_t object_len,
    uint8_t media_kind, uint16_t codec_profile, const uint8_t call_id[16], uint64_t epoch,
    const uint8_t sender_id[16], uint8_t *output, size_t capacity);
SereinRoomPacketReassembler *serein_core_call_room_packet_reassembler_new(void);
intptr_t serein_core_call_room_packet_reassembler_push(SereinRoomPacketReassembler *handle,
    const uint8_t *packet, size_t packet_len, uint64_t object_id, uint64_t monotonic_ms,
    uint8_t *frame_out, size_t frame_capacity);
void serein_core_call_room_packet_reassembler_free(SereinRoomPacketReassembler *handle);

/* Room-control wire helpers. Canonical bodies have version || phase prefix.
 * roster_block: u8 count || count * (account[16] || device[16] || fingerprint[32]).
 * route_block: u8 count || count * (sender[16] || kind || profile_be16 ||
 *   recipient_count || recipients[recipient_count][16]). */
intptr_t serein_core_call_room_candidate_encode(uint64_t predecessor_epoch,
    const uint8_t predecessor_commitment[32], uint64_t target_epoch,
    const uint8_t *roster_block, size_t roster_block_len,
    const uint8_t *route_block, size_t route_block_len,
    uint8_t *output, size_t output_capacity);
int32_t serein_core_call_room_bootstrap_commitment(const uint8_t call_id[16], uint64_t epoch,
    const uint8_t *roster_block, size_t roster_block_len, uint8_t commitment_out[32]);
intptr_t serein_core_call_room_key_envelope_encode(uint64_t target_epoch,
    const uint8_t commitment[32], const uint8_t sender_device_id[16],
    const uint8_t sealed_envelope[SEREIN_CALL_ROOM_SEALED_KEYS_BYTES],
    uint8_t *output, size_t output_capacity);
intptr_t serein_core_call_room_ready_encode(uint64_t target_epoch,
    const uint8_t commitment[32], const uint8_t signature_fixed[64],
    uint8_t *output, size_t output_capacity);
intptr_t serein_core_call_room_commit_encode(uint64_t predecessor_epoch,
    const uint8_t predecessor_commitment[32], uint64_t target_epoch,
    const uint8_t target_commitment[32], uint8_t *output, size_t output_capacity);
/* Returns 1 candidate, 2 key envelope, 3 ready, 4 commit, or a negative error. */
int32_t serein_core_call_room_control_phase(const uint8_t *body, size_t body_len);
int32_t serein_core_call_room_candidate_inspect(const uint8_t *body, size_t body_len,
    uint64_t *target_epoch_out, uint64_t *predecessor_epoch_out,
    uint8_t predecessor_commitment_out[32], uint8_t *roster_count_out, uint8_t *route_count_out);
int32_t serein_core_call_room_candidate_roster_copy(const uint8_t *body, size_t body_len,
    uint8_t index, uint8_t account_out[16], uint8_t device_out[16], uint8_t fingerprint_out[32]);
int32_t serein_core_call_room_candidate_route_meta(const uint8_t *body, size_t body_len,
    uint8_t index, uint8_t sender_out[16], uint8_t *kind_out, uint16_t *profile_out,
    uint8_t *recipients_count_out);
int32_t serein_core_call_room_candidate_route_recipient_copy(const uint8_t *body, size_t body_len,
    uint8_t route_index, uint8_t recipient_index, uint8_t device_out[16]);
int32_t serein_core_call_room_key_envelope_inspect(const uint8_t *body, size_t body_len,
    uint64_t *target_epoch_out, uint8_t commitment_out[32], uint8_t sender_device_id_out[16]);
int32_t serein_core_call_room_ready_inspect(const uint8_t *body, size_t body_len,
    uint64_t *target_epoch_out, uint8_t commitment_out[32], uint8_t signature_out[64]);
int32_t serein_core_call_room_commit_inspect(const uint8_t *body, size_t body_len,
    uint64_t *predecessor_epoch_out, uint8_t predecessor_commitment_out[32],
    uint64_t *target_epoch_out, uint8_t target_commitment_out[32]);

/* Server identity trust operations. Bootstrap is permitted only after the caller
 * validates platform HTTPS to the configured origin. Pin is a 94-byte opaque record. */
#define SEREIN_SERVER_IDENTITY_PIN_LEN 94
#define SEREIN_SERVER_IDENTITY_CERTIFICATE_MAX_LEN 232
uint8_t serein_server_identity_bootstrap(const uint8_t *certificate, size_t certificate_len,
    uint8_t *pin_out, size_t pin_out_len);
uint8_t serein_server_identity_update(const uint8_t *certificate, size_t certificate_len,
    uint8_t *pin_in_out, size_t pin_len);
uint8_t serein_server_identity_verify_proof(const uint8_t *certificate, size_t certificate_len,
    const uint8_t *challenge, size_t challenge_len, const uint8_t *signature, size_t signature_len);
/* Verify the pinned identity's signature over one exact browser WebTransport endpoint
 * (origin, authority, path, moqt-22, TLS leaf SHA-256, validity window, fresh challenge). */
uint8_t serein_server_identity_verify_webtransport_binding(
    const uint8_t *certificate, size_t certificate_len, const uint8_t *pin, size_t pin_len,
    const uint8_t *origin, size_t origin_len, const uint8_t *authority, size_t authority_len,
    const uint8_t *path, size_t path_len, const uint8_t *certificate_sha256,
    uint64_t not_before, uint64_t not_after, uint64_t now,
    const uint8_t *challenge, size_t challenge_len, const uint8_t *signature, size_t signature_len);

/* Browser-owned WebTransport MoQT adapter. A negative step result is terminal.
 * Device input is 16 bytes; step borrows non-overlapping input/output buffers. */
typedef struct WebCall WebCall;
WebCall *serein_web_call_new(const uint8_t *device);
int32_t serein_web_call_step(WebCall *handle, uint32_t op, uint64_t a, uint64_t b, uint64_t c,
    const uint8_t *input, size_t len, uint8_t *output, size_t capacity);
void serein_web_call_free(WebCall *handle);

/* Native QUIC/MOQT call-session client. These functions open only a hub session;
 * endpoint call authentication, control state, media E2EE and readiness remain
 * the calling client's responsibility. */
typedef struct SereinCallClientHandle SereinCallClientHandle;
SereinCallClientHandle *serein_call_client_connect(const uint8_t *config_json, size_t config_json_len);
const char *serein_call_client_last_error(void);
int32_t serein_call_client_send_control(SereinCallClientHandle *handle, const uint8_t *wire, size_t wire_len);
/* Publish (1) or subscribe (2) to the canonical call track. `track_device_id`
 * is local for publish and the remote sender for subscribe; `peer_device_id`
 * is the opposite endpoint. Alias is required only for publish. */
int32_t serein_call_client_send_track_request(SereinCallClientHandle *handle, uint8_t operation,
    const uint8_t *call_id, size_t call_id_len, uint64_t membership_epoch,
    const uint8_t *track_device_id, size_t track_device_id_len,
    const uint8_t *peer_device_id, size_t peer_device_id_len,
    uint8_t media_kind, uint64_t track_alias);
int32_t serein_call_client_send_room_track_request(SereinCallClientHandle *handle, uint8_t operation,
    const uint8_t *call_id, size_t call_id_len, uint64_t membership_epoch,
    const uint8_t *track_device_id, size_t track_device_id_len,
    uint8_t media_kind, uint16_t codec_profile, uint64_t track_alias);
int32_t serein_call_client_clear_call_tracks(SereinCallClientHandle *handle, const uint8_t *call_id, size_t call_id_len);
/* Send one validated, already two-layer encrypted SCMP fragment on a published alias. */
int32_t serein_call_client_send_media_object(SereinCallClientHandle *handle, uint64_t track_alias,
    uint64_t group_id, uint64_t object_id, const uint8_t *payload, size_t payload_len);
char *serein_call_client_poll_json(SereinCallClientHandle *handle, uint64_t timeout_ms);
void serein_call_client_string_free(char *value);
void serein_call_client_close(SereinCallClientHandle *handle);
#if defined(__ANDROID__)
int32_t serein_call_client_android_init(void *jni_env, void *android_context);
#endif
#ifdef __cplusplus
}
#endif
#endif
