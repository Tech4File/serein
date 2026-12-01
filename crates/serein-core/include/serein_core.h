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
int32_t serein_core_call_lifecycle_begin_reconnect(SereinCallLifecycle *handle, uint64_t monotonic_ms);
int32_t serein_core_call_lifecycle_end(SereinCallLifecycle *handle, uint8_t reason, uint64_t monotonic_ms);
int64_t serein_core_call_lifecycle_connected_elapsed_ms(const SereinCallLifecycle *handle, uint64_t monotonic_ms);
#define SEREIN_CALL_CONTROL_KEY_SHARE 1
#define SEREIN_CALL_CONTROL_KEY_CONFIRMATION 2
#define SEREIN_CALL_CONTROL_REKEY_SHARE 3
#define SEREIN_CALL_CONTROL_MAX_BODY_BYTES (64u * 1024u)
/* Versioned call-setup bodies: kind 1 phase 1=two public shares, kind 1 phase
 * 2=transcript hash + DER signature, kind 2 phase 1=two-layer confirmation. */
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

/* Experimental two-party signed call setup primitive. This is not a network
 * protocol or a usable calling feature. Endpoint code supplies fresh CSPRNG
 * X25519 private inputs and externally signs the exact canonical transcript
 * with its pinned P-256 device-signing key. It verifies both signatures,
 * derives two independent endpoint-only secrets, and requires two-layer key
 * confirmation before media-key export. The caller remains responsible for
 * authenticated directory/pin policy, one-time call/nonce freshness, and
 * transporting setup messages. Not group calling or post-quantum security.
 */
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
 * -5 call/track mismatch, -6 authentication, -7 output too small. */
intptr_t serein_core_call_media_decrypt(SereinCallMediaSession *handle,
    const uint8_t *wire_frame, size_t wire_frame_len,
    uint8_t *encoded_frame_out, size_t output_capacity);
void serein_core_call_media_free(SereinCallMediaSession *handle);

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
SereinCallPacketReassembler *serein_core_call_packet_reassembler_new(void);
intptr_t serein_core_call_packet_reassembler_push(SereinCallPacketReassembler *handle,
    const uint8_t *packet, size_t packet_len, uint64_t object_id, uint64_t monotonic_ms,
    uint8_t *frame_out, size_t frame_capacity);
void serein_core_call_packet_reassembler_free(SereinCallPacketReassembler *handle);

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
