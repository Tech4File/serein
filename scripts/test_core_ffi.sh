#!/usr/bin/env bash
# Host C ABI link/runtime smoke for the Rust static library and ratchet handles.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
cargo build --manifest-path "$ROOT/crates/serein-core/Cargo.toml" --locked --release
ARCHIVE="$ROOT/target/release/libserein_core.a"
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
    if (serein_core_call_lifecycle_media_ready(call, 10) != 1 || serein_core_call_lifecycle_phase(call) != 3) return 34;
    if (serein_core_call_lifecycle_connected_elapsed_ms(call, 15) != 5) return 35;
    if (serein_core_call_lifecycle_begin_reconnect(call, 20) != 1 || serein_core_call_lifecycle_phase(call) != 4) return 36;
    if (serein_core_call_lifecycle_connected_elapsed_ms(call, 90) != -1) return 37;
    if (serein_core_call_lifecycle_end(call, 1, 90) != 1 || serein_core_call_lifecycle_phase(call) != 5) return 38;
    serein_core_call_lifecycle_free(call);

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
