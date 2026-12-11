const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const html = read('frontend/web/index.html');
const authCss = read('frontend/web/auth-responsive.css');
const workspaceCss = read('frontend/web/workspace.css');
const experienceCss = read('frontend/web/experience.css');
const app = read('frontend/web/app.js');
const androidEngine = read('apps/android/app/src/main/java/io/serein/chat/SereinChatEngine.java');
const iosEngine = read('apps/ios/SereinChat/SereinChatEngine.swift');
const backend = read('backend/src/main.rs');
const productionBackend = backend.slice(0, backend.indexOf('#[cfg(test)]\nmod tests'));
const callHub = read('backend/src/call_hub.rs');
const core = read('crates/serein-core/src/lib.rs');
const symmetricRatchet = read('crates/serein-core/src/ratchet.rs');
const doubleRatchet = read('crates/serein-core/src/double_ratchet.rs');
const securityDoc = fs.existsSync(path.join(root, 'SECURITY.md')) ? read('SECURITY.md') : '';
const callMediaDoc = fs.existsSync(path.join(root, 'docs/CALL_MEDIA_PRIMITIVES.md')) ? read('docs/CALL_MEDIA_PRIMITIVES.md') : '';

test('auth view scrolls through the document without the body trapping scroll input', () => {
  assert.match(authCss, /^html\.auth-visible\s*\{[^}]*\boverflow-y:\s*auto;/m);
  assert.match(authCss, /^body\.auth-visible\s*\{[^}]*\boverflow:\s*visible;/m);
  // Check the later-loaded stylesheet too: a body override can swallow input even when the document has a scrollbar.
  const authStyles = `${authCss}\n${experienceCss}`;
  assert.doesNotMatch(authStyles, /body\.auth-visible\s*(?:,\s*html\.auth-visible\s*)?\{[^}]*(?:\boverflow(?:-[xy])?:\s*(?:hidden|auto|scroll)|\boverscroll-behavior(?:-[xy])?:\s*(?:contain|none))\b/);
  assert.match(authCss, /body\.auth-visible #login, body\.auth-visible \.auth-main\s*\{[^}]*height:\s*auto/s);
  assert.match(authCss, /body\.auth-visible \.auth-card\s*\{\s*flex:\s*0 0 auto/s);
});

test('security modal has one bounded content scroller and device summaries avoid vertical text squeeze', () => {
  assert.match(html, /class="security-dialog-body"[\s\S]*?id="peerKeyControls"[\s\S]*?security-footnote[\s\S]*?class="connection-actions"/);
  assert.match(workspaceCss, /\.security-dialog-body\s*\{[^}]*overflow:\s*auto/s);
  assert.match(workspaceCss, /\.security-dialog \.peer-key-controls\s*\{\s*max-height:\s*none;\s*overflow:\s*visible/s);
  assert.match(experienceCss, /\.security-dialog \.peer-key-row\s*\{\s*display:\s*block;\s*padding:\s*0/s);
  assert.match(experienceCss, /\.security-dialog \.peer-key-summary\s*\{\s*display:\s*grid;\s*grid-template-columns:\s*minmax\(0, 1fr\) minmax\(/s);
  assert.match(experienceCss, /\.security-dialog \.peer-key-summary b\s*\{[^}]*overflow-wrap:\s*break-word/s);
});

test('GIF search controls keep intrinsic button width and let the search input shrink on narrow phones', () => {
  assert.match(experienceCss, /\.gif-search-wrap\s*\{\s*flex:\s*1;\s*\}/s);
  assert.match(experienceCss, /\.gif-search-wrap\s*\{\s*min-width:\s*0;\s*\}/s);
  assert.match(experienceCss, /\.gif-search-button\s*\{\s*width:\s*auto;\s*height:\s*auto/s);
  assert.match(experienceCss, /\.gif-search \.gif-search-button\s*\{[\s\S]*?min-width:\s*78px;[\s\S]*?height:\s*44px;[\s\S]*?border-radius:\s*12px;[\s\S]*?font-weight:\s*700/s);
  assert.match(experienceCss, /\.gif-search \.gif-search-clear\s*\{[\s\S]*?width:\s*44px;[\s\S]*?height:\s*44px;/s);
  assert.match(experienceCss, /@media \(max-width: 360px\)[\s\S]*?\.gif-search-button\s*\{\s*padding-inline:\s*8px/s);
  assert.match(experienceCss, /\*::-webkit-scrollbar-thumb\s*\{/);
});

test('web refreshes recipient device discovery before message/file fan-out and retries one stale key-directory snapshot', () => {
  assert.match(app, /async function deriveCandidateConversationKeys\(contact,allowSnapshotRefresh=true\)/);
  assert.match(app, /const snapshotMismatch=remote\.some\(item=>!activeIds\.has\(item\.device_id\)\)\|\|active\.some\(device=>!byId\.has\(device\.id\)\)/);
  assert.match(app, /if\(snapshotMismatch&&allowSnapshotRefresh\)\{\s*await refreshContacts\(\)/);
  const send = app.slice(app.indexOf('async function sendMessage('), app.indexOf('async function encryptAndUploadAttachment('));
  assert.ok(send.indexOf('await refreshContacts()') < send.indexOf('const targets=contact.devices.filter'));
  const upload = app.slice(app.indexOf('async function encryptAndUploadAttachment('), app.indexOf('function clearAttachmentPreview('));
  assert.ok(upload.indexOf('await refreshContacts()') < upload.indexOf('const targets=contact.devices.filter'));
  assert.match(app, /await refreshContacts\(\);contact=state\.contacts\.find\(item=>item\.devices\.some\(device=>device\.id===packet\.from\)\)/);
  const incoming = app.slice(app.indexOf('async function processPacket('), app.indexOf('async function handlePacket('));
  assert.ok(incoming.indexOf('await deriveCandidateConversationKeys(contact)') < incoming.indexOf('const peer=state.conversationKeys.get'));
  assert.match(incoming, /if\(!peer\?\.trusted\)\{if\(state\.selected\?\.id===contact\.id\)state\.peerKeyState='Sender device key changed or is not locally pinned\.'/);
});

test('file uploads rebuild one stale live-device manifest after refreshing contacts and keys', () => {
  const send = app.slice(app.indexOf('async function sendMessage('), app.indexOf('async function encryptAndUploadAttachment('));
  const upload = app.slice(app.indexOf('async function encryptAndUploadAttachment('), app.indexOf('function clearAttachmentPreview('));
  assert.match(send, /expectedRecipientDeviceIds[\s\S]*?stale_attachment_targets/);
  assert.match(upload, /retryManifestSnapshot=true/);
  assert.match(upload, /await refreshContacts\(\)[\s\S]*?encryptAndUploadAttachment\(file,false,contact\.id,true\)/);
  assert.match(upload, /No transfer was created[\s\S]*A changed pinned key will remain blocked/);
  assert.match(upload, /sendMessage\(null,attachment,contact,targets\.map\(device=>device\.id\)\)/);
  assert.match(upload, /created&&complete&&error\.code==='stale_attachment_targets'[\s\S]*?No chat notice was sent/);
  assert.match(upload, /A recipient device key differs from its local pin/);
  assert.match(upload, /A recipient device lowered its pinned ratchet capability/);
  assert.match(upload, /if\(!created&&error\.status===400&&error\.message==='manifest must include the sending session and every active recipient device'\)/);
});

test('native text and file sends refresh device discovery immediately and retry only snapshot races', () => {
  const androidSend = androidEngine.slice(androidEngine.indexOf('private CompletableFuture<Void> sendMessage('), androidEngine.indexOf('private List<Peer> trustedTargets()'));
  const androidUpload = androidEngine.slice(androidEngine.indexOf('CompletableFuture<Void> uploadAttachment('), androidEngine.indexOf('static String mimeType'));
  const iosSend = iosEngine.slice(iosEngine.indexOf('private func sendMessage(_ text:'), iosEngine.indexOf('private func trustedTargets('));
  const iosUpload = iosEngine.slice(iosEngine.indexOf('func sendFile('), iosEngine.indexOf('func localFile('));
  assert.match(androidSend, /refreshPeersForSend\(\)\.thenComposeAsync/);
  assert.match(androidUpload, /refreshPeersForSend\(\)\.thenComposeAsync/);
  assert.match(androidEngine, /private CompletableFuture<Void> refreshPeersForSend\(\)[\s\S]*?refreshPeers\(\)[\s\S]*?retry/);
  assert.match(iosSend, /try await refreshPeerKeysForSend\(\)[\s\S]*?trustedTargets\(\)/);
  assert.match(iosUpload, /try await refreshPeerKeysForSend\(\)[\s\S]*?trustedTargets\(\)/);
  assert.match(iosEngine, /catch ChatError\.deviceListChanged \{ try await refreshPeerKeys\(\) \}/);
});

test('transport audit distinguishes messaging, process-local call control, and unavailable call media', () => {
  assert.match(backend, /tokio::net::TcpListener::bind/);
  assert.match(backend, /WebSocketUpgrade/);
  assert.match(backend, /\"rest_call_routes\": \"retired_http_tombstone_quic_moq_only\"/);
  assert.match(backend, /\"control_plane\": \"source_implemented_unverified\"/);
  assert.match(backend, /\"quic_media_transport\": \"source_implemented_unverified\"/);
  assert.match(backend, /\"session_signaling\": \"source_implemented_unverified\"/);
  assert.match(backend, /\"mutual_media_readiness\":\s*\n?\s*\"mutual_signed_declare_and_proof_required_before_connected\"/);
  assert.match(backend, /\"single_seat_per_account\":\s*\n?\s*\"first_answer_wins_across_devices_with_one_bounded_handoff\"/);
  assert.match(backend, /\"account_call_exclusivity\":\s*\n?\s*\"one_active_call_per_account_across_all_devices_freed_on_drop\"/);
  assert.match(backend, /\"video_media\":\s*\n?\s*\"unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio\"/);
  // The frame plane is named separately so "framing exists" can never be read as "video works".
  assert.match(backend, /\"video_frame_plane\":\s*\n?\s*\"shared_core_framing_and_keyframe_gate_no_capture_no_encode_no_transport\"/);
  // The security page's offline snapshot must carry the same video claims, including the
  // new keyframe-request and media-transport ones: a fallback that omits an unavailable
  // feature reads as if the feature works.
  const security = read('frontend/web/security.js');
  assert.match(security, /video_keyframe_request:\s*\n?\s*'signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey'/);
  assert.match(security, /video_media_transport: 'sealed_media_object_wiring_source_only_unverified'/);
  assert.match(security, /video_media:\s*\n?\s*'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio'/);
  // The web codec path is its own claim: "encode/decode exists in source" is never
  // allowed to read as "video calls work".
  assert.match(backend, /\"video_web_codec\":\s*\n?\s*\"webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware\"/);
  // Push ringing is decided in the server; whether it can be *delivered* is a separate fact
  // and is read from the transport that actually started, so the second cannot hide behind
  // the first. A deployment with credentials reports the configured pair and still says the
  // first delivery is unproven; a deployment with none reports why.
  assert.match(backend, /\"push_ringing\":\s*\n?\s*\"server_decided_suppression_shared_core_nonce_only_payload_no_identifiers\"/);
  assert.match(backend, /\"push_ring_delivery\": state\.push_transport_state/);
  assert.match(backend, /configured_apns_and_fcm_pending_first_delivery/);
  assert.match(backend, /unavailable_no_provider_credentials/);
  assert.match(backend, /\.route\("\/api\/v1\/devices\/push"/);
  assert.match(backend, /\.route\("\/api\/v1\/push\/ring\/claim"/);
  assert.doesNotMatch(backend, /\"push_ringing\": "not_implemented"/);
  assert.match(backend, /\"call_data_persistence\": \"none_by_design\"/);
  assert.match(backend, /\.route\("\/api\/v1\/calls", any\(http_call_control_removed\)\)/);
  assert.match(backend, /\.route\("\/api\/v1\/calls\/\*rest", any\(http_call_control_removed\)\)/);
  assert.match(backend, /StatusCode::GONE/);
  assert.doesNotMatch(backend, /call_transport_unavailable/, 'the retired 501 handlers must be gone, not merely unreferenced');
  assert.doesNotMatch(backend, /\.route\("\/api\/v1\/calls", post\(create_call\)\)/);
  assert.match(backend, /media_transport\":\"unavailable/);
  assert.match(callHub, /fn revoke_relationship/);
  assert.doesNotMatch(callHub, /\b(?:info|warn|error|debug|trace)!/);
  assert.doesNotMatch(`${app}\n${read('apps/android/app/src/main/java/io/serein/chat/SereinConversationActivity.java')}\n${read('apps/ios/SereinChat/SereinProductView.swift')}`, /\/api\/v1\/calls/);
  if (callMediaDoc) {
    assert.match(callMediaDoc, /HTTP call routes are retired/);
    assert.match(callMediaDoc, /canonical-call-UUID/);
    assert.match(callMediaDoc, /exact matching subscription/);
    assert.match(callMediaDoc, /The current source does not establish usable cross-platform calling/);
  }
  if (securityDoc) {
    assert.match(securityDoc, /Call-specific retention\/logging boundary/);
    assert.match(securityDoc, /does not prohibit unrelated operational\/error diagnostics/);
  }
  assert.match(html, /Text messaging uses the server’s HTTPS and WebSocket endpoints/);
  assert.match(core, /This framing is NOT a transport protocol/);
  assert.doesNotMatch(`${productionBackend}\\n${app}`, /UdpSocket|RTCPeerConnection/);
});

test('shared Rust ratchets preserve transactional authentication and document bootstrap/security limits', () => {
  assert.ok(core.includes('symmetric chain ratchet, and a separate\n//! development-stage X25519 Double Ratchet'));
  assert.ok(core.includes('must not treat these modules as production-ready'));
  assert.match(symmetricRatchet, /authenticate\/decrypt with the ticket key, then commit/);
  assert.match(symmetricRatchet, /fn dropping_uncommitted_receive_ticket_preserves_chain_for_authentication_retry/);
  assert.match(symmetricRatchet, /fn tampered_ciphertext_does_not_consume_a_message_key/);
  assert.match(doubleRatchet, /temporary state copy and commit only after the GCM tag is verified/);
  assert.match(doubleRatchet, /fn double_ratchet_failed_authentication_does_not_commit_dh_or_chain_state/);
  assert.ok(doubleRatchet.includes('X3DH/signed-prekey directory handling, identity'));
});

test('recipient key pins and exact transfer manifests remain fail-closed with actionable stale-race errors', () => {
  assert.match(app, /const capabilityAccepted=\[2,3\]\.includes\(previousRatchetVersion\)&&ratchetVersion>=previousRatchetVersion/);
  assert.match(app, /previousFingerprint===fingerprint&&capabilityAccepted/);
  assert.match(app, /recipient device key changed or its ratchet capability was downgraded\. Sending remains blocked by the local pin/);
  assert.match(app, /Recipient devices changed again while preparing the encrypted upload\. No transfer was created/);
  assert.match(backend, /SELECT d\.id,d\.user_id FROM devices d WHERE d\.user_id IN \(\$1,\$2\) AND d\.revoked_at IS NULL AND EXISTS\(SELECT 1 FROM auth_sessions s WHERE s\.device_id=d\.id AND s\.user_id=d\.user_id AND s\.expires_at>now\(\)\)\s+ORDER BY d\.id FOR SHARE/);
  assert.match(backend, /if\s+supplied\s*!=\s*expected\s*\{[\s\S]*?manifest must include the sending session and every active recipient device/);
  assert.match(backend, /encrypted transfer quota advisory lock failed/);
  assert.match(backend, /encrypted transfer quota usage query failed/);
  assert.match(backend, /transfer quota lock unavailable/);
  assert.match(backend, /transfer quota usage unavailable/);
});
