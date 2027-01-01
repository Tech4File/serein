const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

const header = read('crates/serein-core/include/serein_core.h');
const webBridge = read('frontend/web/core-bridge.js');
const jni = read('apps/android/app/src/main/cpp/serein_core_jni.c');
const androidNative = read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java');
const swiftBridge = read('apps/ios/SereinChat/SereinCoreBridge.swift');

/** Every call-related C symbol the shared bundle exports. */
function callSymbolsInHeader() {
  return [...header.matchAll(/serein_core_call_[a-z0-9_]+/g)].map(match => match[0]);
}

test('the shared core is one bundle used by all three client builds', () => {
  const buildScript = read('scripts/build_native_core.sh');
  const archiveScript = read('scripts/create_source_archive.py');
  // One Rust crate produces the static library every native client links.
  assert.match(buildScript, /CORE_MANIFEST="\$ROOT\/crates\/serein-call-client\/Cargo.toml"/);
  assert.match(buildScript, /install -m 0644 "\$ROOT\/crates\/serein-core\/include\/serein_core\.h"/);
  assert.match(buildScript, /android\)/);
  assert.match(buildScript, /ios\)/);
  // The same header ships in the source archive that clients are built from.
  assert.ok(archiveScript.includes('serein')) ;
  assert.match(read('crates/serein-core/Cargo.toml'), /crate-type = \["rlib", "cdylib", "staticlib"\]/);
  // The browser build consumes the same crate through WASM.
  assert.match(webBridge, /serein_core_call_lifecycle_new/);
});

test('every call symbol exported by the bundle is bound in the browser, Android, and iOS adapters', () => {
  const symbols = [...new Set(callSymbolsInHeader())];
  assert.ok(symbols.length > 20, 'the header should export the full call surface');
  const missing = [];
  for (const symbol of symbols) {
    if (!webBridge.includes(symbol)) missing.push(`web:${symbol}`);
    if (!jni.includes(symbol)) missing.push(`jni:${symbol}`);
    if (!swiftBridge.includes(symbol)) missing.push(`swift:${symbol}`);
  }
  assert.deepEqual(missing, [], `unbound shared-core call exports: ${missing.join(', ')}`);
});

test('reconnect resume, rejoin proof, and audio profile are exported and bound everywhere', () => {
  // Core declarations
  assert.match(header, /int32_t serein_core_call_lifecycle_resume_connected\(SereinCallLifecycle \*handle, uint64_t monotonic_ms\);/);
  assert.match(header, /int32_t serein_core_call_media_rejoin_tag\(SereinCallMediaSession \*handle,\s*const uint8_t nonce\[32\],\s*uint8_t output\[32\]\);/);
  assert.match(header, /int32_t serein_core_call_audio_profile\(uint8_t local_platform, uint8_t peer_platform\);/);
  assert.match(header, /uint32_t serein_core_call_audio_frame_bytes\(uint16_t profile\);/);
  assert.match(header, /int32_t serein_core_call_media_verify_rejoin\(SereinCallMediaSession \*handle,\s*const uint8_t nonce\[32\],\s*const uint8_t peer_tag\[32\]\);/);
  // Web / WASM
  assert.match(webBridge, /resumeConnected\(\) \{ ensureOpen\(\); status\(exports\.serein_core_call_lifecycle_resume_connected/);
  assert.match(webBridge, /rejoinTag\(nonceValue\) \{/);
  assert.match(webBridge, /verifyRejoin\(nonceValue, peerTagValue\) \{/);
  assert.match(webBridge, /async callAudioProfile\(\{ localPlatform = 0, peerPlatform = 0 \} = \{\}\)/);
  // Android JNI + Java
  assert.match(jni, /Java_io_serein_chat_SereinCoreNative_nativeCallMediaRejoinTag/);
  assert.match(jni, /Java_io_serein_chat_SereinCoreNative_nativeCallMediaVerifyRejoin/);
  assert.match(jni, /Java_io_serein_chat_SereinCoreNative_nativeCallAudioProfile/);
  assert.match(jni, /case 8: status = serein_core_call_lifecycle_resume_connected\(handle, now\); break;/);
  assert.match(androidNative, /synchronized void resumeConnected\(\) \{ transition\(8,0,0,0\); \}/);
  assert.match(androidNative, /synchronized byte\[\] rejoinTag\(byte\[\] nonce\)/);
  assert.match(androidNative, /synchronized boolean verifyRejoin\(byte\[\] nonce, byte\[\] peerTag\)/);
  assert.match(androidNative, /static int callAudioProfile\(int localPlatform, int peerPlatform\)/);
  // iOS
  assert.match(swiftBridge, /func resumeConnected\(\) throws/);
  assert.match(swiftBridge, /func rejoinTag\(nonce: Data\) throws -> Data/);
  assert.match(swiftBridge, /func verifyRejoin\(nonce: Data, peerTag: Data\) throws -> Bool/);
  assert.match(swiftBridge, /static func callAudioProfile\(localPlatform: UInt8, peerPlatform: UInt8\) -> UInt16/);
});

test('packed profile selection, video gating, and media-kind framing are exposed by all bindings', () => {
  assert.match(webBridge, /async callMediaProfiles\(/);
  assert.match(webBridge, /\[1, 2\]\.includes\(profile\)/);
  assert.match(webBridge, /mediaKind, callId: metadata\.callId/);
  assert.match(jni, /serein_core_call_media_profiles\(/);
  assert.match(jni, /Java_io_serein_chat_SereinCoreNative_nativeEncodeVideoFrame/);
  assert.match(jni, /Java_io_serein_chat_SereinCoreNative_nativeNewVideoReceiver/);
  assert.match(jni, /jbyteArray frame_array, jlong first_id, jint media_kind/);
  assert.match(androidNative, /final class VideoReceiver implements AutoCloseable/);
  assert.match(androidNative, /mediaKind, callUuidBytes\(call\), epoch/);
  assert.match(swiftBridge, /static func callMediaProfiles\(/);
  assert.match(swiftBridge, /final class VideoReceiver/);
  assert.match(swiftBridge, /mediaKind: UInt8 = 1/);
  assert.match(swiftBridge, /serein_core_call_media_objects_encode\(ptr\[0\], records\.count, mediaKind/);
});

test('the audio profile rule is owned by the core and only wrapped by clients', () => {
  const androidProfile = read('apps/android/app/src/main/java/io/serein/chat/SereinCallAudioProfile.java');
  const iosEngine = read('apps/ios/SereinChat/SereinChatEngine.swift');
  const webApp = read('frontend/web/app.js');
  const webProfile = read('frontend/web/call-profile.js');
  const coreProfile = read('crates/serein-core/src/call_profile.rs');
  // Core owns the decision.
  assert.match(coreProfile, /pub fn call_audio_profile_for_platforms\(local: u8, peer: u8\) -> u16/);
  assert.match(coreProfile, /if local == CALL_PLATFORM_IOS \|\| peer == CALL_PLATFORM_IOS \{/);
  // Android delegates to the bundled core and keeps the rule only as a fallback.
  assert.match(androidProfile, /return SereinCoreNative\.callAudioProfile\(platformCode\(localPlatform\), platformCode\(peerPlatform\)\);/);
  assert.match(androidProfile, /Only reachable if the bundled core is missing the export/);
  // iOS delegates per peer and folds with max().
  assert.match(iosEngine, /var profile = SereinCoreBridge\.callAudioProfile\(localPlatform: local, peerPlatform: local\)/);
  assert.match(iosEngine, /profile = max\(profile, SereinCoreBridge\.callAudioProfile\(localPlatform: local, peerPlatform: platformCode\(peer\)\)\)/);
  // The active Web call uses the shared selector for the pinned device, not a contact-wide aggregate.
  assert.match(webApp, /await window\.SereinCore\.callMediaProfiles\(\{\s*localPlatform,\s*peerPlatform,/);
  assert.match(webApp, /mediaProfile:\s*profiles\.packed,\s*localVideoCapabilities:\s*localVideoCaps,\s*localPlatform,\s*peerPlatform/);
  assert.match(webApp, /const audioProfile\s*=\s*callHandshakeCoordinator\.audioProfile;/);
  assert.match(webProfile, /global\.SereinCallProfile = Object\.freeze/);
  // The display/helper rule in JS still matches the core rule for every platform pair.
  const { negotiateAudioProfile } = (() => {
    const vm = require('node:vm');
    const context = vm.createContext({ console });
    vm.runInContext(webProfile, context);
    return context.SereinCallProfile;
  })();
  const codes = { 0: '', 1: 'web', 2: 'android', 3: 'ios' };
  for (const local of [0, 1, 2, 3]) {
    for (const peer of [0, 1, 2, 3]) {
      const expected = local === 3 || peer === 3 ? 2 : 1;
      const peers = codes[peer] ? [codes[peer]] : [];
      assert.equal(negotiateAudioProfile({ localPlatform: codes[local], peerPlatforms: peers }), expected,
        `fallback rule must match core for local=${local} peer=${peer}`);
    }
  }
});

test('the core test suite covers the new call exports', () => {
  const lifecycle = read('crates/serein-core/src/call_lifecycle.rs');
  const media = read('crates/serein-core/src/call_media.rs');
  const profile = read('crates/serein-core/src/call_profile.rs');
  assert.match(lifecycle, /fn resume_connected_requires_a_reconnecting_phase_and_complete_gates\(\)/);
  assert.match(lifecycle, /fn resume_connected_is_refused_outside_reconnecting\(\)/);
  assert.match(media, /fn rejoin_tags_match_only_for_the_same_context_and_nonce\(\)/);
  assert.match(media, /fn rejoin_tag_rejects_a_zero_nonce_and_foreign_key_material\(\)/);
  assert.match(media, /fn rejoin_ffi_writes_a_tag_and_rejects_invalid_arguments\(\)/);
  assert.match(media, /fn rejoin_verification_accepts_only_the_peer_side_of_the_same_context\(\)/);
  assert.match(media, /fn rejoin_verification_ffi_reports_match_mismatch_and_errors\(\)/);
  assert.match(profile, /fn rule_is_symmetric_so_both_endpoints_agree\(\)/);
  assert.match(profile, /fn ffi_entry_point_clamps_out_of_range_platforms\(\)/);
});

test('the shipped WASM bundle exports every call symbol the header promises', () => {
  const wasm = fs.readFileSync(path.join(root, 'frontend/web/serein_core.wasm'));
  const instance = new WebAssembly.Instance(new WebAssembly.Module(wasm));
  const exported = new Set(Object.keys(instance.exports));
  const promised = [...new Set(callSymbolsInHeader())].filter(symbol => symbol.startsWith('serein_core_call_'));
  const missing = promised.filter(symbol => !exported.has(symbol));
  assert.deepEqual(missing, [], `stale frontend/web/serein_core.wasm is missing: ${missing.join(', ')}`);
});

test('rejoin proof verification is owned by the core and never re-implemented in a client', () => {
  // The comparison must be a constant-time HMAC verify inside the bundle.
  const media = read('crates/serein-core/src/call_media.rs');
  assert.match(media, /mac\.verify_slice\(peer_tag\)\.is_ok\(\)/);
  assert.match(media, /Ok\(true\) => 1,\s*Ok\(false\) => 0,/);
  // Web: the bridge delegates the compare and returns a tri-state result.
  assert.match(webBridge, /const status = exports\.serein_core_call_media_verify_rejoin\(handle, noncePtr, tagPtr\);/);
  assert.match(webBridge, /if \(status === 1\) return true;\s*if \(status === 0\) return false;/);
  // No client compares tags itself.
  for (const file of [
    'frontend/web/core-bridge.js',
    'apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java',
    'apps/ios/SereinChat/SereinCoreBridge.swift',
  ]) {
    const source = read(file);
    assert.ok(!/constantTimeEqual|timingSafeEqual|MessageDigest\.isEqual/.test(source),
      `${file} must not carry its own constant-time tag comparison`);
  }
  // Android and iOS surface the same tri-state contract.
  assert.match(read('apps/android/app/src/main/java/io/serein/chat/SereinCoreNative.java'),
    /if \(status == 1\) return true;\s*if \(status == 0\) return false;/);
  assert.match(swiftBridge, /case 1: return true\s*case 0: return false/);
});
