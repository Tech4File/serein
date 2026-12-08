const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

test('calls use the project Rust QUIC/MOQT stack and Web pages route through the approved native companion', () => {
  const readme = read('README.md');
  const archPath = path.join(root, 'docs/MEDIA_STACK_EVALUATION.md');
  const architecture = fs.existsSync(archPath) ? fs.readFileSync(archPath, 'utf8') : '';
  const native = read('frontend/web/native-call-transport.js');
  const backend = read('backend/src/quic_client.rs') + read('backend/src/quic_server.rs') + read('backend/src/quic_moq.rs');
  assert.match(readme, /first-party QUIC\/TLS listener, MOQT control\/data handling/);
  assert.match(readme, /no new third-party calling dependency/);
  assert.match(readme, /WebRTC and alternate call relays are prohibited and absent/);
  assert.match(readme, /not complete/);
  if (architecture) {
    assert.match(architecture, /Do not use WebTransport, HTTP, WebSocket, WebRTC, P2P/);
    assert.match(architecture, /first-party Rust QUIC\/MOQT protocol and transport implementation/);
  }
  assert.match(read('apps/web-call-companion/background.js'), /connectNative\(NATIVE_HOST\)/);
  assert.match(backend, /QuicMoqClient|QuicMoqServer|Moqt/);
});

test('calling reuses existing project dependencies without introducing third-party RTC/media stacks', () => {
  const manifests = ['Cargo.toml', 'backend/Cargo.toml', 'crates/serein-call-client/Cargo.toml',
    'crates/serein-quic-core/Cargo.toml', 'crates/serein-quic-transport/Cargo.toml',
    'apps/android/app/build.gradle', 'apps/ios/SereinChat.xcodeproj/project.pbxproj'];
  for (const file of manifests) {
    assert.doesNotMatch(read(file), /RTCPeerConnection|org\.webrtc|google-webrtc|libwebrtc|webrtc-rs/i,
      `${file} must not add a prohibited RTC stack`);
  }
  assert.match(read('README.md'), /reuses the repository's existing QUIC, TLS, async-runtime, serialization, and crypto dependencies/);
  assert.match(read('Cargo.lock'), /name = "rustls-platform-verifier"/);
  assert.match(read('backend/Cargo.toml'), /rustls|tokio|serein-quic-transport/);
});
