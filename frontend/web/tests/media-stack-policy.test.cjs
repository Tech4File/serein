const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../../..');
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8');

test('browser call direction is WebTransport without the native bridge, and remains unavailable', () => {
  const readme = read('README.md');
  const codespaces = read('CODESPACES.md');
  const html = read('frontend/web/index.html');
  const webTransport = read('frontend/web/web-call-transport.js');
  const backend = read('backend/src/quic_client.rs') + read('backend/src/quic_server.rs') + read('backend/src/quic_moq.rs');
  assert.match(readme, /WebTransport over QUIC\/HTTP\/3/);
  assert.match(readme, /Suite 2 adds the third-party `chacha20poly1305` crate/);
  assert.match(readme, /WebRTC and alternate call relays are prohibited and absent/);
  assert.match(codespaces, /browser interoperability and live calls are unverified/);
  assert.match(html, /web-call-transport\.js/);
  assert.doesNotMatch(html, /native-call-transport\.js/);
  assert.match(webTransport, /ready: false/);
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
  assert.match(read('README.md'), /existing QUIC, TLS, async-runtime, serialization, and crypto dependencies/);
  assert.match(read('Cargo.lock'), /name = "rustls-platform-verifier"/);
  assert.match(read('backend/Cargo.toml'), /rustls|tokio|serein-quic-transport/);
});
