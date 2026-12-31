(() => {
  'use strict';
  const labels = {
    core: { integrated: ['Integrated', 'good'], not_integrated: ['Not integrated', 'bad'], unknown: ['Unknown', 'unknown'] },
    protocol: { not_selected: ['Not selected', 'bad'], selected: ['Selected · review pending', 'warn'], in_development_unreviewed: ['In development · unreviewed', 'warn'], unknown: ['Unknown', 'unknown'] },
    source_implemented_unverified: ['Implemented in source · unverified', 'warn'],
    dual_public_key_source_implemented_unverified: ['Two public device keys · source unverified', 'warn'],
    web_android_ios_source_implemented_unverified: ['Web/Android/iOS source · runtime unverified', 'warn'],
    independent_layer1_layer2_key_pairs_source_implemented_unverified: ['Independent Layer 1/Layer 2 key pairs · unverified', 'warn'],
    browser_native_supported_codecs_only: ['Browser-supported codecs only', 'warn'],
    web_implemented_unreviewed: ['Web path active · independent review pending', 'warn'],
    first_use_pinning_and_change_blocked: ['App checks both layers, pins first use, blocks key changes/downgrades, auto-adopts same-key upgrades · identity not independently authenticated', 'warn'],
    manual_fingerprint_verification: ['Legacy: manual fingerprint comparison required', 'warn'],
    manual_combined_fingerprint_verification: ['Legacy: compare combined device-key fingerprint manually', 'warn'],
    manual_reverification_required: ['Legacy: key changes require manual re-verification', 'warn'],
    client_first_use_pinning_unverified: ['First-use pinning · directory identity not independently authenticated', 'warn'],
    pinned_key_change_blocked: ['Pinned key changes blocked', 'warn'],
    not_implemented: ['Not implemented', 'bad'],
    server_decided_suppression_shared_core_nonce_only_payload_no_identifiers: ['Decided server-side · nonce-only payload, no identifiers', 'warn'],
    unavailable_no_provider_credentials: ['Unavailable · no push provider credentials', 'bad'],
    configured_apns_and_fcm_pending_first_delivery: ['APNs + FCM configured · first delivery not yet proven', 'warn'],
    configured_apns_only_pending_first_delivery: ['APNs configured · first delivery not yet proven', 'warn'],
    configured_fcm_only_pending_first_delivery: ['FCM configured · first delivery not yet proven', 'warn'],
    configured_webpush_only_pending_first_delivery: ['Web Push configured · no Firebase account needed · first delivery not yet proven', 'warn'],
    configured_apns_and_webpush_pending_first_delivery: ['APNs + Web Push configured · first delivery not yet proven', 'warn'],
    configured_fcm_and_webpush_pending_first_delivery: ['FCM + Web Push configured · first delivery not yet proven', 'warn'],
    configured_apns_fcm_and_webpush_pending_first_delivery: ['APNs + FCM + Web Push configured · first delivery not yet proven', 'warn'],
    webpush_not_configured: ['No VAPID identity · Web Push wake-ups unavailable', 'bad'],
    webpush_subject_missing: ['VAPID subject missing · set SEREIN_VAPID_SUBJECT', 'bad'],
    webpush_subject_invalid: ['VAPID subject invalid · use a mailto: or https: URL', 'bad'],
    webpush_key_not_p256: ['VAPID key rejected · not a P-256 key', 'bad'],
    webpush_key_unreadable: ['VAPID key unreadable', 'bad'],
    apns_not_configured: ['iPhones cannot be woken · APNs not configured', 'bad'],
    fcm_not_configured: ['Android cannot be woken · FCM not configured', 'bad'],
    apns_config_incomplete: ['APNs half-configured · set team id, key id and topic', 'bad'],
    apns_key_unreadable: ['APNs key unreadable', 'bad'],
    apns_key_missing: ['APNs key not set', 'bad'],
    apns_key_not_ec_p256: ['APNs key rejected · not a P-256 key', 'bad'],
    apns_config_invalid: ['APNs configuration invalid', 'bad'],
    fcm_config_incomplete: ['FCM half-configured · set project, client email and key id', 'bad'],
    fcm_config_invalid: ['FCM configuration invalid', 'bad'],
    fcm_key_unreadable: ['FCM key unreadable', 'bad'],
    fcm_key_missing: ['FCM key not set', 'bad'],
    fcm_key_not_rsa: ['FCM key rejected · not an RSA key', 'bad'],
    partial_client_specific_unverified: ['Audio only · unverified', 'warn'],
    legacy_v1_dual_aes256gcm: ['Suite 1 · legacy dual AES-256-GCM', 'warn'],
    v2_aes256gcm_chacha20poly1305: ['Suite 2 · AES-256-GCM + ChaCha20-Poly1305 (source · unverified)', 'warn'],
    not_verified: ['Not verified', 'unknown'],
    none_by_design: ['None by design', 'good'],
    disabled_fail_closed: ['Disabled · fails closed', 'warn'],
    not_started: ['Not started', 'bad'],
    disabled: ['Disabled', 'warn'],
    enabled: ['Enabled · verify independently', 'warn'],
    partial: ['Partial', 'warn'],
    unknown: ['Unknown', 'unknown'],
  };

  // Mirrors the backend's public capability response. Only used when a live
  // request fails; it is explicitly labeled as a source snapshot, never live.
  const sourceSnapshot = {
    messaging_enabled: true,
    shared_core: { backend: true, web_wasm: true, android_native: true, ios_native: true, status: 'partial' },
    e2ee: {
      protocol: 'independent_device_bound_layer2_v2', protocol_status: 'in_development_unreviewed',
      device_key_registry: 'dual_public_key_source_implemented_unverified',
      web_device_key_enrollment: 'web_android_ios_source_implemented_unverified',
      web_conversation_key_derivation: 'independent_layer1_layer2_key_pairs_source_implemented_unverified',
      authenticated_key_exchange: 'not_implemented',
      key_change_verification: 'first_use_pinning_and_change_blocked', forward_secrecy: 'not_implemented',
      client_encrypt_decrypt: 'web_android_ios_source_implemented_unverified',
      message_delivery: 'enabled', independent_review: 'not_started',
    },
    file_transfers: {
      server_chunk_store: 'source_implemented_unverified', web_client: 'source_implemented_unverified',
      native_clients: 'source_implemented_unverified', media_preview: 'browser_native_supported_codecs_only',
      independent_review: 'not_started',
    },
    calls: {
      rest_call_routes: 'disabled_fail_closed', control_plane: 'source_implemented_unverified',
      quic_media_transport: 'source_implemented_unverified', session_signaling: 'source_implemented_unverified',
      device_session_coordination: 'source_implemented_unverified', media_paths: 'partial_client_specific_unverified',
      mutual_media_readiness: 'not_verified', cross_client_interoperability: 'not_verified',
      push_ringing: 'server_decided_suppression_shared_core_nonce_only_payload_no_identifiers',
      // Unknown offline on purpose: the live document names the configured providers, and a
      // snapshot that says "unavailable" would contradict a deployment that set credentials.
      push_ring_delivery: 'unknown',
      // Video is listed even though every entry is a limitation: a capability page that
      // silently omits an unavailable feature reads as if the feature exists.
      video_media:
        'unavailable_no_verified_video_call_web_codec_source_only_accept_intent_downgrades_video_to_audio',
      video_frame_plane: 'shared_core_framing_and_keyframe_gate_no_capture_no_encode_no_transport',
      video_web_codec: 'webcodecs_vp8_encode_decode_behind_shared_gate_unverified_hardware',
      video_keyframe_request:
        'signed_control_kind_12_validated_at_every_hop_and_honoured_by_a_local_rekey',
      video_media_transport: 'sealed_media_object_wiring_source_only_unverified',
      video_capture: 'webcam_mediastreamtrackprocessor_source_only_unverified',
      video_render: 'canvas_2d_source_only_unverified',
      video_pipeline: 'capture_encode_seal_transport_gate_decode_render_wired_unverified_hardware',
      video_stage: 'one_to_one_and_group_layouts_wired_source_only_unverified_media',
      call_data_persistence: 'none_by_design',
      call_media_suite_active: 'v2_aes256gcm_chacha20poly1305',
      call_media_distinct_algorithms: true,
      call_media_suite_v2_aes256gcm_chacha20poly1305: 'source_implemented_unverified_pending_cargo_lock_and_builds',
      call_media_suite_negotiation: 'implemented_in_shared_core_unverified',
      call_media_migration_policy: 'prefer_v2_aes256gcm_chacha20poly1305_legacy_v1_explicit_only_fail_closed_on_mismatch',
    },
  };

  const byId = (id) => document.getElementById(id);
  let savedFontScale = 'system';
  try { savedFontScale = localStorage.getItem('serein.font-scale.v1') || 'system'; } catch { /* use the system default */ }
  document.documentElement.dataset.fontScale = ['system', 'large', 'extra_large'].includes(savedFontScale) ? savedFontScale : 'system';
  const setStatus = (id, key, group = '') => {
    const element = byId(id);
    const result = group ? labels[group]?.[key] : labels[key];
    const [text, style] = result || labels.unknown;
    element.textContent = text;
    element.className = `pill ${style}`;
  };
  const booleanCore = (value) => value === true ? 'integrated' : value === false ? 'not_integrated' : 'unknown';

  function configuredOrigin() {
    let saved = '';
    try { saved = localStorage.getItem('serein.api-origin.v1') || ''; } catch { /* storage may be unavailable */ }
    const raw = saved || window.SEREIN_CONFIG?.apiBase || location.origin;
    const url = new URL(raw, location.origin);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
      throw new Error('invalid configured service origin');
    }
    return url.origin;
  }

  function renderCapabilities(data) {
    const core = data.shared_core || {};
    const e2ee = data.e2ee || {};
    setStatus('core-backend', booleanCore(core.backend), 'core');
    setStatus('core-web', booleanCore(core.web_wasm), 'core');
    setStatus('core-android', booleanCore(core.android_native), 'core');
    setStatus('core-ios', booleanCore(core.ios_native), 'core');
    setStatus('e2ee-protocol', e2ee.protocol_status || 'unknown', 'protocol');
    setStatus('e2ee-key-directory', e2ee.device_key_registry || 'unknown');
    setStatus('e2ee-web-enrollment', e2ee.web_device_key_enrollment || 'unknown');
    setStatus('e2ee-shared-key', e2ee.web_conversation_key_derivation || 'unknown');
    setStatus('e2ee-keys', e2ee.key_change_verification || e2ee.authenticated_key_exchange || 'unknown');
    setStatus('e2ee-client', e2ee.client_encrypt_decrypt || 'unknown');
    setStatus('e2ee-forward', e2ee.forward_secrecy || 'unknown');
    setStatus('e2ee-delivery', data.messaging_enabled === true && e2ee.message_delivery === 'enabled' ? 'enabled' : data.messaging_enabled === false ? 'disabled' : 'unknown');
    setStatus('e2ee-review', e2ee.independent_review || 'unknown');
    const transfers = data.file_transfers || {};
    const calls = data.calls || {};
    setStatus('transfer-web', transfers.web_client || 'unknown');
    setStatus('transfer-native', transfers.native_clients || 'unknown');
    setStatus('transfer-preview', transfers.media_preview || 'unknown');
    setStatus('call-quic', calls.quic_media_transport || 'unknown');
    setStatus('call-signaling', calls.session_signaling || 'unknown');
    setStatus('call-media', calls.media_paths || 'unknown');
    setStatus('call-readiness', calls.mutual_media_readiness || 'unknown');
    setStatus('call-device-sessions', calls.device_session_coordination || 'unknown');
    setStatus('call-ringing', calls.push_ringing || 'unknown');
    setStatus('call-ring-delivery', calls.push_ring_delivery || 'unknown');
    if (byId('call-suite')) setStatus('call-suite', calls.call_media_suite_active || 'unknown');
  }

  async function refresh() {
    const summary = byId('summary');
    const overall = byId('overall');
    const source = byId('source');
    summary.dataset.state = 'loading';
    overall.textContent = 'Checking selected server…';
    try {
      const origin = configuredOrigin();
      const response = await fetch(`${origin}/api/v1/security/capabilities`, { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) throw new Error('capability check unavailable');
      const data = await response.json();
      renderCapabilities(data);
      const enabled = data.messaging_enabled === true;
      summary.dataset.state = enabled ? 'ok' : 'error';
      overall.textContent = enabled ? 'Encrypted messaging source active · independent review pending' : data.messaging_enabled === false ? 'Messaging remains disabled' : 'Messaging state not reported';
      byId('checkedAt').textContent = `Live server check · ${new Date().toLocaleTimeString()} · refreshes every 30 seconds`;
      source.textContent = 'Live capability response received. This is not an audit.';
    } catch {
      renderCapabilities(sourceSnapshot);
      summary.dataset.state = 'degraded';
      overall.textContent = 'Live status unavailable · bundled source snapshot shown';
      byId('checkedAt').textContent = 'This snapshot describes repository source; it does not confirm the selected server or deployed build.';
      const version = String(window.SEREIN_CONFIG?.version || 'version not reported');
      source.textContent = `Bundled source snapshot · ${version} · check the configured server and refresh to retry.`;
    }
  }

  byId('refresh').addEventListener('click', refresh);
  refresh();
  setInterval(refresh, 30000);
})();
