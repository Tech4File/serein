(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const DEFAULT_API_BASE = String(window.SEREIN_CONFIG?.apiBase || location.origin).replace(/\/$/, '');
  const APP_VERSION = String(window.SEREIN_CONFIG?.version || 'unknown');
  const MESSAGING_ENABLED = true;
  const messageLimits = window.SereinMessageLimits;
  if (!messageLimits) throw new Error('Serein message-limit policy did not load.');
  const confirmationDialog = window.SereinConfirmDialog;
  if (!confirmationDialog) throw new Error('The reusable confirmation dialog did not load.');
  const askConfirmation = confirmationDialog.ask;
  const sessionCurtain = window.SereinSessionCurtain;
  if (!sessionCurtain) throw new Error('The independent session-curtain component did not load.');
  const el = {
    login: $('login'), app: $('app'), authForm: $('authForm'),
    contactDialog: $('contactDialog'), contactForm: $('contactForm'), contactUsername: $('contactUsername'),
    contactList: $('contactList'), messageList: $('messageList'), messageInput: $('messageInput'),
    sendButton: $('sendButton'), toast: $('toast'),
  };
  const syncAuthViewport = () => { const visible = !el.login.classList.contains('hidden'); document.body.classList.toggle('auth-visible', visible); document.documentElement.classList.toggle('auth-visible', visible); };
  new MutationObserver(syncAuthViewport).observe(el.login, { attributes: true, attributeFilter: ['class'] });
  syncAuthViewport();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const state = { unreadBadgeEnabled: true, notificationAudioContext: null, socket: null, user: null, device: null, name: '', identity: '', relay: '', contacts: [], contactsLoaded: false, devices: [], contactRequests: [], requestsLoaded: false, blocks: [], selected: null, authMode: 'signin', filter: 'all', messages: {}, verificationEmail: '', verificationPurpose: 'email', verificationBusy: false, archivedContacts: [], resendUntil: 0, resendTimer: 0, connectionCheckOrigin: '', connectionReachable: false, connectionStatus: 'Not checked', toastTimer: 0, localDb: null, localKey: null, restoreJob: false, backupJob: false, backupNotification: null, attachmentObjectUrl: '', attachmentObjectUrlOwned: true, messageMediaCache: new Map(), messageMediaBytes: 0, messageMediaObserver: null, receiptRefreshes: new Set(), contactsRefreshPromise: null, contactRequestsRefreshPromise: null, deletionSyncFailures: 0, deletionSyncRetryAt: 0, completedGifAutoplay: new Set(), composerAttachmentUrl: '', pendingAttachment: null, attachmentContactId: '', uploadingAttachment: false, deviceKeyPair: null, deviceKeyFingerprint: '', peerKeyState: '', conversationKeys: new Map(), drafts: {}, seenIds: new Set(), pendingSends: new Map(), processingIds: new Set(), heartbeatTimer: 0, reconnectTimer: 0, reconnectAttempt: 0, signingOut: false, contactMetaStorageWarning: false, ratchetQueue: Promise.resolve(), historySyncPromise: null, retryAttachmentOf: null, selectedMessages: new Set(), deletionSyncTimer: 0, deletionSyncPromise: null, deletionApplyPromise: Promise.resolve(), settings: { theme: 'system', font_scale: 'system', reduce_motion: false, notifications: false, notification_sound: true, presence_visibility: 'contacts', allow_contact_requests: true, discoverable_by_email: false }, syncingSettings: false, sessionRestoreInProgress: false };
  const MAX_TRANSFER_CHUNK_BYTES = 256 * 1024, TRANSFER_CHUNK_PLAINTEXT = MAX_TRANSFER_CHUNK_BYTES - 32, MAX_TRANSFER_CHUNKS = 512, MAX_TRANSFER_CIPHERTEXT_BYTES = 64 * 1024 * 1024;
  const EMOJI_GROUPS = [
    { label: 'Faces', items: [['😀', 'grinning face'], ['😃', 'smiling face'], ['😄', 'smiling eyes'], ['😁', 'beaming face'], ['😆', 'laughing face'], ['😅', 'smile with sweat'], ['😂', 'face with tears of joy'], ['🙂', 'slight smile'], ['🙃', 'upside-down face'], ['😉', 'winking face'], ['😊', 'smiling blush'], ['😍', 'heart eyes'], ['🥰', 'smiling hearts'], ['😘', 'blowing a kiss'], ['😋', 'savoring food'], ['😎', 'sunglasses'], ['🤔', 'thinking'], ['🥳', 'celebration'], ['😴', 'sleeping'], ['😭', 'crying'], ['😡', 'angry'], ['🤗', 'hugging face'], ['🤩', 'star-struck']] },
    { label: 'Hands', items: [['👋', 'wave'], ['🙌', 'raising hands'], ['👏', 'clapping'], ['👍', 'thumbs up'], ['👎', 'thumbs down'], ['👌', 'okay hand'], ['✌️', 'victory hand'], ['🤞', 'crossed fingers'], ['🙏', 'please or thank you'], ['💪', 'flexed biceps'], ['🤝', 'handshake']] },
    { label: 'Hearts', items: [['❤️', 'red heart'], ['🧡', 'orange heart'], ['💛', 'yellow heart'], ['💚', 'green heart'], ['💙', 'blue heart'], ['💜', 'purple heart'], ['🖤', 'black heart'], ['🤍', 'white heart'], ['💔', 'broken heart'], ['💕', 'two hearts'], ['💖', 'sparkling heart']] },
    { label: 'Fun', items: [['💯', 'hundred points'], ['🔥', 'fire'], ['✨', 'sparkles'], ['🎉', 'party popper'], ['🎂', 'birthday cake'], ['☕', 'coffee'], ['🍕', 'pizza'], ['🌈', 'rainbow'], ['🌻', 'sunflower'], ['🐱', 'cat'], ['🐶', 'dog'], ['🦋', 'butterfly'], ['🌍', 'globe'], ['🚀', 'rocket'], ['🎵', 'music notes']] },
  ];
  let profileMediaFilter = 'all', mediaLibraryTab = 'media', libraryMediaFilter = 'all', mediaLibraryReturnFocus = null, profileReturnFocus = null, emojiCategory = 'All', pickerCloseTimer = 0;
  const contactLookupTimers = { sidebar: 0, dialog: 0 }, contactLookupGenerations = { sidebar: 0, dialog: 0 }, contactLookupResults = { sidebar: null, dialog: null }, contactLookupIdentities = { sidebar: '', dialog: '' };
  const profileThumbnailCache = new Map(), profileThumbnailPending = new Set();
  let profileThumbnailObserver = null, profileThumbnailEpoch = 0, profileThumbnailItems = new WeakMap();
  const THEME_KEY = 'serein.theme.v1';
  const FONT_SCALE_KEY = 'serein.font-scale.v1';
  const NOTIFICATION_SOUND_KEY = 'serein.notification-sound.v1';
  const UNREAD_BADGE_KEY = 'serein.unread-badge.v1';
  const SAVED_SESSION_ORIGIN_KEY = 'serein.saved-session-origin.v1';
  const SIGNIN_NOTICE_TITLE = 'Sign in to Serein';
  const SIGNIN_NOTICE_TEXT = 'New accounts need email verification. Sign-in may require a one-time code sent to your email.';
  const b64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const fromB64 = (value) => Uint8Array.from(atob(value), ch => ch.charCodeAt(0));
  const clean = (value, max = 120) => String(value || '').trim().slice(0, max);
  const validLabel = (value, max) => max === 32 && window.SereinCore ? window.SereinCore.validUsername(value) : new RegExp(`^[A-Za-z0-9_.-]{1,${max}}$`).test(value);
  const palette = ['#3c7767', '#59689a', '#936177', '#4b7396', '#8b754d', '#557d72'];
  function colorFor(value = '') { let n = 0; for (const c of value) n = (n * 31 + c.charCodeAt(0)) >>> 0; return palette[n % palette.length]; }
  function toast(message) { el.toast.textContent = message; el.toast.classList.add('show'); clearTimeout(state.toastTimer); state.toastTimer = setTimeout(() => el.toast.classList.remove('show'), 3200); }
  function persistSettings(patch) { Object.assign(state.settings, patch); try { localStorage.setItem(THEME_KEY, state.settings.theme); if (patch.font_scale) localStorage.setItem(FONT_SCALE_KEY, patch.font_scale); } catch { } if (state.user && !state.syncingSettings) api('/api/v1/settings', { method: 'PUT', body: JSON.stringify(patch) }).catch(error => toast(`Settings are saved on this device; server sync failed: ${error.message}`)); }
  function setTheme(theme) { document.documentElement.dataset.theme = theme; try { localStorage.setItem(THEME_KEY, theme); } catch { } state.settings.theme = theme; const auth = $('authTheme'); if (auth) auth.value = theme; document.querySelectorAll('[data-theme-choice]').forEach(b => b.classList.toggle('selected', b.dataset.themeChoice === theme)); if (state.user && !state.syncingSettings) persistSettings({ theme }); }
  function applyFontScale(value) { const scale = ['system', 'large', 'extra_large'].includes(value) ? value : 'system'; document.documentElement.dataset.fontScale = scale; state.settings.font_scale = scale; const control = $('fontScale'); if (control) control.value = scale; try { localStorage.setItem(FONT_SCALE_KEY, scale); } catch { } }
  function loadFontScale() { let saved = 'system'; try { saved = localStorage.getItem(FONT_SCALE_KEY) || 'system'; } catch { } applyFontScale(saved); }
  function setPrivacySwitch(id, value) { const button = $(id); if (!button) return; button.classList.toggle('on', !!value); button.setAttribute('aria-pressed', String(!!value)); }
  async function loadAccountSettings() { if (!state.user) return; try { const remote = await api('/api/v1/settings'); state.syncingSettings = true; let sound = true; try { const savedSound = localStorage.getItem(NOTIFICATION_SOUND_KEY); if (savedSound !== null) sound = savedSound === 'true'; } catch { } state.settings = { theme: ['system', 'light', 'dark'].includes(remote.theme) ? remote.theme : 'system', font_scale: ['system', 'standard', 'large', 'extra_large'].includes(remote.font_scale) ? (remote.font_scale === 'standard' ? 'system' : remote.font_scale) : 'system', reduce_motion: !!remote.reduce_motion, notifications: !!remote.notifications, notification_sound: sound, presence_visibility: ['contacts', 'nobody'].includes(remote.presence_visibility) ? remote.presence_visibility : 'contacts', allow_contact_requests: remote.allow_contact_requests !== false, discoverable_by_email: remote.discoverable_by_email !== false }; setTheme(state.settings.theme); applyFontScale(state.settings.font_scale); document.documentElement.classList.toggle('reduce-motion', state.settings.reduce_motion); $('motionToggle').classList.toggle('on', state.settings.reduce_motion); $('presenceVisibility').value = state.settings.presence_visibility; setPrivacySwitch('allowContactRequests', state.settings.allow_contact_requests); setPrivacySwitch('discoverableByEmail', state.settings.discoverable_by_email); state.syncingSettings = false; syncNotificationControls(); } catch (error) { state.syncingSettings = false; console.warn('Account settings unavailable', error); } }
  function syncNotificationControls() {
    const permission = window.isSecureContext === false ? 'insecure' : ('Notification' in window) ? Notification.permission : 'unsupported';
    const status = $('notificationPermissionStatus'), button = $('notificationToggle'), sound = $('notificationSoundToggle');
    if (status) { status.textContent = permission === 'granted' ? (state.settings.notifications ? 'Allowed · enabled for this browser' : 'Allowed · currently off') : permission === 'denied' ? 'Blocked by browser · change this site’s permission in browser settings' : permission === 'unsupported' ? 'Browser notifications are unavailable here' : permission === 'insecure' ? 'Notifications require a secure HTTPS page' : 'Not requested yet'; }
    if (button) { button.disabled = permission === 'unsupported' || permission === 'insecure'; button.textContent = permission === 'denied' ? 'Permission blocked' : permission === 'unsupported' || permission === 'insecure' ? 'Unavailable' : permission === 'granted' ? (state.settings.notifications ? 'Turn off' : 'Turn on') : 'Enable notifications'; button.setAttribute('aria-label', permission === 'granted' && state.settings.notifications ? 'Turn off browser notifications' : 'Enable browser notifications'); }
    if (sound) { sound.classList.toggle('on', !!state.settings.notification_sound); sound.setAttribute('aria-pressed', String(!!state.settings.notification_sound)); }
    syncUnreadIndicators();
  }
  function syncUnreadIndicators() {
    const count = state.contacts.reduce((total, contact) => total + Math.max(0, Number(contact.unread) || 0), 0), badge = $('chatsUnreadBadge');
    if (badge) { badge.textContent = count > 99 ? '99+' : String(count); badge.hidden = !state.unreadBadgeEnabled || count === 0; badge.setAttribute('aria-label', `${count} unread message${count === 1 ? '' : 's'}`); }
    document.title = count ? `${count} new message${count === 1 ? '' : 's'} · Serein` : 'Serein';
    const toggle = $('unreadBadgeToggle'); if (toggle) { toggle.classList.toggle('on', !!state.unreadBadgeEnabled); toggle.setAttribute('aria-pressed', String(!!state.unreadBadgeEnabled)); }
  }
  function loadUnreadBadgePreference() { try { const saved = localStorage.getItem(UNREAD_BADGE_KEY); state.unreadBadgeEnabled = saved === null ? true : saved === 'true'; } catch { state.unreadBadgeEnabled = true; } syncUnreadIndicators(); }
  function toggleUnreadBadge() { state.unreadBadgeEnabled = !state.unreadBadgeEnabled; try { localStorage.setItem(UNREAD_BADGE_KEY, String(state.unreadBadgeEnabled)); } catch { } syncUnreadIndicators(); toast(state.unreadBadgeEnabled ? 'Unread count is shown by CHATS.' : 'Unread count badge is hidden; the browser tab title still shows unread messages.'); }
  async function toggleBrowserNotifications() {
    if (!('Notification' in window)) { toast('Browser notifications are unavailable in this browser.'); syncNotificationControls(); return; }
    let permission = Notification.permission;
    if (permission === 'denied') { toast('Notifications are blocked by the browser. Use the site-permission control in your browser’s address bar or settings, then try again.'); syncNotificationControls(); return; }
    if (permission === 'default') {
      try { permission = await Notification.requestPermission(); } catch { permission = 'denied'; }
      if (permission !== 'granted') { toast(permission === 'denied' ? 'Permission was not granted. If the browser blocked the prompt, enable notifications in this site’s browser settings.' : 'No permission choice was made.'); syncNotificationControls(); return; }
      state.settings.notifications = true; persistSettings({ notifications: true }); toast('Browser notifications enabled for messages received while Serein is connected. Background push is not configured.'); syncNotificationControls(); return;
    }
    const enabled = !state.settings.notifications; state.settings.notifications = enabled; persistSettings({ notifications: enabled }); syncNotificationControls(); toast(enabled ? 'Browser notifications enabled.' : 'Browser notifications turned off.');
  }
  async function playIncomingTone() {
    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext; if (!AudioContextClass) return;
      let context = state.notificationAudioContext; if (!context || context.state === 'closed') { context = state.notificationAudioContext = new AudioContextClass(); }
      if (context.state === 'suspended') await context.resume();
      if (context.state !== 'running') return;
      const start = context.currentTime, master = context.createGain(); master.gain.setValueAtTime(0.52, start); master.connect(context.destination);
      for (const [frequency, offset, duration] of [[660, 0, .24], [880, .095, .27]]) { const oscillator = context.createOscillator(), envelope = context.createGain(), on = start + offset; oscillator.type = 'sine'; oscillator.frequency.setValueAtTime(frequency, on); envelope.gain.setValueAtTime(.0001, on); envelope.gain.exponentialRampToValueAtTime(.18, on + .025); envelope.gain.exponentialRampToValueAtTime(.0001, on + duration); oscillator.connect(envelope); envelope.connect(master); oscillator.start(on); oscillator.stop(on + duration + .015); oscillator.onended = () => { oscillator.disconnect(); envelope.disconnect(); }; }
      setTimeout(() => master.disconnect(), 500);
    } catch (error) { console.info('Message sound is unavailable until browser audio is resumed.', error); }
  }
  function notifyIncomingMessage(contact) {
    if (isConversationActivelyViewed(contact.id)) return;
    const pageVisible = document.visibilityState === 'visible';
    // A visible tab can still haveFocus() === false (for example, while a browser
    // permission panel or another window is active). Do not suppress its in-tab
    // chime for that focus-only condition; Web Audio itself handles suspension.
    if (pageVisible && state.settings.notification_sound) playIncomingTone();
    if (state.settings.notifications && 'Notification' in window && Notification.permission === 'granted') try { const notice = new Notification('New encrypted message', { body: 'A new message is waiting in Serein.', tag: `serein-message-${contact.id}`, renotify: true, silent: pageVisible || !state.settings.notification_sound }); notice.onclick = () => { window.focus(); notice.close(); const target = state.contacts.find(item => item.id === contact.id); if (target) openContact(target); }; } catch { }
  }
  function loadTheme() { let saved = 'system'; try { saved = localStorage.getItem(THEME_KEY) || 'system'; } catch { } setTheme(['system', 'light', 'dark'].includes(saved) ? saved : 'system'); }
  function initials(value) { return clean(value, 48).split(/\s+/).filter(Boolean).slice(0, 2).map(x => x[0].toUpperCase()).join('') || '?'; }
  function avatar(label, size = 'md', className = '') { const node = document.createElement('serein-avatar'); node.className = className; node.setAttribute('label', label); node.setAttribute('size', size); node.setAttribute('tone', colorFor(label)); return node; }
  function metaKey() { return `serein.contact-meta.${state.user?.id || 'none'}`; }
  function syncFavoriteButton() { const button = $('chatMenu'), contact = state.selected, favorite = !!contact?.favorite, disabled = !contact || !!contact.deleted || !!contact.historyOnly; button.textContent = favorite ? '★' : '☆'; button.title = favorite ? 'Remove from favorites' : 'Add to favorites'; button.setAttribute('aria-label', button.title); button.setAttribute('aria-pressed', String(favorite)); button.disabled = disabled; button.classList.toggle('favorite-active', favorite); }
  function contactMeta() { try { const key = metaKey(), stored = JSON.parse(localStorage.getItem(key) || '{}'), safe = {}; for (const [id, value] of Object.entries(stored)) { safe[id] = { favorite: !!value?.favorite, unread: Number(value?.unread) || 0 }; } localStorage.setItem(key, JSON.stringify(safe)); return safe; } catch { return {}; } }
  function saveContacts() { const meta = {}; for (const c of state.contacts) meta[c.user_id] = { favorite: !!c.favorite, unread: c.unread || 0 }; try { localStorage.setItem(metaKey(), JSON.stringify(meta)); } catch { if (!state.contactMetaStorageWarning) { state.contactMetaStorageWarning = true; toast('Contact favorites and unread counts could not be saved in this browser.'); } } renderContacts($('search').value); }
  function persistentDeviceId() {
    const key = 'serein.stable-device-id.v1'; let id = ''; try { id = localStorage.getItem(key) || ''; } catch { }
    if (!/^[0-9a-f-]{36}$/i.test(id)) { id = crypto.randomUUID(); try { localStorage.setItem(key, id); } catch { throw new Error('This browser cannot persist a stable device identity.'); } }
    return id;
  }
  function idbRequest(request) { return new Promise((resolve, reject) => { request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error || new Error('Local database request failed')); }); }
  function idbDone(transaction) { return new Promise((resolve, reject) => { transaction.oncomplete = () => resolve(); transaction.onabort = transaction.onerror = () => reject(transaction.error || new Error('Local database transaction failed')); }); }
  async function initializeLocalStore() {
    if (!('indexedDB' in window) || !crypto?.subtle) throw new Error('Encrypted local storage requires IndexedDB and Web Crypto in a secure browser context.');
    if (!state.localDb) { state.localDb = await new Promise((resolve, reject) => { const request = indexedDB.open('serein-local-v1', 1); request.onupgradeneeded = () => { const db = request.result; if (!db.objectStoreNames.contains('keys')) db.createObjectStore('keys', { keyPath: 'key' }); if (!db.objectStoreNames.contains('messages')) { const store = db.createObjectStore('messages', { keyPath: 'key' }); store.createIndex('accountKey', 'accountKey'); store.createIndex('conversationKey', 'conversationKey'); } if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'key' }); }; request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error || new Error('Cannot open encrypted local database')); request.onblocked = () => reject(new Error('Close older Serein tabs to upgrade local storage')); }); }
    const keyId = state.user.id; const readTx = state.localDb.transaction('keys', 'readonly'); const row = await idbRequest(readTx.objectStore('keys').get(keyId)); await idbDone(readTx);
    if (row?.cryptoKey) { state.localKey = row.cryptoKey; return; }
    const cryptoKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); const writeTx = state.localDb.transaction('keys', 'readwrite'); writeTx.objectStore('keys').put({ key: keyId, cryptoKey }); await idbDone(writeTx); state.localKey = cryptoKey;
  }
  async function ensureDeviceKeyEnrollment() {
    if (!state.localDb || !state.user || !state.device) throw new Error('Device-local secure storage is unavailable.');
    if (!window.SereinCore?.ready) throw new Error('Shared ratchet core is unavailable; this device will not publish a lower key capability.');
    let coreReady = false; try { coreReady = await window.SereinCore.ready === true; } catch { }
    if (!coreReady || !window.SereinCore.wasmActive) throw new Error('Shared ratchet core did not load; this device will not downgrade its published capability. Retry after reloading the app.');
    const storageKey = `serein:ecdh-p256:v1:${state.user.id}:${state.device.id}`; const readTx = state.localDb.transaction('keys', 'readonly'); let row = await idbRequest(readTx.objectStore('keys').get(storageKey)); await idbDone(readTx);
    if (!row?.privateKey || !row?.publicJwk) { const pair = await window.SereinDeviceCrypto.generateDeviceKeyPair(); row = { ...(row || {}), key: storageKey, privateKey: pair.privateKey, publicJwk: pair.publicJwk }; }
    if (!row.layer2PrivateKey || !row.layer2PublicJwk) { const pair = await window.SereinDeviceCrypto.generateDeviceKeyPair(); row = { ...row, layer2PrivateKey: pair.privateKey, layer2PublicJwk: pair.publicJwk }; }
    if (!row.signingPrivateKey || !row.signingPublicJwk) { const pair = await window.SereinDeviceCrypto.generateSigningKeyPair(); row = { ...row, signingPrivateKey: pair.privateKey, signingPublicJwk: pair.publicJwk, keyEpoch: 1 }; }
    if (row.privateKey.type !== 'private' || row.privateKey.algorithm?.name !== 'ECDH' || row.privateKey.extractable !== false || row.layer2PrivateKey.type !== 'private' || row.layer2PrivateKey.algorithm?.name !== 'ECDH' || row.layer2PrivateKey.extractable !== false) throw new Error('Stored device private keys are not protected as expected.');
    const writeTx = state.localDb.transaction('keys', 'readwrite'); writeTx.objectStore('keys').put(row); await idbDone(writeTx);
    const expectedFingerprint = await window.SereinDeviceCrypto.fingerprintDeviceKeyBundle(row.publicJwk, row.layer2PublicJwk);
    const publicKey = { kty: row.publicJwk.kty, crv: row.publicJwk.crv, x: row.publicJwk.x, y: row.publicJwk.y }; const layer2PublicKey = { kty: row.layer2PublicJwk.kty, crv: row.layer2PublicJwk.crv, x: row.layer2PublicJwk.x, y: row.layer2PublicJwk.y };
    const signingPublicKey = { kty: row.signingPublicJwk.kty, crv: row.signingPublicJwk.crv, x: row.signingPublicJwk.x, y: row.signingPublicJwk.y }; const rotationTimestamp = Math.floor(Date.now() / 1000), initialProof = await window.SereinDeviceCrypto.signDeviceKeyRotation(row.signingPrivateKey, state.user.id, state.device.id, '', expectedFingerprint, rotationTimestamp, 1); const reply = await api('/api/v1/device-key', { method: 'PUT', body: JSON.stringify({ algorithm: 'ECDH-P256', public_key: publicKey, layer2_public_key: layer2PublicKey, ratchet_version: 3, signing_public_key: signingPublicKey, key_epoch: Number(row.keyEpoch) || 1, rotation_proof: initialProof, rotation_timestamp: rotationTimestamp }) });
    if (reply.fingerprint !== expectedFingerprint) throw new Error('The server key-bundle fingerprint did not match this device.');
    if (Number(reply.ratchet_version) !== 3) throw new Error('The server did not retain this device’s ratchet v3 capability; no lower capability will be accepted.');
    row.ratchetVersion = 3; row.keyEpoch = Number(reply.key_epoch) || Number(row.keyEpoch) || 1; const capabilityTx = state.localDb.transaction('keys', 'readwrite'); capabilityTx.objectStore('keys').put(row); await idbDone(capabilityTx);
    state.deviceKeyPair = { privateKey: row.privateKey, publicJwk: row.publicJwk, layer2PrivateKey: row.layer2PrivateKey, layer2PublicJwk: row.layer2PublicJwk, signingPrivateKey: row.signingPrivateKey, signingPublicJwk: row.signingPublicJwk, keyEpoch: row.keyEpoch }; state.deviceKeyFingerprint = expectedFingerprint; return state.deviceKeyPair;
  }
  async function deriveCandidateConversationKeys(contact, allowSnapshotRefresh = true) {
    if (!state.deviceKeyPair) throw new Error('This browser has no enrolled device key.');
    const directory = await api(`/api/v1/contacts/${encodeURIComponent(contact.id)}/device-keys`); if (directory.user_id !== contact.id || directory.username !== contact.username) throw new Error('The key directory returned a different account identity.');
    const remote = Array.isArray(directory.devices) ? directory.devices : [], active = contact.devices.filter(device => device.id !== state.device.id), activeIds = new Set(active.map(device => device.id)), byId = new Map(remote.map(item => [item.device_id, item]));
    const snapshotMismatch = remote.some(item => !activeIds.has(item.device_id)) || active.some(device => !byId.has(device.id));
    if (snapshotMismatch && allowSnapshotRefresh) {
      await refreshContacts();
      const fresh = state.contacts.find(item => item.id === contact.id);
      if (fresh && !fresh.deleted) { Object.assign(contact, fresh); return deriveCandidateConversationKeys(contact, false); }
    }
    if (remote.some(item => !activeIds.has(item.device_id))) throw new Error('The recipient device list is changing. Contacts were refreshed; retry after the device list settles.');
    let missing = 0; const missingDevices = [], keys = [];
    for (const device of active) {
      const entry = byId.get(device.id);
      if (!entry || entry.key_version !== 2 || !entry.layer2_public_key) { missing++; missingDevices.push({ deviceId: device.id, deviceName: device.name || 'Device' }); continue; }
      if (entry.algorithm !== 'ECDH-P256') throw new Error('A contact device advertises an unsupported key algorithm.');
      const ratchetVersion = entry.ratchet_version == null ? 2 : Number(entry.ratchet_version);
      if (![2, 3].includes(ratchetVersion)) throw new Error('A contact device advertises an unsupported ratchet capability.');
      const fingerprint = await window.SereinDeviceCrypto.fingerprintDeviceKeyBundle(entry.public_key, entry.layer2_public_key);
      if (fingerprint !== entry.fingerprint) throw new Error('A contact device key-bundle fingerprint is inconsistent.');
      const key = await window.SereinDeviceCrypto.deriveCandidateConversationKey(state.deviceKeyPair.privateKey, state.user.id, state.device.id, contact.id, device.id, entry.public_key);
      const layer2Key = await window.SereinDeviceCrypto.deriveLayer2ConversationKey(state.deviceKeyPair.layer2PrivateKey, state.user.id, state.device.id, contact.id, device.id, entry.layer2_public_key);
      let trust = await getLocalMeta(`trusted-peer:${contact.id}:${device.id}`);
      const firstSeen = !trust, previousFingerprint = trust?.fingerprint || '', storedVersion = trust?.ratchetVersion == null ? 2 : Number(trust.ratchetVersion), previousRatchetVersion = Number.isInteger(storedVersion) ? storedVersion : 0;
      const signingPublicKey = entry.signing_public_key && typeof entry.signing_public_key === 'object' ? entry.signing_public_key : null, keyEpoch = Number(entry.key_epoch) || 1, rotationChain = Array.isArray(entry.rotation_chain) ? entry.rotation_chain : [], devicePlatform = typeof entry.platform === 'string' ? entry.platform.toLowerCase() : ''; peerCallPlatforms.set(String(device.id), devicePlatform);
      let signingTrusted = !!signingPublicKey;
      if (trust?.signingPublicKey && !sameSigningJwk(trust.signingPublicKey, signingPublicKey)) signingTrusted = false;
      const legacyBootstrapAccepted = firstSeen || !signingPublicKey || !!trust?.signingPublicKey || previousFingerprint !== fingerprint || await window.SereinDeviceCrypto.verifyDeviceKeyRotation(signingPublicKey, contact.id, device.id, '', fingerprint, Number(entry.rotation_timestamp), 1, entry.rotation_proof);
      let continuityAccepted = false;
      if (!firstSeen && previousFingerprint !== fingerprint && signingTrusted && trust.signingPublicKey && Number.isInteger(Number(trust.keyEpoch))) { let expectedFingerprint = previousFingerprint, expectedEpoch = Number(trust.keyEpoch); for (const step of rotationChain.filter(step => Number(step.key_epoch) > expectedEpoch).sort((a, b) => Number(a.key_epoch) - Number(b.key_epoch))) { if (Number(step.key_epoch) !== expectedEpoch + 1 || step.old_fingerprint !== expectedFingerprint || !await window.SereinDeviceCrypto.verifyDeviceKeyRotation(signingPublicKey, contact.id, device.id, step.old_fingerprint, step.new_fingerprint, Number(step.timestamp), Number(step.key_epoch), step.proof)) { continuityAccepted = false; break; } expectedFingerprint = step.new_fingerprint; expectedEpoch = Number(step.key_epoch); continuityAccepted = expectedFingerprint === fingerprint && expectedEpoch === keyEpoch; } }
      const capabilityAccepted = [2, 3].includes(previousRatchetVersion) && ratchetVersion >= previousRatchetVersion;
      let trusted = firstSeen || (previousFingerprint === fingerprint && capabilityAccepted && signingTrusted && legacyBootstrapAccepted) || (continuityAccepted && capabilityAccepted);
      if (firstSeen) { trust = { fingerprint, ratchetVersion, keyEpoch, signingPublicKey, verifiedAt: new Date().toISOString(), source: 'app-first-use' }; await setLocalMeta(`trusted-peer:${contact.id}:${device.id}`, trust); }
      else if (trusted) { trust = { ...trust, fingerprint, ratchetVersion, keyEpoch, signingPublicKey: trust.signingPublicKey || signingPublicKey, updatedAt: new Date().toISOString(), source: continuityAccepted ? 'signed-key-continuity' : 'same-key-capability' }; await setLocalMeta(`trusted-peer:${contact.id}:${device.id}`, trust); }
      keys.push({ userId: contact.id, deviceId: device.id, deviceName: device.name || 'Device', fingerprint, previousFingerprint, previousRatchetVersion, firstSeen, trusted, signingTrusted, signingPublicKey, publicJwk: entry.public_key, layer2PublicJwk: entry.layer2_public_key, key, layer2Key, ratchetVersion });
    }
    for (const item of keys) state.conversationKeys.set(`${contact.id}:${item.deviceId}`, item);
    return { derived: keys.length, missing, missingDevices, total: active.length, devices: keys };
  }
  function renderPeerKeyControls(contact, devices, missingDevices = []) {
    const container = $('peerKeyControls'); container.replaceChildren();
    if (!devices.length && !missingDevices.length) { const empty = document.createElement('small'); empty.textContent = 'No signed-in recipient devices are available.'; container.append(empty); return; }
    for (const missing of missingDevices) { const row = document.createElement('div'); row.className = 'peer-key-row peer-key-missing'; const title = document.createElement('b'); title.textContent = `${contact.name} · ${missing.deviceName}`; const status = document.createElement('span'); status.className = 'peer-key-unverified'; status.textContent = 'This signed-in device has not published both encryption-key layers yet.'; row.append(title, status); container.append(row); }
    for (const item of devices) {
      const row = document.createElement('details'); row.className = 'peer-key-row';
      const summary = document.createElement('summary'); summary.className = 'peer-key-summary';
      const title = document.createElement('b'); title.textContent = `${contact.name} · ${item.deviceName}`;
      const badge = document.createElement('span'); badge.className = item.trusted ? 'peer-key-trusted' : 'peer-key-unverified'; badge.textContent = item.trusted ? (item.firstSeen ? 'App checked · first-use key pinned' : 'App checked · pinned key matches') : item.previousFingerprint !== item.fingerprint ? 'Changed key · sending blocked' : 'Capability downgrade · sending blocked'; summary.append(title, badge);
      const detail = document.createElement('div'); detail.className = 'peer-key-detail';
      const capability = document.createElement('small'); capability.textContent = `Both public-key layers checked · ${item.ratchetVersion >= 3 ? 'ratchet v3 capability' : 'static v2 capability'}`;
      const fingerprint = document.createElement('code'); fingerprint.textContent = item.fingerprint.match(/.{1,4}/g).join(' '); fingerprint.setAttribute('aria-label', 'Combined public-key fingerprint');
      detail.append(capability, fingerprint);
      if (!item.trusted && item.previousFingerprint) { const previous = document.createElement('small'); previous.className = 'peer-key-change-note'; previous.textContent = `Previously pinned: ${item.previousFingerprint.match(/.{1,4}/g).join(' ')}`; detail.append(previous); }
      row.append(summary, detail); container.append(row);
    }
  }
  function localMessageKey(id) { return `${state.user.id}:${id}`; }
  function localMetaKey(name) { return `${state.user.id}:${state.device.id}:${name}`; }
  async function storeLocalMessage(contactId, id, payload, status = 'received', createdAt = new Date().toISOString()) {
    if (!state.localDb || !state.localKey) throw new Error('Encrypted local storage is not initialized'); const accountId = state.user.id, deviceId = state.device.id, key = state.localKey;
    if (await isLocalMessageDeleted(id)) return false;
    const iv = crypto.getRandomValues(new Uint8Array(12)), clear = enc.encode(JSON.stringify(payload)); let sealed; try { sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, clear); } finally { clear.fill(0); } if (state.user?.id !== accountId || state.device?.id !== deviceId) return false;
    const tx = state.localDb.transaction(['messages', 'meta'], 'readwrite'), done = idbDone(tx), messages = tx.objectStore('messages'), meta = tx.objectStore('meta'), request = meta.get(localMetaKey('message-deletion-records')); let stored = false; request.onsuccess = () => { const deleted = request.result?.value?.[id]; if (!deleted || Number(deleted.expiresAt) <= Date.now()) { messages.put({ key: `${accountId}:${id}`, accountKey: accountId, conversationKey: `${accountId}:${contactId}`, accountId, deviceId, conversationId: contactId, id, createdAt, status, iv: b64(iv), ciphertext: b64(sealed) }); stored = true; } }; await done; return stored;
  }
  async function readLocalRecord(record) { const clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(record.iv) }, state.localKey, fromB64(record.ciphertext)); return { ...JSON.parse(dec.decode(clear)), id: record.id, createdAt: record.createdAt, status: record.status, conversationId: record.conversationId, receipt: record.receipt || null }; }
  async function loadLocalConversation(contactId) { if (!state.localDb || !state.localKey) return []; const tx = state.localDb.transaction('messages', 'readonly'); const rows = await idbRequest(tx.objectStore('messages').index('conversationKey').getAll(`${state.user.id}:${contactId}`)); await idbDone(tx); const items = []; for (const row of rows) { try { items.push(await readLocalRecord(row)); } catch (error) { console.warn('Local message could not be opened', error); } } const deletions = await localDeletionRecords(); return items.filter(item => !deletions[item.id] || Number(deletions[item.id].expiresAt) <= Date.now()).sort((a, b) => a.createdAt.localeCompare(b.createdAt)); }
  async function loadAccountLocalMessages() { if (!state.localDb || !state.localKey) return []; const tx = state.localDb.transaction('messages', 'readonly'); const rows = await idbRequest(tx.objectStore('messages').index('accountKey').getAll(state.user.id)); await idbDone(tx); const items = []; for (const row of rows) { try { items.push(await readLocalRecord(row)); } catch (error) { console.warn('A local message could not be opened', error); } } const deletions = await localDeletionRecords(); return items.filter(item => !deletions[item.id] || Number(deletions[item.id].expiresAt) <= Date.now()).sort((a, b) => a.createdAt.localeCompare(b.createdAt)); }
  async function loadAccountLocalMessagesStrict() { if (!state.localDb || !state.localKey) throw new Error('Unlock encrypted local history before syncing.'); const tx = state.localDb.transaction('messages', 'readonly'); const rows = await idbRequest(tx.objectStore('messages').index('accountKey').getAll(state.user.id)); await idbDone(tx); const items = []; for (const row of rows) items.push(await readLocalRecord(row)); const deletions = await localDeletionRecords(); return items.filter(item => !deletions[item.id] || Number(deletions[item.id].expiresAt) <= Date.now()).sort((a, b) => a.createdAt.localeCompare(b.createdAt)); }
  async function loadPendingLocalMessages() { return (await loadAccountLocalMessages()).filter(item => item.status === 'pending'); }
  async function updateLocalMessageStatus(id, status, receipt = null) { if (!state.localDb) return; const tx = state.localDb.transaction('messages', 'readwrite'); const store = tx.objectStore('messages'); const key = localMessageKey(id); const row = await idbRequest(store.get(key)); if (row) { row.status = status; if (receipt) row.receipt = receipt; store.put(row); } await idbDone(tx); }
  async function getLocalMeta(name) { if (!state.localDb) return null; const tx = state.localDb.transaction('meta', 'readonly'); const row = await idbRequest(tx.objectStore('meta').get(localMetaKey(name))); await idbDone(tx); return row?.value ?? null; }
  async function setLocalMeta(name, value) { if (!state.localDb) return; const tx = state.localDb.transaction('meta', 'readwrite'); tx.objectStore('meta').put({ key: localMetaKey(name), value }); await idbDone(tx); }
  async function deleteLocalMeta(name) { if (!state.localDb) return; const tx = state.localDb.transaction('meta', 'readwrite'); tx.objectStore('meta').delete(localMetaKey(name)); await idbDone(tx); }
  async function localDeletionRecords() { return await getLocalMeta('message-deletion-records') || {}; }
  async function isLocalMessageDeleted(id) { const records = await localDeletionRecords(), row = records[id]; return !!row && Number(row.expiresAt) > Date.now(); }
  async function isLocalTransferDeleted(id) { if (!id) return false; const records = await localDeletionRecords(); return Object.values(records).some(row => Number(row?.expiresAt) > Date.now() && Array.isArray(row.transferIds) && row.transferIds.includes(id)); }
  function applyLocalMessageDeletion(records, accountId = state.user?.id) { const apply = state.deletionApplyPromise.catch(() => { }).then(() => applyLocalMessageDeletionNow(records, accountId)); state.deletionApplyPromise = apply; return apply; }
  async function applyLocalMessageDeletionNow(records, accountId) { if (!state.localDb || !state.user || state.user.id !== accountId || !state.device?.id) return; const database = state.localDb, deviceId = state.device.id, metaKey = `${accountId}:${deviceId}:message-deletion-records`, tx = database.transaction(['messages', 'meta'], 'readwrite'), store = tx.objectStore('messages'), meta = tx.objectStore('meta'), request = meta.get(metaKey), deletedIds = []; request.onsuccess = () => { const raw = request.result?.value, map = raw && typeof raw === 'object' && !Array.isArray(raw) ? { ...raw } : {}; for (const entry of records) { const id = String(entry.message_id || entry.id || ''); if (!UUID_RE.test(id)) continue; map[id] = { expiresAt: Date.parse(entry.expires_at) || Date.now() + 90 * 86400000, transferIds: Array.isArray(entry.transfer_ids) ? entry.transfer_ids.filter(value => UUID_RE.test(value)) : [] }; store.delete(`${accountId}:${id}`); deletedIds.push(id); } meta.put({ key: metaKey, value: map }); }; await idbDone(tx); if (state.localDb !== database || state.user?.id !== accountId || state.device?.id !== deviceId) return; for (const id of deletedIds) { const cached = state.messageMediaCache.get(id); if (cached) { URL.revokeObjectURL(cached.url); state.messageMediaCache.delete(id); state.messageMediaBytes = Math.max(0, state.messageMediaBytes - cached.size); } for (const items of Object.values(state.messages)) for (let index = items.length - 1; index >= 0; index--)if (items[index]?.id === id) items.splice(index, 1); state.seenIds.add(id); state.selectedMessages.delete(id); } if (state.selected) renderSelectedConversation(); updateMessageSelectionBar(); }
  async function syncMessageDeletions() {
    if (!state.user || !state.localDb || state.deletionSyncPromise) return state.deletionSyncPromise || Promise.resolve();
    if (Date.now() < state.deletionSyncRetryAt) return Promise.resolve();
    const syncAccount = state.user.id;
    const run = (async () => {
      let cursor = await getLocalMeta('message-deletion-cursor'), afterTime = cursor?.after_created_at || null, afterId = cursor?.after_id || null;
      for (let pageNumber = 0; pageNumber < 40; pageNumber++) {
        const query = new URLSearchParams({ limit: '100' });
        if (afterTime && afterId) { query.set('after_created_at', afterTime); query.set('after_id', afterId); }
        if (state.user?.id !== syncAccount) return;
        const page = await api(`/api/v1/messages/deletions?${query}`), rows = Array.isArray(page.deletions) ? page.deletions : [];
        if (!rows.length) break;
        if (state.user?.id !== syncAccount) return;
        await applyLocalMessageDeletion(rows);
        for (const row of rows) { afterTime = row.deleted_at; afterId = row.message_id; }
        await setLocalMeta('message-deletion-cursor', { after_created_at: afterTime, after_id: afterId });
        if (!page.has_more) break;
      }
      state.deletionSyncFailures = 0; state.deletionSyncRetryAt = 0;
    })();
    state.deletionSyncPromise = run.catch(error => {
      if (!error.status || error.status >= 500 || error.status === 429) {
        state.deletionSyncFailures = Math.min(8, state.deletionSyncFailures + 1);
        const exponential = Math.min(300000, 15000 * 2 ** (state.deletionSyncFailures - 1));
        const serverDelay = Math.max(0, Number(error.retryAfterSeconds) || 0) * 1000;
        state.deletionSyncRetryAt = Date.now() + Math.min(300000, Math.max(exponential, serverDelay));
      }
      throw error;
    }).finally(() => { state.deletionSyncPromise = null; });
    return state.deletionSyncPromise;
  }
  async function deleteSelectedMessages(scope) { const accountId = state.user?.id, ids = [...state.selectedMessages], messages = (state.messages[state.selected?.id] || []).filter(item => ids.includes(item.id)); if (!messages.length || messages.length !== ids.length) throw new Error('Some selected messages are no longer available.'); const rows = messages.map(item => ({ id: item.id, conversation_id: state.selected.id, transfer_ids: item.attachment?.transferId ? [item.attachment.transferId] : item.attachment?.transfer_id ? [item.attachment.transfer_id] : [] })); await api('/api/v1/messages/deletions', { method: 'POST', body: JSON.stringify({ scope, messages: rows }) }); await applyLocalMessageDeletion(rows.map(row => ({ message_id: row.id, transfer_ids: row.transfer_ids, expires_at: new Date(Date.now() + 90 * 86400000).toISOString() })), accountId); state.selectedMessages.clear(); updateMessageSelectionBar(); toast(scope === 'everyone' ? 'Deletion applied to Serein-managed copies.' : 'Deleted from your Serein devices.'); }
  function ratchetStorageAad(name) { return enc.encode(`serein-local-ratchet-v1|${state.user.id}|${state.device.id}|${name}`); }
  function ratchetConversationId(firstUserId, secondUserId) { return [firstUserId, secondUserId].map(String).sort().join(':'); }
  async function readRatchetSnapshot(name) { const row = await getLocalMeta(name); if (!row) return null; if (row.version !== 1 || typeof row.iv !== 'string' || typeof row.ciphertext !== 'string') throw new Error('Stored ratchet state has an unsupported format.'); const clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(row.iv), additionalData: ratchetStorageAad(name), tagLength: 128 }, state.localKey, fromB64(row.ciphertext)); return new Uint8Array(clear); }
  async function sealRatchetSnapshot(name, snapshot) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ratchetStorageAad(name), tagLength: 128 }, state.localKey, snapshot); return { key: localMetaKey(name), value: { version: 1, iv: b64(iv), ciphertext: b64(ciphertext) } }; }
  function ratchetStateName(peer, layer) { return `live-ratchet-v1:${layer}:${state.user.id}:${state.device.id}:${peer.userId}:${peer.deviceId}:${state.deviceKeyFingerprint}:${peer.fingerprint}`; }
  async function ratchetSessionId(peer, layer) { const parties = [`${state.user.id}:${state.device.id}:${state.deviceKeyFingerprint}`, `${peer.userId}:${peer.deviceId}:${peer.fingerprint}`].sort(); const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`Serein/${layer}/live-ratchet-session/v1|${parties.join('|')}`))); const id = bytes.slice(0, 16); if (id.every(value => value === 0)) id[15] = 1; bytes.fill(0); return id; }
  async function openRatchetLayer(peer, layer) { if (!window.SereinCore) throw new Error('Shared ratchet core is unavailable.'); await window.SereinCore.ready; if (!window.SereinCore.wasmActive) throw new Error('Shared ratchet core is unavailable; encrypted sending is disabled.'); const name = ratchetStateName(peer, layer), snapshot = await readRatchetSnapshot(name); if (snapshot) { try { return { handle: await window.SereinCore.restoreRatchet(snapshot), name }; } finally { snapshot.fill(0); } } const privateKey = layer === 'layer1' ? state.deviceKeyPair.privateKey : state.deviceKeyPair.layer2PrivateKey, publicJwk = layer === 'layer1' ? peer.publicJwk : peer.layer2PublicJwk; const bootstrap = await window.SereinDeviceCrypto.deriveRatchetBootstrapSecret(privateKey, state.user.id, state.device.id, peer.userId, peer.deviceId, publicJwk, layer); const sessionId = await ratchetSessionId(peer, layer), direction = `${state.user.id}:${state.device.id}` < `${peer.userId}:${peer.deviceId}` ? 0 : 1; let chains; try { chains = await window.SereinCore.deriveRatchetChains(bootstrap, sessionId, 0); const send = direction === 0 ? chains.initiatorToResponder : chains.responderToInitiator, receive = direction === 0 ? chains.responderToInitiator : chains.initiatorToResponder; return { handle: await window.SereinCore.createRatchet({ sessionId, sendDirection: direction, sendChainKey: send, receiveChainKey: receive }), name }; } finally { bootstrap.fill(0); if (chains) { chains.initiatorToResponder.fill(0); chains.responderToInitiator.fill(0); } sessionId.fill(0); } }
  async function openLayeredRatchet(peer) { const first = await openRatchetLayer(peer, 'layer1'); try { const second = await openRatchetLayer(peer, 'layer2'); return { ratchet: new window.SereinLayeredRatchet.LayeredRatchet(first.handle, second.handle), names: [first.name, second.name] }; } catch (error) { first.handle.close(); throw error; } }
  async function ratchetTransaction(operation) { const previous = state.ratchetQueue; let release; const gate = new Promise(resolve => { release = resolve; }); state.ratchetQueue = previous.catch(() => { }).then(() => gate); await previous.catch(() => { }); try { return await operation(); } finally { release(); } }
  async function sealLocalMessageRow(contactId, id, payload, status, createdAt) { const clear = enc.encode(JSON.stringify(payload)), iv = crypto.getRandomValues(new Uint8Array(12)); try { const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, state.localKey, clear); return { key: localMessageKey(id), accountKey: state.user.id, conversationKey: `${state.user.id}:${contactId}`, accountId: state.user.id, deviceId: state.device.id, conversationId: contactId, id, createdAt, status, iv: b64(iv), ciphertext: b64(ciphertext) }; } finally { clear.fill(0); } }
  async function commitRatchetMessage(contactId, id, payload, status, createdAt, states) { if (await isLocalMessageDeleted(id)) return false; const accountId = state.user.id, deviceId = state.device.id, key = state.localKey, message = await sealLocalMessageRow(contactId, id, payload, status, createdAt), sealed = []; if (state.user?.id !== accountId || state.device?.id !== deviceId) return false; for (const stateRow of states) { try { sealed.push(await sealRatchetSnapshot(stateRow.name, stateRow.snapshot)); } finally { stateRow.snapshot.fill(0); } } const tx = state.localDb.transaction(['messages', 'meta'], 'readwrite'), done = idbDone(tx), messages = tx.objectStore('messages'), meta = tx.objectStore('meta'), request = meta.get(localMetaKey('message-deletion-records')); let stored = false; request.onsuccess = () => { const deleted = request.result?.value?.[id]; if (!deleted || Number(deleted.expiresAt) <= Date.now()) { messages.put(message); stored = true; } }; for (const row of sealed) meta.put(row); await done; return stored; }
  async function snapshotRows(opened) { const snapshots = opened.ratchet.snapshots(); return [{ name: opened.names[0], snapshot: snapshots.layer1 }, { name: opened.names[1], snapshot: snapshots.layer2 }]; }
  let backupDialogMode = 'create';
  function setBackupStatus(message, kind = '') { $('backupStatus').textContent = message; $('backupStatus').className = `connection-status${kind ? ` ${kind}` : ''}`; }
  function decodeBackupKeyBase64Url(value, label) { if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error(`Malformed backup key ${label}.`); const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4); return Uint8Array.from(atob(padded), ch => ch.charCodeAt(0)); }
  async function requestBackupKey() {
    if (!globalThis.crypto?.subtle || !state.user?.id || !state.device?.id) throw new Error('Secure backup key exchange is unavailable on this device.');
    const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']); let sharedBytes, rawKey, completed = false;
    try {
      const client = await crypto.subtle.exportKey('jwk', ephemeral.publicKey); if (client.kty !== 'EC' || client.crv !== 'P-256' || !client.x || !client.y) throw new Error('Could not prepare the one-use backup key request.');
      const envelope = await api('/api/v1/backups/key-envelope', { method: 'POST', body: JSON.stringify({ client_public_key: { kty: 'EC', crv: 'P-256', x: client.x, y: client.y }, envelope_version: 2 }) });
      if (envelope.key_version !== 2 || !envelope.server_public_key || envelope.server_public_key.kty !== 'EC' || envelope.server_public_key.crv !== 'P-256') throw new Error('The backup key envelope version is unsupported.');
      const serverJwk = { kty: 'EC', crv: 'P-256', x: envelope.server_public_key.x, y: envelope.server_public_key.y, ext: true, key_ops: [] };
      const serverPublic = await crypto.subtle.importKey('jwk', serverJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      sharedBytes = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPublic }, ephemeral.privateKey, 256));
      const salt = decodeBackupKeyBase64Url(envelope.salt, 'salt'), nonce = decodeBackupKeyBase64Url(envelope.nonce, 'nonce'), ciphertext = decodeBackupKeyBase64Url(envelope.ciphertext, 'ciphertext');
      if (salt.length !== 32 || nonce.length !== 12 || ciphertext.length !== 48) throw new Error('The backup key envelope is malformed.');
      const username = String(state.user.username || '').trim().toLowerCase(); const info = new TextEncoder().encode(JSON.stringify(['serein-backup-key-envelope-kdf-v2', String(state.user.id).toLowerCase(), username, String(state.device.id).toLowerCase(), 2, client.x, client.y, envelope.server_public_key.x, envelope.server_public_key.y]));
      const aad = new TextEncoder().encode(JSON.stringify(['serein-backup-key-envelope-aad-v2', String(state.user.id).toLowerCase(), username, String(state.device.id).toLowerCase(), 2, client.x, client.y, envelope.server_public_key.x, envelope.server_public_key.y, envelope.salt, envelope.nonce]));
      const material = await crypto.subtle.importKey('raw', sharedBytes, 'HKDF', false, ['deriveKey']); const wrappingKey = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      rawKey = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, wrappingKey, ciphertext));
      if (rawKey.length !== 32) throw new Error('The backup key envelope contained an invalid key length.'); completed = true; return rawKey;
    } finally { sharedBytes?.fill(0); if (!completed) rawKey?.fill(0); }
  }
  function openBackupDialog(mode) {
    if ($('backupDialogSubmit').disabled) return; if (state.restoreJob || state.backupJob) { toast('A backup operation is already running.'); return; }
    if (!state.user || !state.localDb || !state.localKey) { toast('Sign in and unlock encrypted local storage before using backups.'); return; }
    backupDialogMode = mode; const restoring = mode === 'restore'; $('backupDialogTitle').textContent = restoring ? 'Restore encrypted backup' : 'Create encrypted backup'; $('backupDialogDescription').textContent = restoring ? 'The file will be authenticated before messages are merged into this account. Existing local messages are not overwritten.' : 'A full snapshot of this browser’s locally stored messages will be compressed and encrypted before download.'; $('backupFileLabel').classList.toggle('hidden', !restoring); $('backupFileInput').required = restoring; $('backupFileInput').value = ''; $('backupLegacyPasswordLabel').classList.add('hidden'); $('backupPassword').required = false; $('backupPassword').value = ''; $('backupDialogWarning').textContent = 'New backups use a random per-account backup key, generated automatically and stored in the account database. Each key is identity-bound to the account ID and current username, then wrapped to a one-use device key for this transfer. The service can access stored keys. Keep the downloaded file private; old formats remain restorable.'; $('backupDialogStatus').textContent = ''; $('backupDialogSubmit').textContent = restoring ? 'Decrypt and restore' : 'Create and download'; $('backupDialog').showModal();
  }
  async function inspectSelectedBackup() { const file = $('backupFileInput').files?.[0]; $('backupLegacyPasswordLabel').classList.add('hidden'); $('backupPassword').required = false; $('backupPassword').value = ''; $('backupDialogStatus').textContent = ''; $('backupDialogStatus').className = 'connection-status'; if (!file) return; try { if (!file.name.toLowerCase().endsWith('.srbk')) throw new Error('Only .srbk Serein backup files can be restored.'); if (file.size > 512 * 1024 * 1024) throw new Error('Backup file exceeds the 512 MiB safe import limit.'); const prefix = new Uint8Array(await file.slice(0, 12 + 16_384 + 16).arrayBuffer()); const info = window.SereinBackupCrypto.inspect(prefix); if (info.version === window.SereinBackupCrypto.legacyVersion) { $('backupLegacyPasswordLabel').classList.remove('hidden'); $('backupPassword').required = true; $('backupDialogWarning').textContent = 'This is a legacy version 1 file. Enter its original password. New backups no longer use account passwords.'; } else if (info.version === window.SereinBackupCrypto.version) { $('backupDialogWarning').textContent = 'This version requests the account-bound backup key through an authenticated, one-use encrypted exchange. The service can access the database key; it is not saved on this device.'; } else { $('backupDialogWarning').textContent = 'This older version restores using its legacy account-ID-derived key. New backups use a separate random per-account backup key.'; } } catch (error) { $('backupDialogStatus').textContent = error.message || 'The selected backup file could not be inspected.'; $('backupDialogStatus').className = 'connection-status error'; } }
  function validateBackupSnapshot(snapshot) {
    if (!snapshot || snapshot.snapshot_version !== 1 || !Array.isArray(snapshot.messages) || snapshot.messages.length > 100_000) throw new Error('Backup message list is missing or exceeds the safe import limit.');
    const unique = new Map();
    for (const item of snapshot.messages) {
      if (!item || typeof item !== 'object' || Array.isArray(item) || typeof item.id !== 'string' || item.id.length > 128 || typeof item.conversationId !== 'string' || item.conversationId.length > 128 || typeof item.createdAt !== 'string' || !Number.isFinite(Date.parse(item.createdAt)) || !['pending', 'accepted', 'received'].includes(item.status)) throw new Error('A message record in this backup is malformed.');
      if (unique.has(item.id)) throw new Error('This backup contains duplicate message IDs and cannot be safely merged.');
      unique.set(item.id, item);
    }
    return [...unique.values()];
  }
  function safeBackupContacts(value) {
    if (!Array.isArray(value)) return [];
    const unique = new Map(); for (const c of value.slice(0, 5_000)) if (c && typeof c === 'object' && typeof c.user_id === 'string' && c.user_id.length <= 128 && typeof c.username === 'string' && c.username.length <= 32 && typeof c.display_name === 'string' && c.display_name.length <= 48 && !unique.has(c.user_id)) unique.set(c.user_id, { user_id: c.user_id, username: c.username, display_name: c.display_name, blocked: c.blocked === true }); return [...unique.values()];
  }
  function visibleContactRows() { const rows = new Map(state.contacts.map(c => [c.id, c])); for (const c of state.archivedContacts) if (!rows.has(c.id)) rows.set(c.id, c); return [...rows.values()]; }
  async function loadArchivedContacts() { try { const [backupLabels, blockedLabels] = await Promise.all([getLocalMeta('backup:contact-labels'), getLocalMeta('blocked-chat-archives')]), labels = [...safeBackupContacts(backupLabels), ...safeBackupContacts(blockedLabels)], unique = new Map(); for (const c of labels) if (c.user_id !== state.user?.id) unique.set(c.user_id, { ...(unique.get(c.user_id) || {}), ...c }); state.archivedContacts = [...unique.values()].map(c => ({ id: c.user_id, user_id: c.user_id, username: c.username || '', name: c.display_name || c.username || 'Saved chat', verified: false, online: false, devices: [], favorite: false, unread: 0, lastPreview: c.blocked ? 'Blocked · saved history only' : 'Saved chat history · reconnect to message', historyOnly: true, blocked: !!c.blocked })); } catch { state.archivedContacts = []; } renderContacts($('search').value); }
  async function persistBlockedChatArchive(user, blocked = true) { const id = user.user_id || user.id; if (!id || !user.username) return; try { const current = safeBackupContacts(await getLocalMeta('blocked-chat-archives')), next = new Map(current.map(row => [row.user_id, row])); next.set(id, { user_id: id, username: user.username, display_name: user.display_name || user.name || user.username, blocked: !!blocked }); await setLocalMeta('blocked-chat-archives', [...next.values()].slice(-500)); } catch (error) { console.info('Saved-chat label could not be saved on this device.', error); } }
  function updateRestoreProgress(title, label, detail, value = null) { const banner = $('restoreProgressBanner'), bar = $('restoreProgressBar'); banner.classList.remove('hidden'); $('restoreProgressTitle').textContent = title; $('restoreProgressLabel').textContent = label; $('restoreProgressDetail').textContent = detail; if (value === null) bar.removeAttribute('value'); else { bar.value = Math.max(0, Math.min(100, value)); } }
  function finishRestoreProgress(message, success = true) { updateRestoreProgress(success ? 'Backup restored' : 'Restore stopped', success ? 'Complete' : 'Not completed', message, success ? 100 : 0); state.restoreJob = false; if (success && state.settings.notifications && 'Notification' in window && Notification.permission === 'granted') try { new Notification('Serein backup restore complete', { body: 'Your chat history is available.' }); } catch { } setTimeout(() => $('restoreProgressBanner').classList.add('hidden'), success ? 9000 : 12000); }
  function updateBackupProgress(title, label, detail, value = null) { updateRestoreProgress(title, label, detail, value); if (document.hidden && state.settings.notifications && 'Notification' in window && Notification.permission === 'granted') try { state.backupNotification?.close(); state.backupNotification = new Notification(title, { body: detail, tag: 'serein-backup-progress' }); } catch { } }
  function finishBackupProgress(message, success = true) { updateRestoreProgress(success ? 'Encrypted backup ready' : 'Backup could not be completed', success ? 'Complete' : 'Not completed', message, success ? 100 : 0); if (state.settings.notifications && 'Notification' in window && Notification.permission === 'granted') try { state.backupNotification?.close(); new Notification(success ? 'Serein backup ready' : 'Serein backup failed', { body: message, tag: 'serein-backup-result' }); } catch { } state.backupJob = false; setTimeout(() => $('restoreProgressBanner').classList.add('hidden'), success ? 9000 : 12000); }
  function insertRestoredMessages(items) { let changed = false; for (const raw of items) { const id = raw.id, conversationId = raw.conversationId; if (!id || !conversationId) continue; const bucket = state.messages[conversationId] ||= []; if (bucket.some(item => item.id === id)) continue; const item = { ...raw, time: new Date(raw.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }; let low = 0, high = bucket.length; while (low < high) { const mid = (low + high) >> 1, order = bucket[mid].createdAt.localeCompare(item.createdAt) || bucket[mid].id.localeCompare(item.id); if (order <= 0) low = mid + 1; else high = mid; } bucket.splice(low, 0, item); state.seenIds.add(id); if (state.selected?.id === conversationId) changed = true; } if (changed) renderSelectedConversation(); }
  async function importBackupMessages(messages, onProgress = () => { }) {
    let imported = 0; const batchSize = 250;
    for (let offset = 0; offset < messages.length; offset += batchSize) {
      const batch = messages.slice(offset, offset + batchSize), rows = [];
      for (const item of batch) { const clear = enc.encode(JSON.stringify(item)); const iv = crypto.getRandomValues(new Uint8Array(12)); try { const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, state.localKey, clear); rows.push({ item, key: localMessageKey(item.id), accountKey: state.user.id, conversationKey: `${state.user.id}:${item.conversationId}`, accountId: state.user.id, deviceId: state.device.id, conversationId: item.conversationId, id: item.id, createdAt: item.createdAt, status: item.status, iv: b64(iv), ciphertext: b64(sealed) }); } finally { clear.fill(0); } }
      const tx = state.localDb.transaction(['messages', 'meta'], 'readwrite'); const done = idbDone(tx); const store = tx.objectStore('messages'), meta = tx.objectStore('meta'), deletedRequest = meta.get(localMetaKey('message-deletion-records')); let added = 0; const addedItems = [];
      deletedRequest.onsuccess = () => { const raw = deletedRequest.result?.value, deleted = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}; for (const row of rows) { const tombstone = deleted[row.item.id]; if (tombstone && Number(tombstone.expiresAt) > Date.now()) continue; const request = store.get(row.key); request.onsuccess = () => { if (!request.result) { const { item, ...stored } = row; store.put(stored); added++; addedItems.push(item); } }; request.onerror = () => tx.abort(); } }; deletedRequest.onerror = () => tx.abort();
      await done; imported += added; onProgress(Math.min(offset + batch.length, messages.length), messages.length, imported, addedItems); await new Promise(resolve => setTimeout(resolve, 0));
    }
    return imported;
  }
  function messageDayKey(value) { const date = new Date(value); return Number.isFinite(date.getTime()) ? `${date.getFullYear()}-${date.getMonth() + 1}-${date.getDate()}` : 'unknown'; }
  function messageDayLabel(value) { const date = new Date(value); if (!Number.isFinite(date.getTime())) return 'Unknown date'; const today = new Date(), yesterday = new Date(today); yesterday.setDate(today.getDate() - 1); if (messageDayKey(date.toISOString()) === messageDayKey(today.toISOString())) return 'Today'; if (messageDayKey(date.toISOString()) === messageDayKey(yesterday.toISOString())) return 'Yesterday'; return new Intl.DateTimeFormat(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' }).format(date); }
  function updateJumpToLatest() { const button = $('jumpToLatest'), list = el.messageList; if (!button || !list) return; button.hidden = list.scrollHeight - list.scrollTop - list.clientHeight < Math.max(180, list.clientHeight * .55); }
  function appendMessageDaySeparator(value) { const key = messageDayKey(value), last = [...el.messageList.querySelectorAll('.day-separator')].at(-1); if (last?.dataset.day === key) return; const separator = document.createElement('div'); separator.className = 'day-separator'; separator.dataset.day = key; const tag = document.createElement('span'); tag.textContent = messageDayLabel(value); separator.append(tag); el.messageList.append(separator); }
  function paintSystemEvent(text, value) { const row = document.createElement('div'); row.className = 'system-event'; const label = document.createElement('span'); label.textContent = text; const stamp = document.createElement('small'); stamp.textContent = new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }); row.append(label, stamp); el.messageList.append(row); }
  function updateMessageSelectionBar() { const bar = $('messageSelectionBar'); if (!bar) return; const ids = state.selectedMessages; bar.hidden = !ids.size; $('messageSelectionCount').textContent = `${ids.size} selected`; const selected = (state.messages[state.selected?.id] || []).filter(item => ids.has(item.id)); const everyoneHidden = !selected.length || selected.length !== ids.size || !selected.every(item => item.mine), everyone = $('messageDeleteEveryone'); everyone.hidden = everyoneHidden; everyone.classList.toggle('hidden', everyoneHidden); }
  async function selectMessageForDeletion(id, toggle = false) { const item = (state.messages[state.selected?.id] || []).find(row => row.id === id); if (!item) return; if (state.selectedMessages.has(id) && toggle) state.selectedMessages.delete(id); else state.selectedMessages.add(id); updateMessageSelectionBar(); renderSelectedConversation(); }
  async function confirmMessageDeletion(scope) { $('messageDeleteDialog').close(); if (!state.selectedMessages.size) return; const n = state.selectedMessages.size, scopeName = scope === 'everyone' ? 'everyone' : 'your Serein devices'; if (!await askConfirmation({ title: `Delete ${n} message${n === 1 ? '' : 's'} for ${scopeName}?`, message: 'The selected message and attached media will be removed from Serein-managed copies. Offline devices clean up when they next sync. Exports and screenshots cannot be erased.', confirmLabel: 'Delete', danger: true })) return; try { await deleteSelectedMessages(scope); } catch (error) { toast(`Message deletion was not completed: ${error.message}`); } }
  function renderSelectedConversation({ scrollToBottom = false } = {}) { if (!state.selected) return; const list = el.messageList, listRect = list.getBoundingClientRect(), wasAtBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 48, oldTop = list.scrollTop, anchor = [...list.querySelectorAll('.message-row[data-message-id]')].find(row => row.getBoundingClientRect().bottom > listRect.top), anchorId = anchor?.dataset.messageId || '', anchorOffset = anchor ? anchor.getBoundingClientRect().top - listRect.top : 0, contact = state.selected, baseName = contact.name.replace(/\s+\(Deleted User\)$/, ''); state.messageMediaObserver?.disconnect(); state.messageMediaObserver = null; for (const node of list.querySelectorAll('.chat-gif-preview')) node._gifController?.dispose(); const timeline = [...(state.messages[contact.id] || [])]; if (contact.connectedAt) timeline.push({ system: true, text: `You and ${baseName} are now friends.`, createdAt: contact.connectedAt, id: 'connection-event' }); if (contact.deleted && contact.deletedAt) timeline.push({ system: true, text: `${baseName} deleted his account. No new messages are allowed.`, createdAt: contact.deletedAt, id: 'deleted-event' }); timeline.sort((a, b) => a.createdAt.localeCompare(b.createdAt) || String(a.id).localeCompare(String(b.id))); if (!timeline.length && (contact.blocked || contact.historyOnly)) timeline.push({ system: true, text: contact.blocked ? 'No saved messages were found on this device. Serein does not keep a browsable server chat archive.' : 'No saved messages are available on this device.', createdAt: new Date().toISOString(), id: 'local-history-unavailable' }); list.replaceChildren(); updateMessageSelectionBar(); for (const item of timeline) { appendMessageDaySeparator(item.createdAt); if (item.system) paintSystemEvent(item.text, item.createdAt); else paintMessage(item, { scroll: false }); } if (scrollToBottom || wasAtBottom) list.scrollTop = list.scrollHeight; else if (anchorId) { const replacement = [...list.querySelectorAll('.message-row[data-message-id]')].find(row => row.dataset.messageId === anchorId); list.scrollTop = replacement ? list.scrollTop + replacement.getBoundingClientRect().top - list.getBoundingClientRect().top - anchorOffset : oldTop; } else list.scrollTop = oldTop; updateJumpToLatest(); if (isContactProfileOpen()) renderProfileMedia(); }

  async function handleBackupDialogSubmit(event) {
    event.preventDefault(); if (!state.user || !state.localKey || !window.SereinBackupCrypto) { toast('Encrypted backup is unavailable in this browser.'); return; }
    const mode = backupDialogMode, submit = $('backupDialogSubmit'), close = $('backupDialogClose'), cancel = $('backupDialogCancel'); let legacyPassword = $('backupPassword').value; if (mode === 'create') { state.backupJob = true; updateBackupProgress('Preparing encrypted backup', 'Starting', 'Keep Serein open while the account key is checked and encryption starts.', 2); } submit.disabled = true; close.disabled = true; cancel.disabled = true; submit.textContent = mode === 'restore' ? 'Decrypting…' : 'Compressing and encrypting…'; $('backupDialogStatus').textContent = mode === 'restore' ? 'Authenticating the backup…' : 'Reading local messages…';
    try {
      const identity = { accountId: state.user.id, username: state.user.username };
      if (mode === 'create') {
        updateBackupProgress('Preparing encrypted backup', 'Checking deletion sync', 'Applying pending message deletions before including local history.', 5); await syncMessageDeletions(); updateBackupProgress('Preparing encrypted backup', 'Reading local history', 'Collecting this browser’s encrypted message records.', 8); const messages = await loadAccountLocalMessages(); if (messages.length > 100_000) throw new Error('This browser has more than 100,000 local messages; export must be chunked before safely backing up this history.'); const snapshot = { snapshot_version: 1, created_at: new Date().toISOString(), messages, contacts: visibleContactRows().map(c => ({ user_id: c.user_id, username: c.username, display_name: c.name || c.display_name })), media: { included: false, policy: 'references-only' } };
        updateBackupProgress('Creating account backup key', 'Secure key exchange', `Checking the account-bound key for @${identity.username}; creating it if this account does not have one.`, 18); $('backupDialogStatus').textContent = 'Requesting the encrypted account backup key…'; let backupKey; let result; try { backupKey = await requestBackupKey(); updateBackupProgress('Encrypting backup', 'Compressing and encrypting locally', `Protecting ${messages.length.toLocaleString()} message records on this device. Keep Serein open until the file download begins.`, 38); result = await window.SereinBackupCrypto.encrypt(identity, snapshot, backupKey); } finally { backupKey?.fill(0); } updateBackupProgress('Encrypted backup created', 'Starting file download', 'The encrypted file is ready. Choose or confirm the browser’s download location.', 90); const url = URL.createObjectURL(new Blob([result.bytes], { type: 'application/vnd.serein.backup' })); const anchor = document.createElement('a'); anchor.href = url; anchor.download = result.filename; anchor.hidden = true; document.body.append(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 60_000);
        const note = `Encrypted full snapshot created · ${messages.length.toLocaleString()} message records · media references only · ${new Date().toLocaleString()}`; finishBackupProgress('The encrypted .srbk file is ready in your browser downloads.', true); setBackupStatus(note, 'success'); try { await setLocalMeta('backup:last-success', { created_at: new Date().toISOString(), messages: messages.length }); } catch { } $('backupDialog').close(); toast('Encrypted backup created. Store the downloaded file somewhere safe.');
      } else {
        if (state.restoreJob) throw new Error('A backup restore is already running.'); const file = $('backupFileInput').files?.[0]; if (!file) throw new Error('Select a .srbk backup file first.'); if (!file.name.toLowerCase().endsWith('.srbk')) throw new Error('Only .srbk Serein backup files can be restored.'); if (file.size > 512 * 1024 * 1024) throw new Error('Backup file exceeds the 512 MiB safe import limit.');
        state.restoreJob = true; updateRestoreProgress('Opening backup', 'Decrypting and checking the snapshot', 'You can continue using chats while messages are prepared.'); $('backupDialog').close();
        const fileBytes = new Uint8Array(await file.arrayBuffer()); let opened, backupKey; try { const info = window.SereinBackupCrypto.inspect(fileBytes); if (info.version === window.SereinBackupCrypto.legacyVersion && !legacyPassword) throw new Error('Enter the password used to create this legacy version 1 backup.'); updateRestoreProgress('Opening backup', `Snapshot from ${new Date(info.createdAt).toLocaleString()}`, info.version === window.SereinBackupCrypto.version ? 'Requesting the account backup key through a one-use encrypted exchange.' : 'Decrypting and decompressing on this device. The original file is not changed.'); if (info.version === window.SereinBackupCrypto.version) backupKey = await requestBackupKey(); opened = await window.SereinBackupCrypto.decrypt(identity, fileBytes, legacyPassword, backupKey); } finally { fileBytes.fill(0); backupKey?.fill(0); legacyPassword = ''; $('backupPassword').value = ''; }
        const messages = validateBackupSnapshot(opened.data); if (!await askConfirmation({ title: 'Merge backup messages?', message: `Merge ${messages.length.toLocaleString()} message records from this encrypted snapshot? Existing local message IDs will be kept; no current message will be overwritten.`, confirmLabel: 'Merge messages' })) { state.restoreJob = false; $('restoreProgressBanner').classList.add('hidden'); setBackupStatus('Restore cancelled. No messages were merged.'); return; }
        await syncMessageDeletions();
        updateRestoreProgress('Restoring chat history', messages.length ? `Loading 0 of ${messages.length.toLocaleString()}` : 'Finishing empty snapshot', 'Your chats remain available. New messages continue to save normally.', messages.length ? 0 : 100);
        const imported = await importBackupMessages(messages, (processed, total, added, addedItems) => { insertRestoredMessages(addedItems); const percent = total ? Math.round(processed * 100 / total) : 100; updateRestoreProgress('Restoring chat history', `${processed.toLocaleString()} / ${total.toLocaleString()} messages`, `${added.toLocaleString()} new records merged; existing message IDs are kept.`, percent); });
        const contactLabels = safeBackupContacts(opened.data.contacts); if (contactLabels.length) try { await setLocalMeta('backup:contact-labels', contactLabels); await loadArchivedContacts(); } catch { } await loadLocalTimeline(); renderSelectedConversation(); const note = `Restore complete · ${imported.toLocaleString()} new records merged · ${messages.length - imported} duplicate IDs kept as-is · ${new Date().toLocaleString()}`; setBackupStatus(note, 'success'); try { await setLocalMeta('backup:last-restore', { created_at: new Date().toISOString(), imported }); } catch { } finishRestoreProgress(`${imported.toLocaleString()} new message records are available.`, true); toast(`Backup restored: ${imported.toLocaleString()} new message records merged.`);
      }
    } catch (error) { if (state.backupJob) { finishBackupProgress(error.message || 'Backup creation failed. No plaintext backup file was saved.', false); $('backupDialogStatus').textContent = error.message || 'Backup creation failed.'; $('backupDialogStatus').className = 'connection-status error'; toast(error.message || 'Backup creation failed.'); } else if (state.restoreJob) { finishRestoreProgress(error.message || 'The backup could not be restored.', false); setBackupStatus(error.message || 'Restore failed.', 'warning'); toast(error.message || 'Backup restore failed.'); } else { $('backupDialogStatus').textContent = error.message || 'Backup operation failed.'; $('backupDialogStatus').className = 'connection-status error'; } }
    finally { legacyPassword = ''; $('backupPassword').value = ''; submit.disabled = false; close.disabled = false; cancel.disabled = false; submit.textContent = mode === 'restore' ? 'Decrypt and restore' : 'Create and download'; }
  }
  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {}); if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    const url = secureApiUrl(path); await window.SereinServerIdentity.verifyOrigin(url.origin); let response; try { response = await fetch(url, { ...options, headers, credentials: 'include', redirect: 'error' }); } catch { const target = new URL(url, location.href), crossOrigin = target.origin !== location.origin; throw new Error(crossOrigin ? `Could not reach the account service at ${target.origin}. If the web app and API use different origins, ALLOWED_WEB_ORIGINS must include this page’s exact origin (${location.origin}, scheme, host, and port); also check that the API is running.` : `Could not reach the account service at this page’s origin (${location.origin}). Check that the API is running and reachable.`); }
    const body = await response.json().catch(() => ({})); if (!response.ok) { const error = new Error(body.error || `API request failed (${response.status}).`); error.status = response.status; error.verification = body.verification; error.retryAfterSeconds = Number(body.retry_after_seconds || response.headers.get('Retry-After')) || 0; throw error; } return body;
  }
  function normalizeContactLookupIdentity(value) { let identity = clean(value, 254).toLowerCase(); if (identity.startsWith('@') && !identity.slice(1).includes('@')) identity = identity.slice(1); if (identity.includes('@')) return /^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(identity) ? identity : ''; return /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(identity) ? identity : ''; }
  function lookupHint(root, copy) { root.replaceChildren(); const hint = document.createElement('p'); hint.className = 'contact-lookup-hint'; hint.textContent = copy; root.append(hint); root.hidden = false; }
  function lookupIcon(kind) { const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true'); const path = document.createElementNS('http://www.w3.org/2000/svg', 'path'); path.setAttribute('d', kind === 'message' ? 'M20 3H4a2 2 0 0 0-2 2v15l4-4h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2Z M7 9h10M7 12h7' : kind === 'check' ? 'm5 12 4 4L19 6' : kind === 'clock' ? 'M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0' : 'M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8M19 8v6M16 11h6'); svg.append(path); return svg; }
  function renderContactLookupCard(root, result, identity) {
    root.replaceChildren(); root.hidden = false; if (!result) { lookupHint(root, 'No matching profile is available. Check the exact spelling; email lookup is only shown when that account allows it.'); return; } const relationship = result.relationship || 'request', name = result.display_name || 'Serein user', card = document.createElement('div'); card.className = 'contact-lookup-card'; card.append(avatar(name, 'md', 'contact-lookup-avatar')); const info = document.createElement('div'); info.className = 'contact-lookup-info'; const title = document.createElement('b'); title.textContent = name; const detail = document.createElement('span'); detail.textContent = `@${result.username || 'unknown'}`; const status = document.createElement('span'); status.textContent = relationship === 'connected' ? (result.presence_visible ? (result.online ? 'Online' : 'Offline') : 'Online status hidden') : relationship === 'incoming' ? 'Sent you a request' : relationship === 'pending' ? 'Request sent · awaiting acceptance' : 'Available to receive a request'; info.append(title, detail, status); card.append(info); const action = document.createElement('button'); action.type = 'button'; action.className = 'contact-lookup-action'; const actionText = relationship === 'connected' ? 'Message' : relationship === 'incoming' ? 'Accept' : relationship === 'pending' ? 'Pending' : 'Request'; action.append(lookupIcon(relationship === 'connected' ? 'message' : relationship === 'incoming' ? 'check' : relationship === 'pending' ? 'clock' : 'add')); const label = document.createElement('span'); label.textContent = actionText; action.append(label);
    if (relationship === 'connected') { action.addEventListener('click', async () => { let contact = state.contacts.find(item => item.id === result.user_id); if (!contact) { try { await refreshContacts(); contact = state.contacts.find(item => item.id === result.user_id); } catch (error) { toast(`Could not open chat: ${error.message}`); return; } } if (contact) openContact(contact); else lookupHint(root, 'This connection is no longer available. Refresh your contacts and try again.'); }); }
    else if (relationship === 'incoming') { action.addEventListener('click', async () => { if (!result.request_id) return; action.disabled = true; try { await api(`/api/v1/contact-requests/${encodeURIComponent(result.request_id)}/accept`, { method: 'POST', body: '{}' }); await Promise.all([refreshContacts(), refreshContactRequests()]); result.relationship = 'connected'; result.request_id = null; const matched = state.contacts.find(item => item.id === result.user_id); result.online = !!matched?.online; result.presence_visible = matched?.presenceVisible !== false; renderContactLookupCard(root, result, identity); toast(`You and ${result.display_name} are connected. You can message now.`); } catch (error) { action.disabled = false; toast(error.message); } }); }
    else if (relationship === 'request') { action.addEventListener('click', async () => { action.disabled = true; label.textContent = 'Sending…'; try { await api('/api/v1/contact-requests', { method: 'POST', body: JSON.stringify({ identity }) }); await refreshContactRequests(); const sent = state.contactRequests.some(item => item.direction === 'sent' && item.username === result.username); if (sent) { result.relationship = 'pending'; result.can_request = false; renderContactLookupCard(root, result, identity); toast(`Request sent to @${result.username}. It will appear in Requests until accepted.`); } else { action.disabled = false; label.textContent = 'Try again'; toast('The request could not be confirmed. The account privacy or request limit may have changed; check Requests and try again later.'); } } catch (error) { action.disabled = false; label.textContent = 'Try again'; toast(error.message); } }); }
    else action.disabled = true;
    card.append(action); root.append(card);
  }
  function lookupContactIdentity(value, target = 'sidebar', { immediate = false } = {}) { const root = $(target === 'sidebar' ? 'contactLookupResults' : 'contactLookupDialogResult'), generation = ++contactLookupGenerations[target], identity = normalizeContactLookupIdentity(value); clearTimeout(contactLookupTimers[target]); contactLookupResults[target] = null; contactLookupIdentities[target] = identity; if (target === 'dialog' && $('contactSubmit')) $('contactSubmit').disabled = !String(value || '').trim(); if (!String(value || '').trim()) { root.hidden = true; root.replaceChildren(); return; } if (!identity) { lookupHint(root, 'Enter an exact @username or verified email address. Partial names are not searched.'); return; } if (!state.user) { lookupHint(root, 'Sign in to look up a profile.'); return; } lookupHint(root, 'Looking up this exact identity…'); const run = async () => { try { const reply = await api(`/api/v1/contact-lookup?identity=${encodeURIComponent(identity)}`); if (generation !== contactLookupGenerations[target]) return; const result = reply.result || null; contactLookupResults[target] = result; renderContactLookupCard(root, result, identity); } catch (error) { if (generation !== contactLookupGenerations[target]) return; lookupHint(root, error.status === 429 ? 'Too many lookups right now. Wait a little and try again.' : `Profile lookup failed: ${error.message}`); } }; if (immediate) run(); else contactLookupTimers[target] = setTimeout(run, 500); }
  async function transferRequest(path, options = {}) {
    const headers = new Headers(options.headers || {}); const url = secureApiUrl(path); await window.SereinServerIdentity.verifyOrigin(url.origin); let response; try { response = await fetch(url, { ...options, headers, credentials: 'include', redirect: 'error' }); } catch { const target = new URL(url, location.href), crossOrigin = target.origin !== location.origin; throw new Error(crossOrigin ? `Could not reach the encrypted-transfer service at ${target.origin}. Check the API service and whether ALLOWED_WEB_ORIGINS includes this page’s exact origin (${location.origin}).` : `Could not reach the encrypted-transfer service at this page’s origin (${location.origin}). Check that the API is running and reachable.`); }
    if (!response.ok) { const body = await response.json().catch(() => ({})); throw new Error(body.error || `Transfer request failed (${response.status}).`); } return response;
  }
  function safeHealthText(payload) {
    const components = payload?.components || {}; const names = ['api', 'database', 'frontend', 'email_delivery']; const allowed = new Set(['ready', 'ok', 'available', 'unavailable', 'degraded', 'disabled', 'configured', 'not_configured', 'unknown']);
    return names.map(name => { const value = String(components[name] || 'unknown').toLowerCase(); return `${name}: ${allowed.has(value) ? value : 'unknown'}`; }).join(' · ');
  }
  function connectionStatusSummary() { return state.connectionStatus === 'Not checked' ? state.connectionStatus : `${state.connectionStatus} · checked ${state.connectionCheckOrigin || configuredApiBase()}`; }
  async function checkServerConnection() {
    let origin; try { origin = normalizeApiOrigin($('connectionUrl').value); } catch (error) { $('connectionStatus').textContent = error.message; $('connectionStatus').className = 'connection-status error'; return; }
    const button = $('checkConnection'), saveButton = $('saveConnection'); button.disabled = true; saveButton.disabled = true; button.textContent = 'Checking…'; $('connectionStatus').textContent = 'Checking secure connection…'; $('connectionStatus').className = 'connection-status pending';
    state.connectionReachable = false; state.connectionCheckOrigin = origin;
    try {
      const response = await fetch(new URL('/healthz', origin), { method: 'GET', cache: 'no-store', redirect: 'error' });
      const payload = await response.json();
      const components = payload?.components || {};
      const validStates = { api: ['ready'], database: ['ready', 'unavailable'], frontend: ['available', 'unavailable'], email_delivery: ['configured', 'disabled'] };
      const statesValid = Object.entries(validStates).every(([name, allowed]) => typeof components[name] === 'string' && allowed.includes(components[name]));
      const shouldBeReady = components.api === 'ready' && components.database === 'ready';
      const healthMatches = payload?.status === (shouldBeReady ? 'ready' : 'degraded') && response.status === (shouldBeReady ? 200 : 503);
      if (!statesValid || payload?.service !== 'Serein' || !healthMatches) throw new Error(`Unexpected or inconsistent health response (HTTP ${response.status}).`);
      await window.SereinServerIdentity.verifyOrigin(origin);
      const ready = shouldBeReady; state.connectionReachable = true; state.connectionCheckOrigin = origin;
      state.connectionStatus = ready ? 'Server ready · sign-in not tested' : 'Server reachable · some components need attention';
      $('connectionStatus').textContent = `${state.connectionStatus}. ${safeHealthText(payload)}`; $('connectionStatus').className = `connection-status ${ready ? 'success' : 'warning'}`;
    } catch (error) { state.connectionStatus = 'Not connected'; const hint = origin !== location.origin ? ' Check that the server’s ALLOWED_WEB_ORIGINS includes this page’s exact origin.' : ''; $('connectionStatus').textContent = `Secure server identity check failed: ${error?.message || 'verify the HTTPS origin, identity endpoint, and server availability.'}${hint}`; $('connectionStatus').className = 'connection-status error'; }
    finally { button.disabled = false; saveButton.disabled = false; button.textContent = 'Check connection'; $('connectionCurrentOrigin').textContent = configuredApiBase(); $('connectionCurrentStatus').textContent = connectionStatusSummary(); }
  }
  function openConnectionSettings() {
    $('connectionUrl').value = configuredApiBase(); $('connectionStatus').textContent = state.connectionStatus; $('connectionStatus').className = 'connection-status';
    $('connectionCurrentOrigin').textContent = configuredApiBase(); $('connectionCurrentStatus').textContent = connectionStatusSummary();
    $('connectionDialog').showModal();
  }
  async function saveConnection(event) {
    event.preventDefault(); let origin; try { origin = normalizeApiOrigin($('connectionUrl').value); } catch (error) { $('connectionStatus').textContent = error.message; $('connectionStatus').className = 'connection-status error'; return; }
    if (state.connectionCheckOrigin !== origin || !state.connectionReachable) { await checkServerConnection(); if (state.connectionCheckOrigin !== origin || !state.connectionReachable) return; }
    const previous = configuredApiBase(); if (origin === previous) { $('connectionDialog').close(); return; }
    if (state.user) { if (!await askConfirmation({ title: 'Switch account server?', message: 'Changing servers signs you out of the current server. Continue?', confirmLabel: 'Switch server' })) return; const revoked = await disconnect({ requireServerRevocation: true }); if (!revoked) { $('connectionStatus').textContent = 'Could not confirm sign-out from the current server. The connection choice was not changed; try again when it is reachable.'; $('connectionStatus').className = 'connection-status error'; return; } }
    try { localStorage.setItem('serein.api-origin.v1', origin); } catch { $('connectionStatus').textContent = 'This browser could not save the server choice.'; $('connectionStatus').className = 'connection-status error'; return; }
    $('connectionDialog').close(); location.reload();
  }
  function showWhatsNewIfNeeded() {
    if ($('whatsNewDialog').open) return;
    let seen = ''; try { seen = localStorage.getItem('serein.whats-new.version') || ''; } catch { }
    if (seen === APP_VERSION) return;
    $('whatsNewTitle').textContent = seen ? 'What’s new in Serein' : 'Welcome to Serein'; $('whatsNewVersion').textContent = `Version ${APP_VERSION}`;
    const entries = ['GIFs now preview in chat, play twice, and can be replayed or opened; videos stay click-to-play.', 'Attachment captions appear with their media or document in the same message. Emoji/GIF controls keep typing in the composer and fit small screens.', 'Online and last-seen presence refreshes while the app is open; notification chime resumes after returning from a suspended tab.', 'Account deletion removes server-side credentials, keys, devices, and sessions; surviving contacts keep a read-only archived chat tied to the deleted account ID.', 'Re-registering a deleted username creates a new identity and separate conversation. Sent/received connection requests now show timestamps, and acceptance creates a fresh chat.', 'Manage contacts, privacy choices, and registered devices from your account.', 'Text messages use two device-bound encryption key layers; the app checks and pins first-seen combined fingerprints.', 'Connection request dialogs now have reliable close/cancel controls; notification permission and sound preferences are explicit on supported clients.'];
    const list = $('whatsNewItems'); list.replaceChildren(); for (const item of entries) { const li = document.createElement('li'); li.textContent = item; list.append(li); }
    $('whatsNewDialog').dataset.versionToRemember = APP_VERSION; $('whatsNewDialog').showModal();
  }
  function closeWhatsNew() { const dialog = $('whatsNewDialog'); const version = dialog.dataset.versionToRemember; if (version) try { localStorage.setItem('serein.whats-new.version', version); } catch { } dialog.close(); }
  function enableBackdropDismissal() { document.querySelectorAll('dialog').forEach(dialog => dialog.addEventListener('click', event => { if (event.target !== dialog) return; const rect = dialog.getBoundingClientRect(); const inside = event.clientX >= rect.left && event.clientX <= rect.right && event.clientY >= rect.top && event.clientY <= rect.bottom; if (inside) return; if ((dialog.id === 'backupDialog' && $('backupDialogSubmit').disabled) || (dialog.id === 'deleteAccountDialog' && $('deleteAccountSubmit').disabled)) return; if (dialog.id === 'callReadinessDialog' && activeCallState && callPreviewState?.callId === activeCallState.callId) { minimizeCallReadiness(); return; } dialog.close(); })); }
  function contactDeviceIds(contact) { return (Array.isArray(contact?.devices) ? contact.devices : []).map(device => String(device?.id || '')).filter(Boolean).sort(); }
  function sameContactDeviceSet(left, right) { return JSON.stringify(contactDeviceIds(left)) === JSON.stringify(contactDeviceIds(right)); }
  function peerKeyStatus(result) { const trusted = result.devices.filter(item => item.trusted).length; return result.missing ? `${result.missing} active device(s) have no published public key.` : result.total === 0 ? 'No active recipient devices are available.' : trusted === result.total ? `All ${trusted} recipient device key bundles are app-checked on this browser.` : `${result.total - trusted} recipient-device key changes or capability downgrades are blocked.`; }
  async function refreshSelectedPeerKeys(contact) {
    if (state.selected?.id !== contact.id || contact.deleted || contact.historyOnly) return;
    for (const key of state.conversationKeys.keys()) if (key.startsWith(`${contact.id}:`)) state.conversationKeys.delete(key);
    state.peerKeyState = 'Checking updated recipient devices…'; $('e2eeProgressText').textContent = state.peerKeyState; setConnected();
    try { const result = await deriveCandidateConversationKeys(contact); if (state.selected?.id !== contact.id) return; renderPeerKeyControls(contact, result.devices, result.missingDevices); state.peerKeyState = peerKeyStatus(result); $('e2eeProgressText').textContent = `${state.peerKeyState} The app checks both public-key layers against the combined fingerprint and pins first use locally.`; setConnected(); }
    catch (error) { if (state.selected?.id !== contact.id) return; state.peerKeyState = `Key agreement unavailable: ${error.message}`; $('e2eeProgressText').textContent = state.peerKeyState; $('peerKeyControls').replaceChildren(); setConnected(); }
  }
  async function refreshContacts() {
    if (state.contactsRefreshPromise) return state.contactsRefreshPromise;
    const task = (async () => {
      const rows = await api('/api/v1/contacts'); const meta = contactMeta(), previous = new Set(state.contacts.map(contact => contact.id));
      state.contacts = (Array.isArray(rows) ? rows : []).map(c => ({ id: c.user_id, user_id: c.user_id, username: c.username || '', name: c.display_name, verified: !!c.email_verified, online: !!c.online, presenceVisible: c.presence_visible !== false, lastSeenAt: c.last_seen_at || '', devices: Array.isArray(c.devices) ? c.devices : [], connectedAt: c.connected_at || '', deleted: !!c.deleted, deletedAt: c.deleted_at || '', favorite: !c.deleted && !!meta[c.user_id]?.favorite, unread: !c.deleted ? (meta[c.user_id]?.unread || 0) : 0, lastPreview: c.deleted ? 'Account deleted · chat history retained' : (meta[c.user_id]?.lastPreview || '') }));
      const newlyConnected = state.contactsLoaded ? state.contacts.filter(contact => !contact.deleted && !previous.has(contact.id)) : [];
      state.contactsLoaded = true;
      if (state.selected) { const old = state.selected, next = state.contacts.find(contact => contact.id === old.id) || state.archivedContacts.find(contact => contact.id === old.id) || (old.blocked || old.historyOnly ? old : null), deviceSetChanged = !!next && !sameContactDeviceSet(old, next); state.selected = next; syncFavoriteButton(); if (next) { renderChatPresence(next); if (isContactProfileOpen()) renderSelectedContactProfilePresence(next); if (old.deleted !== next.deleted || old.connectedAt !== next.connectedAt || old.deletedAt !== next.deletedAt || old.historyOnly !== next.historyOnly) { if (next.deleted || next.historyOnly) state.conversationKeys.clear(); $('chatName').textContent = next.name; $('chatAvatar').setAttribute('label', next.name); $('chatAvatar').setAttribute('tone', colorFor(next.name)); renderSelectedConversation(); setConnected(); } if (deviceSetChanged && !next.deleted && !next.historyOnly) refreshSelectedPeerKeys(next); } }
      renderContacts($('search').value);
      for (const contact of newlyConnected) toast(`You and ${contact.name} are now friends.`);
    })();
    state.contactsRefreshPromise = task;
    try { return await task; } finally { if (state.contactsRefreshPromise === task) state.contactsRefreshPromise = null; }
  }
  async function refreshContactRequests() {
    if (state.contactRequestsRefreshPromise) return state.contactRequestsRefreshPromise;
    const task = (async () => {
      const rows = await api('/api/v1/contact-requests'), next = Array.isArray(rows) ? rows : [], previous = new Set(state.contactRequests.filter(request => request.direction === 'incoming').map(request => request.id)); state.contactRequests = next; const count = $('requestCount'); if (count) count.textContent = next.length ? `· ${next.length}` : ''; const list = $('requestList'); if (!list) return; list.replaceChildren();
      if (state.requestsLoaded) for (const request of next) if (request.direction === 'incoming' && !previous.has(request.id)) toast(`Connection request received from ${request.display_name}.`); state.requestsLoaded = true;
      if (!next.length) { const empty = document.createElement('p'); empty.className = 'muted'; empty.textContent = 'No incoming or sent requests.'; list.append(empty); return; }
      for (const request of next) {
        const incoming = request.direction === 'incoming', row = document.createElement('div'); row.className = `request-row${incoming ? '' : ' request-sent'}`; const info = document.createElement('div'); const name = document.createElement('b'); name.textContent = request.display_name; const detail = document.createElement('span'); detail.textContent = `${incoming ? `@${request.username} sent you a request` : 'Request sent · awaiting acceptance'} · ${new Date(request.created_at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`; info.append(name, detail); row.append(info); const actions = document.createElement('div'); actions.className = 'request-actions';
        if (incoming) { const accept = document.createElement('button'); accept.className = 'btn btn-small btn-primary'; accept.textContent = 'Accept'; accept.addEventListener('click', async () => { try { await api(`/api/v1/contact-requests/${request.id}/accept`, { method: 'POST', body: '{}' }); await Promise.all([refreshContacts(), refreshContactRequests()]); toast(`You and ${request.display_name} are now friends. A new chat is ready.`); } catch (e) { toast(e.message); } }); actions.append(accept); }
        const dismiss = document.createElement('button'); dismiss.className = 'btn btn-small btn-outline'; dismiss.textContent = incoming ? 'Decline' : 'Cancel'; dismiss.addEventListener('click', async () => { try { await api(`/api/v1/contact-requests/${request.id}`, { method: 'DELETE' }); await refreshContactRequests(); } catch (e) { toast(e.message); } }); actions.append(dismiss); row.append(actions); list.append(row);
      }
    })();
    state.contactRequestsRefreshPromise = task;
    try { return await task; } finally { if (state.contactRequestsRefreshPromise === task) state.contactRequestsRefreshPromise = null; }
  }
  async function refreshBlocks() { const rows = await api('/api/v1/blocks'); state.blocks = Array.isArray(rows) ? rows : []; for (const archive of state.archivedContacts) archive.blocked = state.blocks.some(user => user.user_id === archive.id); for (const user of state.blocks) { const archive = { id: user.user_id, user_id: user.user_id, username: user.username, name: user.display_name, historyOnly: true, blocked: true, verified: false, online: false, devices: [], favorite: false, unread: 0, lastPreview: 'Blocked · saved history only' }; const existing = state.archivedContacts.find(item => item.id === user.user_id); if (existing) Object.assign(existing, archive); else state.archivedContacts.push(archive); persistBlockedChatArchive(user).catch(() => { }); } if (state.selected?.blocked) { const live = state.blocks.find(user => user.user_id === state.selected.id); if (!live) { state.selected.blocked = false; state.selected.historyOnly = true; state.selected.lastPreview = 'Saved chat history · reconnect to message'; } } renderContacts($('search').value); const list = $('blockList'); if (!list) return; list.replaceChildren(); if (!state.blocks.length) { const empty = document.createElement('p'); empty.className = 'muted'; empty.textContent = 'No blocked accounts. Saved chats from accounts you unblocked remain in your chat list until a connection is restored.'; list.append(empty); return; } for (const user of state.blocks) { const row = document.createElement('div'); row.className = 'request-row blocked-account-row'; const info = document.createElement('div'); const name = document.createElement('b'); name.textContent = user.display_name || user.username; const handle = document.createElement('span'); handle.textContent = `@${user.username} · Blocked ${new Date(user.created_at).toLocaleDateString()}`; const detail = document.createElement('span'); const hasHistory = !!state.messages[user.user_id]?.length; detail.textContent = hasHistory ? 'Saved messages on this device · read only' : 'No saved messages found on this device'; info.append(name, handle, detail); const actions = document.createElement('div'); actions.className = 'request-actions'; const history = document.createElement('button'); history.className = 'btn btn-small btn-outline'; history.type = 'button'; history.textContent = 'View saved chat'; history.disabled = !hasHistory; history.addEventListener('click', () => { const contact = state.archivedContacts.find(item => item.id === user.user_id) || { id: user.user_id, user_id: user.user_id, username: user.username, name: user.display_name, devices: [], historyOnly: true, blocked: true, deleted: false, verified: false, online: false, favorite: false, unread: 0 }; $('blockDialog').close(); openContact(contact); }); const unblock = document.createElement('button'); unblock.className = 'btn btn-small btn-outline'; unblock.type = 'button'; unblock.textContent = 'Unblock'; unblock.addEventListener('click', async () => { unblock.disabled = true; try { await api(`/api/v1/blocks/${user.user_id}`, { method: 'DELETE' }); await persistBlockedChatArchive(user, false); await refreshBlocks(); if (state.selected?.id === user.user_id) { state.selected.blocked = false; state.selected.historyOnly = true; state.selected.lastPreview = 'Saved chat history · reconnect to message'; setConnected(); } toast('Block removed. The connection was also removed; send a new request and wait for acceptance to message again.'); } catch (e) { unblock.disabled = false; toast(e.message); } }); actions.append(history, unblock); row.append(info, actions); list.append(row); } }
  function filteredContacts(query = '') {
    const q = query.toLowerCase(); return visibleContactRows().filter(c => !c.blocked).filter(c => `${c.name} ${c.username}`.toLowerCase().includes(q)).filter(c => state.filter === 'favorites' ? c.favorite : state.filter === 'unread' ? c.unread > 0 : true);
  }
  function renderContacts(query = '') {
    syncUnreadIndicators(); const list = el.contactList; list.replaceChildren(); const allContacts = visibleContactRows(), contacts = filteredContacts(query);
    if (!contacts.length) { const empty = document.createElement('div'); empty.className = 'no-contacts'; empty.textContent = allContacts.length ? 'Nothing in this filter yet.' : 'No contacts yet. Add someone by Serein username.'; list.append(empty); return; }
    for (const c of contacts) {
      const row = document.createElement('button'); row.type = 'button'; row.className = `contact-row${state.selected?.id === c.id ? ' selected' : ''}${c.historyOnly ? ' history-only' : ''}`; row.setAttribute('aria-label', `Open chat with ${c.name}`);
      row.append(avatar(c.name, 'md', 'contact-avatar')); const info = document.createElement('span'); info.className = 'contact-info'; const title = document.createElement('b'); title.textContent = c.name; const preview = document.createElement('span'); preview.textContent = c.lastPreview || (c.online ? 'Online' : c.lastSeenAt ? `Last seen ${formatLastSeen(c.lastSeenAt)}` : `@${c.username} · ${c.devices.length} device${c.devices.length === 1 ? '' : 's'}`); info.append(title, preview); const presence = document.createElement('span'); presence.className = `contact-presence-dot${c.online && !c.deleted ? ' is-online' : ''}`; presence.setAttribute('aria-label', c.online && !c.deleted ? 'Online' : 'Offline'); presence.title = presence.getAttribute('aria-label'); presence.hidden = c.deleted || c.presenceVisible === false; const tail = document.createElement('span'); tail.className = 'contact-tail'; tail.textContent = c.favorite ? '★' : ''; if (c.unread) tail.textContent = String(c.unread); row.append(info, presence, tail); row.addEventListener('click', () => openContact(c)); list.append(row);
    }
  }
  function configuredApiBase() { try { return localStorage.getItem('serein.api-origin.v1') || DEFAULT_API_BASE || location.origin; } catch { return DEFAULT_API_BASE || location.origin; } }
  function hasSavedSessionHint() { try { return window.SereinSessionRestore.hasSavedSession(window.localStorage, SAVED_SESSION_ORIGIN_KEY, configuredApiBase()); } catch { return false; } }
  function rememberSavedSession() { try { localStorage.setItem(SAVED_SESSION_ORIGIN_KEY, configuredApiBase()); } catch { } }
  function forgetSavedSession() { try { localStorage.removeItem(SAVED_SESSION_ORIGIN_KEY); } catch { } }
  function normalizeApiOrigin(value) { let parsed; try { parsed = new URL(String(value || '').trim()); } catch { throw new Error('Enter a valid server URL.'); } const local = parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname); if ((parsed.protocol !== 'https:' && !local) || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) throw new Error('Use an HTTPS server origin with no path, credentials, or query values (localhost HTTP is for development).'); return parsed.origin; }
  function secureApiUrl(path) { let base; try { base = new URL(configuredApiBase(), location.href); } catch { throw new Error('Enter a valid API URL.'); } const local = base.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname); if ((base.protocol !== 'https:' && !local) || base.username || base.password || base.search || base.hash) throw new Error('API URL must use HTTPS and must not contain credentials or query values (localhost HTTP is for development only).'); return new URL(path, base); }
  function websocketUrl(input) { let u; try { u = new URL(input); } catch { throw new Error('Enter a valid relay URL.'); } const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname); if (u.username || u.password || u.search || u.hash) throw new Error('Relay URL must not contain credentials or query values.'); if (u.protocol === 'https:') u.protocol = 'wss:'; else if (u.protocol === 'http:' && local) u.protocol = 'ws:'; else if (u.protocol === 'ws:' && !local) throw new Error('Relay connections must use WSS (WS is allowed only on localhost).'); else if (u.protocol !== 'wss:' && u.protocol !== 'ws:') throw new Error('Relay URL must use HTTPS/WSS (or localhost for development).'); u.pathname = '/v1/ws'; return u.toString(); }
  function openSocket(input) { return new Promise((resolve, reject) => { const ws = new WebSocket(websocketUrl(input)); const timer = setTimeout(() => { ws.close(); reject(new Error('Relay connection timed out.')); }, 10000); ws.onopen = () => { clearTimeout(timer); resolve(ws); }; ws.onerror = () => { clearTimeout(timer); reject(new Error('Unable to connect to the authenticated relay.')); }; }); }
  function concisePeerState() {
    const detail = String(state.peerKeyState || '');
    if (/^All \d+ recipient device key bundles are app-checked/i.test(detail)) return 'Encryption ready · device keys checked';
    if (/changed|blocked/i.test(detail)) return 'Security change · sending blocked';
    if (/No active recipient devices/i.test(detail)) return 'Recipient device unavailable';
    if (/no published public key/i.test(detail)) return 'Recipient keys unavailable';
    return detail || 'Checking encryption status…';
  }
  function setConnected() {
    const active = MESSAGING_ENABLED && state.socket?.readyState === WebSocket.OPEN;
    const coreReady = !!window.SereinCore?.wasmActive;
    const canType = !!state.user && !!state.selected && !state.selected.historyOnly && !state.selected.deleted && !state.selected.blocked && coreReady;
    const peers = state.selected?.devices || [];
    const keysTrusted = peers.length > 0 && peers.every(device => state.conversationKeys.get(`${state.selected.id}:${device.id}`)?.trusted);
    const hasDraft = !!el.messageInput.value.trim() || !!state.pendingAttachment;
    const canSend = MESSAGING_ENABLED && canType && !!state.localKey && keysTrusted && hasDraft && !state.uploadingAttachment;
    el.messageInput.disabled = !canType;
    el.messageInput.placeholder = state.selected?.blocked ? 'Blocked chat · saved history is read-only' : state.selected?.deleted || state.selected?.historyOnly ? 'This conversation is read-only' : !state.selected ? 'Choose a conversation' : state.pendingAttachment ? 'Add a caption…' : !coreReady ? 'Secure messaging module unavailable' : 'Write a message…';
    el.sendButton.disabled = !canSend;
    $('attachBtn').disabled = !canType;
    el.sendButton.title = state.selected?.blocked ? 'This account is blocked. Unblock it and restore the connection before messaging.' : state.selected?.deleted ? 'This account was deleted; new messages are disabled.' : state.selected?.historyOnly ? 'Saved chat history is read-only until a new connection is accepted.' : !coreReady ? 'Shared ratchet core is unavailable; encrypted sending is disabled.' : canSend ? 'Send encrypted message' : !state.localKey ? 'Encrypted local storage is unavailable' : /changed|blocked/i.test(state.peerKeyState || '') ? 'A recipient-device key changed or is inconsistent; sending is blocked' : !keysTrusted ? 'Recipient-device keys are not ready' : 'Enter a message to send';
    const headerStatus = state.selected?.blocked ? 'Blocked account · saved history only' : state.selected?.deleted ? 'Archived account · read-only' : state.selected?.historyOnly ? 'Saved history · reconnect to message' : !coreReady ? 'Secure messaging module unavailable' : state.peerKeyState ? concisePeerState() : active ? 'Encrypted relay connected' : 'Connecting securely…';
    if ($('chatState')) $('chatState').textContent = headerStatus;
    if (state.selected) renderChatPresence(state.selected);
    const accountOnline = !!state.user && active, accountPresence = $('accountPresence'), accountDot = $('accountPresenceDot'); if (accountPresence) accountPresence.textContent = accountOnline ? 'Online' : state.user ? 'Reconnecting…' : 'Offline'; if (accountDot) { accountDot.classList.toggle('is-online', accountOnline); accountDot.classList.toggle('is-offline', !!state.user && !accountOnline); accountDot.setAttribute('aria-label', accountOnline ? 'Online' : state.user ? 'Reconnecting' : 'Offline'); }
    if ($('securityOpen')) { $('securityOpen').disabled = !state.selected || !!state.selected.historyOnly || !!state.selected.blocked; $('securityOpen').setAttribute('aria-label', `Encryption status: ${headerStatus}. Open details.`); } if ($('blockContact')) { $('blockContact').disabled = !state.selected || !!state.selected.deleted || !!state.selected.historyOnly || !!state.selected.blocked; $('blockContact').title = state.selected?.blocked ? 'Already blocked · manage this account in Settings → Privacy' : 'Block this account'; }
  }
  function formatLastSeen(value) { const date = new Date(value); if (!value || !Number.isFinite(date.getTime())) return ''; const delta = Date.now() - date.getTime(); if (delta < 60_000) return 'just now'; if (delta < 86_400_000) return `today at ${date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`; return date.toLocaleString([], { month: 'short', day: 'numeric', year: date.getFullYear() === new Date().getFullYear() ? undefined : 'numeric', hour: 'numeric', minute: '2-digit' }); }
  function renderChatPresence(contact) { const node = $('chatPresence'); if (!node) return; const hidden = !contact?.deleted && (contact?.presenceVisible === false || contact?.historyOnly); if (hidden) { node.hidden = true; node.textContent = ''; node.classList.remove('is-online', 'is-offline'); node.removeAttribute('aria-label'); return; } node.hidden = false; const online = !!contact?.online && !contact?.deleted; const lastSeen = contact?.lastSeenAt ? formatLastSeen(contact.lastSeenAt) : ''; node.textContent = contact?.deleted ? 'Archived account' : online ? 'Online now' : lastSeen ? `Last seen ${lastSeen}` : 'Offline'; node.classList.toggle('is-online', online); node.classList.toggle('is-offline', !online); node.setAttribute('aria-label', node.textContent); }
  function attachmentKind(attachment) { const type = String(attachment?.contentType || '').toLowerCase(); return type.startsWith('image/') ? 'image' : type.startsWith('video/') ? 'video' : type.startsWith('audio/') ? 'audio' : type === 'application/pdf' ? 'pdf' : 'file'; }
  function isGifAttachment(attachment) { return String(attachment?.contentType || '').toLowerCase() === 'image/gif' || /\.gif$/i.test(String(attachment?.filename || '')); }
  function attachmentCaption(item) { const caption = String(item?.text || '').trim(); return item?.attachment && caption === `📎 ${item.attachment.filename}` ? '' : caption; }
  function clearMessageMediaCache() { state.messageMediaObserver?.disconnect(); state.messageMediaObserver = null; for (const node of el.messageList.querySelectorAll('.chat-gif-preview')) { node._gifController?.dispose(); node._gifController = null; } for (const row of state.messageMediaCache.values()) URL.revokeObjectURL(row.url); state.messageMediaCache.clear(); state.messageMediaBytes = 0; }
  function cacheMessageMedia(item, opened) { const blob = opened?.blob; if (!(blob instanceof Blob) || blob.size > 8 * 1024 * 1024) return null; const previous = state.messageMediaCache.get(item.id); if (previous) { previous.usedAt = Date.now(); return previous; } const entry = { blob, url: URL.createObjectURL(blob), filename: opened.filename || item.attachment.filename || 'Attachment', contentType: opened.contentType || item.attachment.contentType || 'application/octet-stream', size: blob.size, usedAt: Date.now() }; state.messageMediaCache.set(item.id, entry); state.messageMediaBytes += entry.size; while (state.messageMediaCache.size > 12 || state.messageMediaBytes > 32 * 1024 * 1024) { const [oldId, old] = state.messageMediaCache.entries().next().value; for (const node of el.messageList.querySelectorAll('.chat-media-preview')) if (node._sereinMedia?.item.id === oldId) { node._gifController?.dispose(); node._gifController = null; for (const media of node.querySelectorAll('img,video')) { media.removeAttribute('src'); media.dataset.loaded = ''; } node.classList.add('chat-media-preview-deferred'); node.title = 'Preview unloaded to save memory. Open the attachment to view it.'; } URL.revokeObjectURL(old.url); state.messageMediaCache.delete(oldId); state.messageMediaBytes -= old.size; } return entry; }
  async function getMessageMedia(item) { if (await isLocalMessageDeleted(item.id) || await isLocalTransferDeleted(item.attachment?.transferId)) throw new Error('This message or attachment was deleted.'); let cached = state.messageMediaCache.get(item.id); if (cached) { cached.usedAt = Date.now(); return { blob: cached.blob, filename: cached.filename, contentType: cached.contentType }; } const opened = await openEncryptedAttachment(item); if (await isLocalMessageDeleted(item.id) || await isLocalTransferDeleted(item.attachment?.transferId)) throw new Error('This message or attachment was deleted.'); cacheMessageMedia(item, opened); return opened; }
  function queueChatAttachmentPreview(item, preview, media, kind) { if (item.attachment?.size > 8 * 1024 * 1024) { preview.classList.add('chat-media-preview-deferred'); preview.title = 'Large media is loaded when you open it.'; return; } if (!('IntersectionObserver' in window)) { requestAnimationFrame(() => loadChatAttachmentPreview(item, preview, media, kind)); return; } if (!state.messageMediaObserver) state.messageMediaObserver = new IntersectionObserver(entries => { for (const entry of entries) if (entry.isIntersecting) { state.messageMediaObserver.unobserve(entry.target); const details = entry.target._sereinMedia; if (details) loadChatAttachmentPreview(details.item, entry.target, details.media, details.kind); } }, { root: el.messageList, rootMargin: '120px' }); preview._sereinMedia = { item, media, kind }; state.messageMediaObserver.observe(preview); }
  async function loadChatAttachmentPreview(item, preview, media, kind) { if (!preview.isConnected || media.dataset.loaded === 'true' || media.dataset.loading === 'true') return; media.dataset.loading = 'true'; try { let cached = state.messageMediaCache.get(item.id); if (!cached) { if (await isLocalMessageDeleted(item.id) || await isLocalTransferDeleted(item.attachment?.transferId)) return; const opened = await openEncryptedAttachment(item); if (await isLocalMessageDeleted(item.id) || await isLocalTransferDeleted(item.attachment?.transferId)) return; cached = cacheMessageMedia(item, opened); if (!cached) throw new Error('Preview is too large to preload.'); } if (!preview.isConnected) return; media.dataset.loaded = 'true'; media.dataset.loading = ''; if (kind === 'gif') { const bytes = await cached.blob.arrayBuffer(), durationMs = window.SereinGifPlayback?.gifDurationMs(bytes) || 1000, canvas = preview.querySelector('canvas'); if (!canvas || !window.SereinGifPlayback) throw new Error('GIF playback is unavailable.'); if (state.completedGifAutoplay.has(item.id)) { media.onload = () => { try { canvas.width = media.naturalWidth || 1; canvas.height = media.naturalHeight || 1; canvas.getContext('2d').drawImage(media, 0, 0, canvas.width, canvas.height); media.hidden = true; canvas.hidden = false; media.removeAttribute('src'); } catch { } }; media.src = cached.url; } else { preview._gifController = window.SereinGifPlayback.attachTwoPassPlayback({ image: media, canvas, sourceUrl: cached.url, durationMs, onComplete: () => state.completedGifAutoplay.add(item.id) }); preview.classList.add('chat-gif-autoplay'); } } else { media.src = cached.url; if (kind === 'video') { media.muted = true; media.playsInline = true; media.preload = 'metadata'; } } } catch (error) { media.dataset.loading = ''; preview.classList.add('chat-media-unavailable'); preview.setAttribute('aria-label', `${kind === 'gif' ? 'GIF' : kind} preview unavailable. Open the attachment to retry.`); } }
  function createChatAttachmentPreview(item, kind) { if (!['image', 'video'].includes(kind)) return null; const gif = kind === 'image' && isGifAttachment(item.attachment), preview = document.createElement('button'); preview.type = 'button'; preview.className = `chat-media-preview${gif ? ' chat-gif-preview' : ''}${kind === 'video' ? ' chat-video-preview' : ''}`; preview.setAttribute('aria-label', gif ? `GIF ${item.attachment.filename || 'attachment'}. It plays twice automatically; tap to open its details.` : `Open ${kind} ${item.attachment.filename || 'attachment'}`); const media = gif || kind === 'image' ? document.createElement('img') : document.createElement('video'); media.className = 'chat-media-content'; if (gif || kind === 'image') { media.alt = item.attachment.filename || 'Shared image'; media.loading = 'lazy'; media.decoding = 'async'; } else { media.controls = false; media.setAttribute('aria-hidden', 'true'); } preview.append(media); if (gif) { preview.addEventListener('click', () => openAttachmentItem(item)); const canvas = document.createElement('canvas'); canvas.className = 'chat-gif-frame'; canvas.hidden = true; canvas.setAttribute('aria-hidden', 'true'); preview.append(canvas); } else { const play = document.createElement('span'); play.className = 'chat-media-play-hint'; play.textContent = kind === 'video' ? '▶' : 'View'; play.setAttribute('aria-hidden', 'true'); preview.append(play); preview.addEventListener('click', () => openAttachmentItem(item)); } queueChatAttachmentPreview(item, preview, media, gif ? 'gif' : kind); return preview; }
  function paintMessage(item, { scroll = true } = {}) { const row = document.createElement('div'); row.className = `message-row${item.mine ? ' mine' : ''}${state.selectedMessages.has(item.id) ? ' selected' : ''}`; row.dataset.messageId = item.id; row.tabIndex = 0; row.setAttribute('role', 'group'); row.setAttribute('aria-label', `Message from ${item.mine ? 'you' : item.sender} at ${item.time}`); if (!item.mine) row.append(avatar(item.sender, 'sm', 'message-avatar')); const bubble = document.createElement('div'); bubble.className = 'bubble'; if (item.attachment) { const attachment = item.attachment, kind = attachmentKind(attachment), gif = kind === 'image' && isGifAttachment(attachment), mediaPreview = createChatAttachmentPreview(item, kind); if (mediaPreview) { bubble.classList.add('bubble-media'); bubble.append(mediaPreview); } if (!gif) { const card = document.createElement('div'); card.className = 'attachment-card'; card.dataset.kind = kind; const icon = document.createElement('span'); icon.className = 'attachment-icon'; icon.textContent = { image: '▧', video: '▶', audio: '♫', pdf: 'PDF', file: '↧' }[kind]; const info = document.createElement('div'); info.className = 'attachment-label'; const name = document.createElement('b'); name.textContent = attachment.filename || 'Attachment'; info.append(name); const details = document.createElement('small'); details.textContent = `${attachment.contentType || 'file'} · ${formatBytes(attachment.size || 0)}${item.attachmentUnavailable ? ' · file removed or not available' : ''}`; info.append(details); const open = document.createElement('button'); open.type = 'button'; open.className = `attachment-open${item.attachmentUnavailable ? ' attachment-unavailable' : ''}`; open.textContent = item.attachmentUnavailable ? 'Unavailable' : kind === 'file' || kind === 'pdf' ? 'Open file' : 'View'; open.disabled = !!item.attachmentUnavailable; open.addEventListener('click', async () => { open.disabled = true; open.textContent = 'Loading…'; try { const result = await getMessageMedia(item); showAttachmentPreview(result, kind); } catch (error) { if (error.code === 'attachment_missing') { item.attachmentUnavailable = true; details.textContent = `${attachment.contentType || 'file'} · ${formatBytes(attachment.size || 0)} · file removed or not available`; open.textContent = 'Unavailable'; open.classList.add('attachment-unavailable'); open.title = 'This backup keeps the message and attachment details, but the media bytes are not available.'; } else { open.textContent = kind === 'file' || kind === 'pdf' ? 'Open file' : 'View'; toast(`Attachment could not be opened: ${error.message}`); } } finally { open.disabled = !!item.attachmentUnavailable; } }); card.append(icon, info, open); bubble.append(card); } const caption = attachmentCaption(item); if (caption) { const captionNode = document.createElement('div'); captionNode.className = 'attachment-caption'; captionNode.textContent = caption; bubble.append(captionNode); } } else bubble.textContent = item.text; const meta = document.createElement('small'); meta.className = 'bubble-meta'; const stateText = item.mine ? (item.status === 'expired' ? 'Not delivered · expired' : item.status === 'read' ? `Read${item.readCount && item.recipientCount ? ` · ${item.readCount}/${item.recipientCount} devices` : ''}` : item.status === 'delivered' ? `Delivered${item.deliveredCount && item.recipientCount ? ` · ${item.deliveredCount}/${item.recipientCount} devices` : ''}` : item.status === 'accepted' ? 'Sent · accepted by relay' : item.status === 'pending' ? 'Queued · sending securely…' : 'Sending securely…') : 'Received on this device'; meta.textContent = `${item.time} · ${stateText}`; if (item.mine && item.status === 'accepted') meta.title = 'The server accepted the encrypted envelope. Recipient delivery and read status are shown only after the recipient device confirms them.'; bubble.append(meta); if (item.mine && item.status === 'expired') { const retry = document.createElement('button'); retry.type = 'button'; retry.className = 'retry-expired-message'; retry.textContent = item.attachment ? 'Select file to retry' : 'Retry message'; retry.setAttribute('aria-label', item.attachment ? 'Select the original file to retry this expired attachment' : 'Manually retry this expired message'); retry.addEventListener('click', () => { if (item.attachment) { state.retryAttachmentOf = item; $('filePicker').click(); return; } const contact = state.contacts.find(value => value.id === item.conversationId) || state.selected; if (!contact) { toast('Open this conversation again before retrying.'); return; } sendMessage(null, null, contact, null, { text: item.text, retryOf: item.id }); }); bubble.append(retry); } row.append(bubble); el.messageList.append(row); if (scroll) el.messageList.scrollTop = el.messageList.scrollHeight; }
  function rememberMessage(contact, text, mine, sender, id, createdAt, status, attachment = null, extra = {}) { const item = { id, text, mine, sender, status, createdAt, conversationId: contact.id, time: new Date(createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), attachment, ...extra }; state.messages[contact.id] ||= []; const items = state.messages[contact.id]; if (!items.some(existing => existing.id === id)) { items.push(item); items.sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id)); if (state.selected?.id === contact.id) { if (items.at(-1)?.id === id) { appendMessageDaySeparator(createdAt); paintMessage(item); } else renderSelectedConversation(); } } return items.find(existing => existing.id === id) || item; }
  function safeAttachmentName(value) { const name = String(value || 'file').replaceAll('/', '_').replaceAll('\\', '_').replace(/[\u0000-\u001f\u007f]/g, '_').slice(0, 180).trim(); return name || 'file'; }
  function validateAttachmentDescriptor(value, senderDeviceId) { if (!value || typeof value !== 'object' || !/^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i.test(String(value.transfer_id || '')) || typeof value.filename !== 'string' || value.filename.length > 255 || typeof value.content_type !== 'string' || value.content_type.length > 128 || !Number.isSafeInteger(value.size) || value.size < 0 || value.size > MAX_TRANSFER_CIPHERTEXT_BYTES) throw new Error('Encrypted attachment notice is malformed.'); return { transferId: String(value.transfer_id), filename: safeAttachmentName(value.filename), contentType: value.content_type, size: value.size, senderDeviceId }; }
  function formatBytes(value) { if (value < 1024) return `${value} B`; if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`; return `${(value / 1024 / 1024).toFixed(1)} MB`; }
  async function decryptAndCommitRatchetPacket(peer, packet, metadata, contact, serverCreatedAt) { return ratchetTransaction(async () => { if (state.seenIds.has(packet.id)) return { duplicate: true }; const opened = await openLayeredRatchet(peer); let clear = null; try { clear = opened.ratchet.decrypt({ version: 3, iv: packet.iv, ciphertext: packet.ciphertext }, metadata); const content = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clear)); if (content?.version !== 1 || typeof content.text !== 'string' || content.conversation_id !== ratchetConversationId(state.user.id, contact.id) || content.sender_user_id !== contact.id || content.sender_device_id !== packet.from || content.recipient_user_id !== state.user.id || content.recipient_device_id !== state.device.id) throw new Error('Ratchet message routing metadata did not match this conversation.'); if (messageLimits.characterCount(content.text) > messageLimits.maxCharacters()) throw new Error('Decrypted message exceeds the shared message-size limit.'); const attachment = content.attachment == null ? null : validateAttachmentDescriptor(content.attachment, packet.from); const createdAt = serverCreatedAt || new Date().toISOString(), states = await snapshotRows(opened); await commitRatchetMessage(contact.id, packet.id, { text: content.text, sender: contact.name, mine: false, attachment }, 'received', createdAt, states); state.seenIds.add(packet.id); return { content, attachment, createdAt }; } finally { clear?.fill(0); opened.ratchet.close(); } }); }
  async function acknowledgeMessage(id) { await api(`/api/v1/messages/${encodeURIComponent(id)}/ack`, { method: 'POST', body: '{}' }); }
  async function markMessageRead(id) { await api(`/api/v1/messages/${encodeURIComponent(id)}/read`, { method: 'POST', body: '{}' }); }
  function isConversationActivelyViewed(contactId) { return !!contactId && document.visibilityState === 'visible' && document.hasFocus?.() !== false && state.selected?.id === contactId && !$('app').classList.contains('hidden') && !$('conversation').classList.contains('hidden'); }
  function markConversationMessagesRead(contactId) { if (!isConversationActivelyViewed(contactId)) return; const ids = (state.messages[contactId] || []).filter(item => !item.mine && item.status === 'received').slice(-200).map(item => item.id); if (ids.length) api('/api/v1/messages/read', { method: 'POST', body: JSON.stringify({ ids }) }).catch(error => console.info('Read receipts will retry on the next chat visit.', error)); }
  function markSelectedConversationViewed() { const contact = state.selected; if (!contact || contact.deleted || contact.historyOnly || !isConversationActivelyViewed(contact.id)) return; if (contact.unread) { contact.unread = 0; saveContacts(); } markConversationMessagesRead(contact.id); }
  function leaveConversation() { if (activeCallState && callPreviewState?.callId === activeCallState.callId) { toast('This browser has no background-call support yet. End the call before leaving this conversation.'); return; } clearCallPreview(); if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); state.selectedMessages.clear(); updateMessageSelectionBar(); const contact = state.selected; if (contact?.id) state.drafts[contact.id] = el.messageInput.value; state.selected = null; state.conversationKeys.clear(); state.peerKeyState = ''; $('conversation').classList.add('hidden'); $('settings').classList.add('hidden'); $('emptyState').classList.remove('hidden'); el.app.classList.remove('chat-open'); syncFavoriteButton(); renderContacts($('search').value); setConnected(); }
  function updateOutgoingReceiptMeta(item) {
    if (state.selected?.id !== item.conversationId) return;
    const row = [...el.messageList.querySelectorAll('.message-row[data-message-id]')].find(node => node.dataset.messageId === item.id), meta = row?.querySelector('.bubble-meta');
    if (!meta) return;
    const recipientCount = Number(item.recipientCount) || 0, deliveredCount = Number(item.deliveredCount) || 0, readCount = Number(item.readCount) || 0;
    const stateText = item.status === 'expired' ? 'Not delivered · expired' : item.status === 'read' ? `Read${readCount && recipientCount ? ` · ${readCount}/${recipientCount} devices` : ''}` : item.status === 'delivered' ? `Delivered${deliveredCount && recipientCount ? ` · ${deliveredCount}/${recipientCount} devices` : ''}` : item.status === 'accepted' ? 'Sent · accepted by relay' : item.status === 'pending' ? 'Queued · sending securely…' : 'Sending securely…';
    meta.textContent = `${item.time} · ${stateText}`;
    if (item.status === 'accepted') meta.title = 'The server accepted the encrypted envelope. Recipient delivery and read status are shown only after the recipient device confirms them.'; else meta.removeAttribute('title');
  }
  async function refreshOutgoingReceipts(contactId = state.selected?.id) {
    if (!state.user || !contactId || state.receiptRefreshes.has(contactId)) return;
    const sent = (state.messages[contactId] || []).filter(item => item.mine && (['accepted', 'delivered'].includes(item.status) || (item.status === 'read' && (Number(item.readCount) || 0) < (Number(item.recipientCount) || 0)))).slice(-200);
    if (!sent.length) return;
    state.receiptRefreshes.add(contactId);
    try {
      const result = await api('/api/v1/messages/receipts', { method: 'POST', body: JSON.stringify({ ids: sent.map(item => item.id) }) });
      const byId = new Map((Array.isArray(result.items) ? result.items : []).map(row => [row.id, row]));
      for (const item of sent) {
        const row = byId.get(item.id); if (!row) continue;
        const recipientCount = Number(row.recipient_count) || 0, deliveredCount = Number(row.delivered_count) || 0, readCount = Number(row.read_count) || 0, expiredCount = Number(row.expired_count) || 0, status = readCount > 0 ? 'read' : deliveredCount > 0 ? 'delivered' : expiredCount > 0 ? 'expired' : 'accepted';
        if (item.status !== status || item.recipientCount !== recipientCount || item.deliveredCount !== deliveredCount || item.readCount !== readCount || item.expiredCount !== expiredCount) { item.status = status; item.recipientCount = recipientCount; item.deliveredCount = deliveredCount; item.readCount = readCount; item.expiredCount = expiredCount; item.expiredAt = row.expired_at || null; await updateLocalMessageStatus(item.id, status, { recipientCount, deliveredCount, readCount, expiredCount, expiredAt: item.expiredAt }); updateOutgoingReceiptMeta(item); }
      }
    } finally { state.receiptRefreshes.delete(contactId); }
  }
  async function processPacket(packet, serverCreatedAt, liveSocketPacket = false) {
    if (packet.type === 'accepted') { const pending = state.pendingSends.get(packet.id); if (pending) { pending.accepted.add(packet.to); if (pending.accepted.size >= pending.expected) { state.pendingSends.delete(packet.id); await updateLocalMessageStatus(packet.id, 'accepted'); const item = (state.messages[pending.contactId] || []).find(value => value.id === packet.id); if (item) item.status = 'accepted'; } } return true; }
    if (packet.type === 'error') { toast(packet.message || 'Message was rejected.'); return true; }
    if (packet.type !== 'message' || typeof packet.from !== 'string' || typeof packet.id !== 'string') return true;
    if (await isLocalMessageDeleted(packet.id)) { await acknowledgeMessage(packet.id).catch(() => { }); return true; }
    if (state.seenIds.has(packet.id)) { const knownConversation = Object.entries(state.messages).find(([, items]) => (items || []).some(item => item.id === packet.id))?.[0]; await acknowledgeMessage(packet.id); if (knownConversation && isConversationActivelyViewed(knownConversation)) await markMessageRead(packet.id).catch(() => { }); return true; }
    if (state.processingIds.has(packet.id)) return false; state.processingIds.add(packet.id);
    try {
      let contact = state.contacts.find(item => item.devices.some(device => device.id === packet.from));
      if (!contact) { await refreshContacts(); contact = state.contacts.find(item => item.devices.some(device => device.id === packet.from)); }
      if (!contact) { toast('A stored message is waiting for its contact or active device to be restored.'); return false; }
      await deriveCandidateConversationKeys(contact);
      const peer = state.conversationKeys.get(`${contact.id}:${packet.from}`);
      if (!peer?.trusted) { if (state.selected?.id === contact.id) state.peerKeyState = 'Sender device key changed or is not locally pinned.'; toast(`Message from ${contact.name} is held because its device key does not match this device’s pin.`); return false; }
      const metadata = { conversationId: contact.id, messageId: packet.id, senderUserId: contact.id, senderDeviceId: packet.from, recipientUserId: state.user.id, recipientDeviceId: state.device.id };
      const ratchetMetadata = { ...metadata, conversationId: ratchetConversationId(state.user.id, contact.id) };
      let content, attachment, createdAt = serverCreatedAt || new Date().toISOString();
      if (packet.crypto_version === 3) { if (peer.ratchetVersion !== 3 || !window.SereinCore?.wasmActive) throw new Error('Sender requires ratchet v3, but this device has not advertised and loaded that capability.'); const opened = await decryptAndCommitRatchetPacket(peer, packet, ratchetMetadata, contact, createdAt); if (opened.duplicate) { await acknowledgeMessage(packet.id); return true; } content = opened.content; attachment = opened.attachment; createdAt = opened.createdAt; }
      else { const packetVersion = packet.crypto_version || 1; let cleartext, lastError; for (const conversationId of [ratchetConversationId(state.user.id, contact.id), state.user.id, contact.id]) { try { cleartext = await window.SereinDeviceCrypto.decryptMessage(peer.key, peer.layer2Key, { version: packetVersion, algorithm: packetVersion === 2 ? 'SEREIN-LAYER2-AES-256-GCM' : 'AES-256-GCM', iv: packet.iv, ciphertext: packet.ciphertext }, { ...metadata, conversationId }); break; } catch (error) { lastError = error; } } if (cleartext == null) throw lastError || new Error('Encrypted message could not be opened.'); content = JSON.parse(cleartext); if (content?.version !== 1 || typeof content.text !== 'string' || ![ratchetConversationId(state.user.id, contact.id), state.user.id, contact.id].includes(content.conversation_id) || content.sender_user_id !== contact.id || content.sender_device_id !== packet.from || content.recipient_user_id !== state.user.id || content.recipient_device_id !== state.device.id) throw new Error('Encrypted message routing metadata did not match this conversation.'); if (messageLimits.characterCount(content.text) > messageLimits.maxCharacters()) throw new Error('Decrypted message exceeds the shared message-size limit.'); attachment = content.attachment == null ? null : validateAttachmentDescriptor(content.attachment, packet.from); await storeLocalMessage(contact.id, packet.id, { text: content.text, sender: contact.name, mine: false, attachment }, 'received', createdAt); state.seenIds.add(packet.id); }
      if (await isLocalMessageDeleted(packet.id)) { await acknowledgeMessage(packet.id); return true; } rememberMessage(contact, content.text, false, contact.name, packet.id, createdAt, 'received', attachment); if (liveSocketPacket) notifyIncomingMessage(contact); contact.lastPreview = attachment ? `📎 ${attachment.filename}` : content.text.slice(0, 50); if (isConversationActivelyViewed(contact.id)) contact.unread = 0; else { contact.unread++; toast(`New encrypted ${attachment ? 'file' : 'message'} from ${contact.name}`); } saveContacts(); await acknowledgeMessage(packet.id); if (isConversationActivelyViewed(contact.id)) await markMessageRead(packet.id).catch(error => console.info('Read receipt will retry on the next chat visit.', error)); return true;
    } finally { state.processingIds.delete(packet.id); }
  }
  async function handlePacket(event) { try { await processPacket(JSON.parse(event.data), undefined, true); } catch (error) { console.warn('Message processing failed; no delivery ACK was sent', error); toast('Message was not acknowledged because local save or decryption failed. It will retry.'); } }
  async function loadLocalTimeline() { const previous = Object.values(state.messages).flat(); const loaded = await loadAccountLocalMessages(); state.messages = {}; state.seenIds.clear(); for (const item of loaded) { state.seenIds.add(item.id); state.messages[item.conversationId] ||= []; state.messages[item.conversationId].push({ ...item, time: new Date(item.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }); } for (const item of previous) if (item?.id && !state.seenIds.has(item.id)) { state.seenIds.add(item.id); state.messages[item.conversationId] ||= []; state.messages[item.conversationId].push(item); } for (const items of Object.values(state.messages)) items.sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.id.localeCompare(b.id)); }
  async function syncServerHistory() {
    if (state.historySyncPromise) return state.historySyncPromise;
    state.historySyncPromise = (async () => {
      let cursor = await getLocalMeta('historyCursor'); let pages = 0;
      while (pages++ < 1000) {
        const params = new URLSearchParams({ limit: '100' });
        if (cursor?.after_created_at && cursor?.after_id) { params.set('after_created_at', cursor.after_created_at); params.set('after_id', cursor.after_id); }
        const page = await api(`/api/v1/messages?${params}`), items = Array.isArray(page.items) ? page.items : [];
        if (!items.length) break;
        const result = await window.SereinHistorySync.processPage(items, cursor,
          item => processPacket(item.payload, item.created_at),
          next => setLocalMeta('historyCursor', next),
          error => console.warn('A stored message could not be processed; later history items will still be attempted.', error));
        cursor = result.cursor;
        if (result.blocked || !page.has_more) break;
      }
    })();
    try { return await state.historySyncPromise; } finally { state.historySyncPromise = null; }
  }
  async function syncExpiredNotices(contactId = state.selected?.id) {
    if (!state.user || !state.device || !contactId) return; const cursorKey = `expiryCursor:${contactId}`; let cursor = await getLocalMeta(cursorKey) || null;
    for (let pageIndex = 0; pageIndex < 10; pageIndex++) {
      const params = new URLSearchParams({ limit: '100', contact_id: contactId }); if (cursor?.after_created_at && cursor?.after_id) { params.set('after_created_at', cursor.after_created_at); params.set('after_id', cursor.after_id); }
      const page = await api(`/api/v1/messages/expiries?${params}`), items = Array.isArray(page.items) ? page.items : []; if (!items.length) break;
      let blocked = false;
      for (const notice of items) {
        const id = `expired-notice:${notice.id}:${notice.expired_at}`; try {
          if (!state.seenIds.has(id)) { const contact = state.contacts.find(value => value.id === notice.sender_user_id); if (contact) { const createdAt = notice.expired_at || new Date().toISOString(), text = `A message from ${contact.name || notice.display_name || notice.username || 'a contact'} was removed because this device was inactive beyond the delivery window.`; await storeLocalMessage(contact.id, id, { text, mine: false, sender: contact.name || notice.display_name || notice.username || 'Contact', system: true, expiryNotice: true, expiredMessageId: notice.id }, 'received', createdAt); state.seenIds.add(id); rememberMessage(contact, text, false, contact.name || notice.display_name || notice.username || 'Contact', id, createdAt, 'received', null, { system: true, expiryNotice: true }); if (state.selected?.id === contact.id) renderSelectedConversation(); toast(`An undelivered message from ${contact.name || 'a contact'} expired while this device was inactive.`); } else toast(`An undelivered message from ${notice.display_name || notice.username || 'a contact'} expired while this device was inactive.`); }
          cursor = { after_created_at: notice.expired_at, after_id: notice.id }; await setLocalMeta(cursorKey, cursor);
        } catch (error) { blocked = true; console.warn('Could not save expired-message notice; will retry it.', error); break; }
      }
      if (blocked || !page.has_more) break;
    }
  }
  async function resendPendingMessages() {
    if (!state.user || !state.deviceKeyPair) return;
    for (const item of await loadPendingLocalMessages()) {
      const envelopes = Array.isArray(item.envelopes) ? item.envelopes : []; if (!envelopes.length) continue;
      const pending = { expected: envelopes.length, accepted: new Set(), contactId: item.conversationId }; state.pendingSends.set(item.id, pending);
      try { for (const envelope of envelopes) { await api('/api/v1/messages', { method: 'POST', body: JSON.stringify({ id: item.id, to: envelope.to, crypto_version: envelope.crypto_version || 1, iv: envelope.iv, ciphertext: envelope.ciphertext }) }); pending.accepted.add(envelope.to); } }
      catch (error) { console.info('Pending encrypted message will retry later.', error); continue; }
      if (pending.accepted.size === pending.expected) { await updateLocalMessageStatus(item.id, 'accepted'); state.pendingSends.delete(item.id); const message = (state.messages[item.conversationId] || []).find(value => value.id === item.id); if (message) message.status = 'accepted'; }
    }
  }
  async function connectMessaging() {
    if (!state.user) return; state.relay = configuredApiBase();
    try { const socket = await openSocket(state.relay); state.reconnectAttempt = 0; attachSocket(socket); await syncServerHistory(); await syncExpiredNotices(); await resendPendingMessages(); }
    catch (error) { console.info('Realtime message socket unavailable; durable HTTP delivery and polling remain active.', error); scheduleReconnect(); }
  }
  function attachSocket(socket) { state.socket = socket; socket.onmessage = handlePacket; socket.onclose = () => { if (state.socket === socket) state.socket = null; setConnected(); if (!state.signingOut) { toast('Connection lost. Reconnecting…'); scheduleReconnect(); } }; clearInterval(state.heartbeatTimer); state.heartbeatTimer = setInterval(() => { if (state.socket?.readyState === WebSocket.OPEN) state.socket.send(JSON.stringify({ type: 'heartbeat' })); }, 25000); setConnected(); }
  function scheduleReconnect() { if (state.reconnectTimer || state.signingOut || !state.user || !state.relay) return; const delay = Math.min(30000, 1000 * (2 ** Math.min(state.reconnectAttempt++, 5))); state.reconnectTimer = setTimeout(async () => { state.reconnectTimer = 0; try { const socket = await openSocket(state.relay); state.reconnectAttempt = 0; attachSocket(socket); await refreshContacts(); await refreshContactRequests(); await refreshBlocks(); await refreshDevices(); await syncMessageDeletions(); await loadLocalTimeline(); await syncServerHistory(); await syncExpiredNotices(); await resendPendingMessages(); toast('Reconnected and synced stored messages.'); } catch (error) { console.warn('Reconnect attempt failed', error); scheduleReconnect(); } }, delay); }
  function registrationPasswordRequirements(password) {
    const shared = window.SereinCore?.registrationPasswordRequirements(password);
    return shared || { length: [...password].length >= 8, upper: /[A-Z]/.test(password), lower: /[a-z]/.test(password), digit: /[0-9]/.test(password), bytes: enc.encode(password).length <= 1024 };
  }
  function updateAuthValidation() {
    const reg = state.authMode === 'register', password = $('accountPassword').value, confirm = $('confirmPassword').value;
    const { length: lengthOk, upper: upperOk, lower: lowerOk, digit: digitOk, bytes: bytesOk } = registrationPasswordRequirements(password);
    $('passwordRequirements').classList.toggle('visible', reg);
    for (const [rule, ok] of Object.entries({ length: lengthOk, upper: upperOk, lower: lowerOk, digit: digitOk, bytes: bytesOk })) $('passwordRequirements').querySelector(`[data-password-rule="${rule}"]`).classList.toggle('satisfied', ok);
    const feedback = $('confirmPasswordFeedback'); feedback.classList.remove('match', 'mismatch');
    if (reg && confirm) { const matches = password === confirm; feedback.textContent = matches ? 'Passwords match' : 'Passwords do not match'; feedback.classList.add(matches ? 'match' : 'mismatch'); }
    else feedback.textContent = '';
    $('accountPassword').autocomplete = reg ? 'new-password' : 'current-password';
    const identity = clean($('loginIdentity').value, 120), username = $('regHandle').value.trim(), name = $('regName').value.trim(), email = $('regEmail');
    const signinFeedback = $('signinFeedback'); signinFeedback.textContent = reg ? '' : (!identity || !password ? 'Enter both your email or username and password.' : 'Ready to sign in. Credentials are checked when you submit.');
    const usernameOk = /^[a-z0-9_.-]{3,32}$/.test(username.toLowerCase());
    const regValid = !!name && usernameOk && !!email.value.trim() && email.validity.valid && lengthOk && upperOk && lowerOk && digitOk && bytesOk && !!confirm && confirm === password;
    $('authSubmit').disabled = !!$('authSubmit').dataset.busy || !(reg ? regValid : (!!identity && password.length > 0));
    $('accountPassword').setAttribute('aria-invalid', String(reg && password.length > 0 && (!lengthOk || !upperOk || !lowerOk || !digitOk || !bytesOk)));
    $('confirmPassword').setAttribute('aria-invalid', String(reg && confirm.length > 0 && confirm !== password));
  }
  function resetPasswordFieldsAndToggles() {
    $('accountPassword').value = '';
    $('confirmPassword').value = '';
    document.querySelectorAll('[data-toggle-password]').forEach(button => {
      const input = $(button.dataset.togglePassword);
      if (input) input.type = 'password';
      button.setAttribute('aria-pressed', 'false');
      button.setAttribute('aria-label', `Show ${button.dataset.togglePassword === 'confirmPassword' ? 'confirmation password' : 'password'}`);
    });
  }
  function authMode(mode) { const changed = state.authMode !== mode; state.authMode = mode; const reg = mode === 'register'; if (changed) resetPasswordFieldsAndToggles(); $('signinTab').classList.toggle('active', !reg); $('registerTab').classList.toggle('active', reg); $('registerFields').classList.toggle('hidden', !reg); $('signinFields').classList.toggle('hidden', reg); $('confirmPasswordWrap').classList.toggle('hidden', !reg); $('authTitle').textContent = reg ? 'Create your account' : 'Sign in'; $('authSubtitle').textContent = reg ? 'A profile for the people you choose.' : 'Continue to your conversations.'; $('authSubmit').innerHTML = reg ? 'Create account <span>→</span>' : 'Sign in <span>→</span>'; updateAuthValidation(); }
  function maskedEmail(email) {
    const [local, domain = ''] = (email || '').split('@');
    if (!local || !domain) return 'your email address';
    return `${local.slice(0, 1)}${'•'.repeat(Math.min(4, Math.max(2, local.length - 1)))}@${domain}`;
  }
  function verificationCode() { return [...document.querySelectorAll('.otp-digit')].map(input => input.value).join(''); }
  function verificationMessage(text = '', kind = '') {
    const node = $('verificationMessage'); node.textContent = text; node.classList.remove('error', 'success'); if (kind) node.classList.add(kind);
  }
  function updateVerificationButton() {
    const button = $('verifySubmit'), code = verificationCode(), busy = state.verificationBusy;
    button.disabled = busy || code.length !== 6; button.classList.toggle('loading', busy); button.setAttribute('aria-busy', String(busy));
    $('verifySpinner').classList.toggle('hidden', !busy);
    $('verifySubmitLabel').textContent = busy ? 'Verifying…' : code.length === 6 ? (state.verificationPurpose === 'login' ? 'Finish sign-in' : 'Verify email') : 'Enter the six-digit code';
  }
  function showVerification(email, message = '', kind = 'success', purpose = 'email') {
    const nextEmail = clean(email, 120).toLowerCase();
    if (nextEmail !== state.verificationEmail) { clearInterval(state.resendTimer); state.resendTimer = 0; state.resendUntil = 0; const resend = $('resendCode'); if (resend) { resend.disabled = false; resend.textContent = 'Resend code'; } }
    state.verificationEmail = nextEmail; state.verificationPurpose = purpose === 'login' ? 'login' : 'email'; state.verificationBusy = false;
    $('authTitle').textContent = state.verificationPurpose === 'login' ? 'Two-step sign-in' : 'Verify your email'; $('authSubtitle').textContent = state.verificationPurpose === 'login' ? 'Enter the emailed code to finish signing in.' : 'Enter the six-digit code sent to your inbox.'; $('verificationPanel').querySelector('h3').textContent = state.verificationPurpose === 'login' ? 'Confirm this sign-in' : 'Verify your email';
    $('authForm').classList.add('hidden'); $('authTabs').classList.add('hidden'); $('authNotice').classList.add('hidden');
    $('verificationPanel').classList.remove('hidden'); $('verificationAddress').textContent = maskedEmail(state.verificationEmail);
    document.querySelectorAll('.otp-digit').forEach(input => { input.value = ''; input.removeAttribute('aria-invalid'); });
    verificationMessage(message, message ? kind : ''); updateVerificationButton();
    document.querySelector('.otp-digit')?.focus();
  }
  function handleOtpKeydown(event) {
    const inputs = [...document.querySelectorAll('.otp-digit')], index = inputs.indexOf(event.currentTarget);
    if ((event.key === 'Backspace' && !event.currentTarget.value && index > 0) || event.key === 'ArrowLeft' && index > 0) { event.preventDefault(); inputs[index - 1].focus(); }
    else if (event.key === 'ArrowRight' && index < inputs.length - 1) { event.preventDefault(); inputs[index + 1].focus(); }
  }
  function handleOtpInput(event) {
    const inputs = [...document.querySelectorAll('.otp-digit')], input = event.currentTarget, index = inputs.indexOf(input);
    const digits = input.value.replace(/[^0-9]/g, '').slice(0, 6);
    if (digits.length > 1) { inputs.forEach((field, i) => { field.value = digits[i] || ''; }); inputs[Math.min(digits.length, 5)]?.focus(); }
    else { input.value = digits.slice(0, 1); if (digits && index < inputs.length - 1) inputs[index + 1].focus(); }
    if (digits) verificationMessage(''); updateVerificationButton();
    if (verificationCode().length === 6) verifyOtp();
  }
  async function verifyOtp() {
    if (state.verificationBusy || $('verificationPanel').classList.contains('hidden')) return;
    const email = state.verificationEmail, code = verificationCode();
    if (!email) { verificationMessage('The account email is missing. Return to sign-in and try again.', 'error'); return; }
    if (code.length !== 6) return;
    state.verificationBusy = true; updateVerificationButton(); verificationMessage('Checking your code securely…');
    try {
      const loginVerification = state.verificationPurpose === 'login'; const endpoint = loginVerification ? '/api/v1/auth/verify-login' : '/api/v1/auth/verify-email'; const payload = loginVerification ? { identity: clean($('loginIdentity').value, 120), password: $('accountPassword').value, code, device_name: 'Serein Web', device_platform: 'web', device_id: persistentDeviceId() } : { email, code, device_name: 'Serein Web', device_platform: 'web', device_id: persistentDeviceId() }; const result = await api(endpoint, { method: 'POST', body: JSON.stringify(payload) });
      await acceptAccount(result);
    } catch (error) { verificationMessage(error.message, 'error'); document.querySelector('.otp-digit')?.focus(); }
    finally { state.verificationBusy = false; if (!$('verificationPanel').classList.contains('hidden')) updateVerificationButton(); }
  }
  function backToAuth() { state.authMode = 'signin'; state.verificationEmail = ''; state.verificationPurpose = 'email'; state.verificationBusy = false; $('accountPassword').value = ''; $('verificationPanel').classList.add('hidden'); $('authForm').classList.remove('hidden'); $('authTabs').classList.remove('hidden'); $('authNotice').classList.remove('hidden'); authMode(state.authMode); $('loginIdentity').focus(); }
  async function showAccountApp() {
    clearInterval(state.resendTimer); state.resendTimer = 0; state.resendUntil = 0;
    state.verificationEmail = ''; state.verificationPurpose = 'email'; state.relay = ''; state.selected = null;
    $('authForm').classList.add('hidden'); $('authTabs').classList.add('hidden'); $('authNotice').classList.add('hidden'); $('verificationPanel').classList.add('hidden');
    el.login.classList.add('hidden'); el.app.classList.remove('hidden'); el.app.classList.remove('chat-open');
    $('emptyState').classList.remove('hidden'); $('conversation').classList.add('hidden'); $('settings').classList.add('hidden');
    $('meName').textContent = state.name; $('avatar').setAttribute('label', state.name); $('avatar').setAttribute('tone', colorFor(state.name));
    $('settingsAvatar').setAttribute('label', state.name); $('settingsAvatar').setAttribute('tone', colorFor(state.name)); $('settingsName').textContent = state.name;
    $('settingsHandle').textContent = `@${state.user.username}`; $('settingDevice').textContent = state.device.name;
    $('settingUsername').textContent = `@${state.user.username}`; $('settingVerification').textContent = state.user.email_verified ? 'Verified' : 'Not verified';
    $('connectionCurrentOrigin').textContent = configuredApiBase(); $('connectionCurrentStatus').textContent = connectionStatusSummary(); $('settingRelay').textContent = state.socket?.readyState === WebSocket.OPEN ? 'Connected · secure WebSocket' : 'Disconnected · reconnecting'; setConnected();
    await syncMessageDeletions().catch(error => console.warn('Message deletion sync will retry', error)); const results = await Promise.allSettled([refreshContacts(), refreshContactRequests(), refreshBlocks(), refreshDevices(), loadLocalTimeline()]);
    const failed = results.find(result => result.status === 'rejected'); if (failed) toast(`Account loaded; some details could not be refreshed: ${failed.reason?.message || 'service unavailable'}`); connectMessaging().catch(error => console.warn('Message service connection failed', error)); clearInterval(state.deletionSyncTimer); state.deletionSyncTimer = setInterval(() => { if (document.visibilityState === 'visible') syncMessageDeletions().catch(error => console.warn('Deletion sync will retry', error)); }, 60000); clearInterval(state.contactRefreshTimer); state.contactRefreshTimer = setInterval(() => { if (document.visibilityState === 'visible' && state.user) refreshContacts().catch(() => { }); }, 15000); setTimeout(showWhatsNewIfNeeded, 250);
    // Foreground invites arrive only on an authenticated call session. Opening it never prompts for media.
    if (window.SereinWebCallTransport?.availability?.().ready) void ensureCallSession().catch(() => { });
  }
  async function acceptAccount(result) {
    sessionCurtain.show('Preparing Serein', 'Setting up this device and loading your secure workspace…'); state.signingOut = false; const account = result.account; if (!account?.user || !account?.device) throw new Error('Account service returned an incomplete session.'); $('accountPassword').value = '';
    state.user = account.user; state.device = account.device; rememberSavedSession(); try { localStorage.setItem('serein.stable-device-id.v1', account.device.id); } catch { } state.name = account.user.display_name; state.identity = account.user.username;
    try { await initializeLocalStore(); } catch (storageError) { state.localKey = null; toast(`Local encrypted storage unavailable: ${storageError.message}`); }
    try { await ensureDeviceKeyEnrollment(); } catch (keyError) { state.deviceKeyPair = null; state.deviceKeyFingerprint = ''; toast(`Device key setup is incomplete; encrypted sending is unavailable: ${keyError.message}`); }
    await loadAccountSettings(); await loadArchivedContacts(); await showAccountApp(); sessionCurtain.hide(); toast('Account ready. Serein checks and locally pins each first-seen recipient device key.');
  }
  async function handleAuthSubmit(event) {
    event.preventDefault(); const password = $('accountPassword').value; const button = $('authSubmit'); button.dataset.busy = 'true'; button.disabled = true; button.textContent = 'Please wait…'; let registrationEmail = '';
    try {
      let result; if (state.authMode === 'register') {
        const name = clean($('regName').value, 48), username = clean($('regHandle').value, 32).toLowerCase(), email = clean($('regEmail').value, 120).toLowerCase(), confirm = $('confirmPassword').value; registrationEmail = email;
        if (!name || !username || !email) { toast('Complete your name, username, and email.'); return; } await window.SereinCore?.ready; const passwordRules = registrationPasswordRequirements(password); if (!passwordRules.length) { toast('Use at least 8 characters for your password.'); return; } if (!passwordRules.bytes) { toast('Password must be no more than 1024 UTF-8 bytes.'); return; } if (!passwordRules.upper || !passwordRules.lower || !passwordRules.digit) { toast('Add at least one uppercase letter, one lowercase letter, and one number.'); return; } if (window.SereinCore && !window.SereinCore.validUsername(username)) { toast('Use 3–32 lowercase letters, numbers, dots, dashes, or underscores for the username.'); return; } if (password !== confirm) { toast('Passwords do not match.'); return; }
        result = await api('/api/v1/auth/register', { method: 'POST', body: JSON.stringify({ username, email, display_name: name, password }) });
        showVerification(result.verification?.email || email, result.message || 'A verification code was sent to your inbox.'); return;
      }
      const identity = clean($('loginIdentity').value, 120); if (!identity) { toast('Enter your email or username.'); return; } result = await api('/api/v1/auth/login', { method: 'POST', body: JSON.stringify({ identity, password }) }); await acceptAccount(result);
    } catch (error) { if (error.verification?.required) { showVerification(error.verification.email || registrationEmail, error.message, 'error', error.verification.purpose || 'email'); } else if (error.status === 403) { const identity = clean($('loginIdentity').value, 120); showVerification(identity.includes('@') ? identity : '', error.message, 'error'); } else toast(error.message); } finally { button.dataset.busy = ''; button.innerHTML = state.authMode === 'register' ? 'Create account <span>→</span>' : 'Sign in <span>→</span>'; updateAuthValidation(); }
  }
  async function handleVerificationSubmit(event) { event.preventDefault(); await verifyOtp(); }
  function startResendCooldown(seconds) {
    clearInterval(state.resendTimer); state.resendUntil = Date.now() + Math.max(1, seconds) * 1000;
    const button = $('resendCode');
    const tick = () => { const remaining = Math.max(0, Math.ceil((state.resendUntil - Date.now()) / 1000)); if (remaining === 0) { clearInterval(state.resendTimer); state.resendTimer = 0; button.disabled = false; button.textContent = 'Resend code'; return; } button.disabled = true; button.textContent = `Resend in ${String(Math.floor(remaining / 60)).padStart(2, '0')}:${String(remaining % 60).padStart(2, '0')}`; };
    tick(); state.resendTimer = setInterval(tick, 250);
  }
  async function handleResendCode() {
    if (!state.verificationEmail) { verificationMessage('The account email is missing. Return to sign-in and try again.', 'error'); return; }
    const button = $('resendCode'); button.disabled = true; button.textContent = 'Sending…'; verificationMessage('Requesting a new code…');
    try { const result = await api('/api/v1/auth/resend-verification', { method: 'POST', body: JSON.stringify({ identity: state.verificationEmail }) }); verificationMessage(result.message || 'If this account needs verification, a code will be sent.', 'success'); startResendCooldown(Number(result.retry_after_seconds) || 60); }
    catch (error) { verificationMessage(error.message, 'error'); if (error.retryAfterSeconds > 0) startResendCooldown(error.retryAfterSeconds); }
    finally { if (Date.now() >= state.resendUntil) { button.disabled = false; button.textContent = 'Resend code'; } }
  }
  function updateComposerCounter({ normalize = true } = {}) {
    const input = el.messageInput, limit = messageLimits.maxCharacters();
    if (normalize) { const bounded = messageLimits.truncate(input.value, limit); if (bounded !== input.value) { const cursor = input.selectionStart ?? bounded.length; input.value = bounded; try { input.setSelectionRange(Math.min(cursor, bounded.length), Math.min(cursor, bounded.length)); } catch { } } }
    const status = messageLimits.counter(input.value), counter = $('charCount'); counter.textContent = status.text; counter.hidden = !status.visible; counter.classList.toggle('warning', status.warning); counter.classList.toggle('critical', status.critical); counter.setAttribute('aria-label', status.visible ? `${status.remaining} characters remaining of ${limit}` : `${status.count} of ${limit} characters`);
  }
  function handleComposerInput(event) {
    updateComposerCounter({ normalize: !event.isComposing }); el.messageInput.style.height = 'auto'; el.messageInput.style.height = `${Math.min(el.messageInput.scrollHeight, 130)}px`; setConnected();
  }
  function setEmojiPickerOpen(open) { const picker = $('emojiPicker'), button = $('emojiToggle'); clearTimeout(pickerCloseTimer); button.setAttribute('aria-expanded', String(open)); if (open) { picker.classList.remove('is-closing'); picker.hidden = false; if ($('gifTab')?.getAttribute('aria-selected') === 'true') window.SereinGifPicker?.open(); requestAnimationFrame(() => el.messageInput.focus({ preventScroll: true })); return; } window.SereinGifPicker?.close(); if (picker.hidden) return; const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches || document.documentElement.classList.contains('reduce-motion'); if (reduced) { picker.hidden = true; picker.classList.remove('is-closing'); return; } picker.classList.add('is-closing'); pickerCloseTimer = setTimeout(() => { picker.hidden = true; picker.classList.remove('is-closing'); }, 140); }
  function setPickerTab(tab) { const gifs = tab === 'gif'; $('emojiTab').setAttribute('aria-selected', String(!gifs)); $('gifTab').setAttribute('aria-selected', String(gifs)); $('emojiTab').tabIndex = gifs ? -1 : 0; $('gifTab').tabIndex = gifs ? 0 : -1; $('emojiPanel').hidden = gifs; $('gifPanel').hidden = !gifs; if (gifs) window.SereinGifPicker?.open(); requestAnimationFrame(() => el.messageInput.focus({ preventScroll: true })); }
  function insertComposerEmoji(emoji) { if (!state.selected) { toast('Open a conversation before composing a message.'); return; } if (state.selected.deleted || state.selected.historyOnly || el.messageInput.disabled) { toast('This conversation is read-only.'); return; } const input = el.messageInput, start = input.selectionStart ?? input.value.length, end = input.selectionEnd ?? start; input.setRangeText(emoji, start, end, 'end'); input.dispatchEvent(new Event('input', { bubbles: true })); input.focus({ preventScroll: true }); }
  function deletePreviousComposerCharacter() { const input = el.messageInput; if (input.disabled) return; const start = input.selectionStart ?? input.value.length, end = input.selectionEnd ?? start; if (start !== end) { input.setRangeText('', start, end, 'end'); } else if (start > 0) { let from = start - (input.value.codePointAt(start - 1) > 0xffff ? 2 : 1); try { if (typeof Intl.Segmenter === 'function') { const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' }); for (const part of segmenter.segment(input.value.slice(0, start))) from = part.index; } } catch { } input.setRangeText('', from, start, 'end'); } input.dispatchEvent(new Event('input', { bubbles: true })); input.focus({ preventScroll: true }); }
  function renderEmojiChoices() { const grid = $('emojiGrid'), query = $('emojiSearch').value.trim().toLowerCase(), empty = $('emojiEmpty'); grid.replaceChildren(); const all = EMOJI_GROUPS.flatMap(group => group.items.map(([emoji, name]) => ({ emoji, name, category: group.label }))); const rows = all.filter(item => (emojiCategory === 'All' || item.category === emojiCategory) && (!query || item.name.includes(query) || item.emoji.includes(query))); for (const item of rows) { const button = document.createElement('button'); button.type = 'button'; button.className = 'emoji-choice'; button.textContent = item.emoji; button.title = item.name; button.setAttribute('aria-label', `Insert ${item.name}`); button.addEventListener('click', () => insertComposerEmoji(item.emoji)); grid.append(button); } empty.hidden = rows.length > 0; }
  function renderEmojiCategories() { const container = $('emojiCategories'); container.replaceChildren(); for (const label of ['All', ...EMOJI_GROUPS.map(group => group.label)]) { const button = document.createElement('button'); button.type = 'button'; button.className = 'picker-chip emoji-category'; button.textContent = label; button.setAttribute('aria-pressed', String(emojiCategory === label)); button.addEventListener('click', () => { emojiCategory = label; renderEmojiCategories(); renderEmojiChoices(); requestAnimationFrame(() => el.messageInput.focus({ preventScroll: true })); }); container.append(button); } }
  function populateEmojiPicker() { renderEmojiCategories(); renderEmojiChoices(); $('emojiSearch').addEventListener('input', renderEmojiChoices); }
  function isImageFile(file) { return !!file && (String(file.type || '').toLowerCase().startsWith('image/') || /\.(gif|png|jpe?g|webp|avif|bmp)$/i.test(file.name || '')); }
  function sendComposerFile(file) { return stageComposerAttachment(file); }
  async function stageComposerAttachment(file) {
    if (!file) return false;
    if (!state.selected) { toast('Open a conversation before attaching a file.'); return false; }
    if (state.selected.deleted || state.selected.historyOnly) { toast('This archived conversation is read-only.'); return false; }
    if (!state.deviceKeyPair || !state.localKey) { toast('This device is not ready for encrypted file transfers.'); return false; }
    if (state.uploadingAttachment) return false;
    if (state.pendingAttachment && !await askConfirmation({ title: 'Replace selected file?', message: 'The current attachment will be discarded from this draft. Continue with the new file?', confirmLabel: 'Replace file', danger: true })) return false;
    clearComposerAttachment(); state.pendingAttachment = file; state.attachmentContactId = state.selected.id;
    state.composerAttachmentUrl = URL.createObjectURL(file);
    const panel = $('attachmentDraft'), preview = $('attachmentDraftPreview'), type = String(file.type || '').toLowerCase();
    $('attachmentDraftName').textContent = safeAttachmentName(file.name || 'attachment'); $('attachmentDraftDetails').textContent = `${type || 'File'} · ${formatBytes(file.size)}`;
    preview.replaceChildren();
    if (type.startsWith('image/') || isImageFile(file)) { const image = document.createElement('img'); image.src = state.composerAttachmentUrl; image.alt = `Preview of ${safeAttachmentName(file.name || 'image')}`; image.className = 'attachment-draft-media'; preview.append(image); }
    else if (type.startsWith('video/')) { const video = document.createElement('video'); video.src = state.composerAttachmentUrl; video.controls = true; video.playsInline = true; video.className = 'attachment-draft-media'; preview.append(video); }
    else if (type.startsWith('audio/')) { const audio = document.createElement('audio'); audio.src = state.composerAttachmentUrl; audio.controls = true; audio.className = 'attachment-draft-audio'; preview.append(audio); }
    else { const placeholder = document.createElement('div'); placeholder.className = 'attachment-draft-placeholder'; placeholder.innerHTML = '<svg viewBox="0 0 64 76" aria-hidden="true"><path d="M12 3h27l14 14v54H12z"/><path d="M39 3v15h14M20 31h25M20 39h25M20 47h25M20 55h17"/></svg><span>Preview unavailable · file will still be encrypted before upload.</span>'; preview.append(placeholder); }
    $('attachmentDraftProgress').textContent = 'File stays on this device until you press send.'; panel.hidden = false; panel.classList.remove('hidden'); el.messageList.hidden = true; el.messageList.classList.add('hidden'); $('emojiPicker').hidden = true; setEmojiPickerOpen(false); el.messageInput.placeholder = 'Add a caption…'; setConnected(); return true;
  }
  function clearComposerAttachment({ clearCaption = true } = {}) {
    if (state.composerAttachmentUrl) { URL.revokeObjectURL(state.composerAttachmentUrl); state.composerAttachmentUrl = ''; }
    state.pendingAttachment = null; state.attachmentContactId = ''; const panel = $('attachmentDraft'); if (panel) { panel.hidden = true; panel.classList.add('hidden'); $('attachmentDraftPreview')?.replaceChildren(); }
    if (el.messageList) { el.messageList.hidden = false; el.messageList.classList.remove('hidden'); }
    if (clearCaption && el.messageInput) { el.messageInput.value = ''; if (state.selected) state.drafts[state.selected.id] = ''; updateComposerCounter(); }
    if (el.messageInput) el.messageInput.placeholder = state.selected?.deleted || state.selected?.historyOnly ? 'This conversation is read-only' : 'Write a message…';
    if (state.selected) setConnected();
  }
  async function discardComposerAttachment() { if (!state.pendingAttachment || state.uploadingAttachment) return; if (!await askConfirmation({ title: 'Discard this attachment?', message: `Remove “${safeAttachmentName(state.pendingAttachment.name || 'attachment')}” from this draft?`, confirmLabel: 'Discard file', danger: true })) return; clearComposerAttachment(); }
  function attachmentUploadError(error) { if (error?.message === 'transfer quota usage unavailable') return 'The server could not read encrypted-transfer quota data, so no transfer was created. This error does not change device-key pins. Check the backend log for “encrypted transfer quota usage query failed” and verify the encrypted-transfer schema is initialized.'; if (error?.message === 'transfer quota lock unavailable') return 'The server could not safely lock encrypted-transfer quota, so no transfer was created. Check the backend log before retrying.'; return error?.message || 'The encrypted file could not be sent.'; }
  function handleComposerPaste(event) { const files = [...(event.clipboardData?.files || [])]; if (!files.length) { for (const item of [...(event.clipboardData?.items || [])]) { if (item.kind === 'file') { const file = item.getAsFile(); if (file) { files.push(file); break; } } } } if (!files.length) return; event.preventDefault(); if (files.length > 1) toast('Only one attachment can be staged at a time; the first pasted file was selected.'); sendComposerFile(files[0]); }
  function handleComposerDrop(event) { const files = [...(event.dataTransfer?.files || [])]; if (!files.length) return; event.preventDefault(); $('conversation').classList.remove('drop-target'); if (files.length > 1) toast('Only one attachment can be staged at a time; the first dropped file was selected.'); sendComposerFile(files[0]); }
  function profileMediaKind(item) { const type = String(item.attachment?.contentType || '').toLowerCase(), name = String(item.attachment?.filename || '').toLowerCase(); if (type === 'image/gif' || name.endsWith('.gif')) return 'gif'; if (type.startsWith('image/')) return 'image'; if (type.startsWith('video/')) return 'video'; if (type.startsWith('audio/')) return 'audio'; return 'document'; }
  function profileAttachments(contactId = state.selected?.id) { return (state.messages[contactId] || []).filter(item => item.attachment).slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt) || String(b.id).localeCompare(String(a.id))); }
  function clearProfileThumbnails() { profileThumbnailEpoch++; profileThumbnailObserver?.disconnect(); profileThumbnailObserver = null; profileThumbnailItems = new WeakMap(); for (const url of profileThumbnailCache.values()) URL.revokeObjectURL(url); profileThumbnailCache.clear(); profileThumbnailPending.clear(); }
  function isContactProfileOpen() { return $('contactProfilePanel')?.classList.contains('is-open') === true; }
  function openContactProfilePanel({ focus = true } = {}) { const panel = $('contactProfilePanel'); if (!panel) return; if (!isContactProfileOpen()) profileReturnFocus = document.activeElement; panel.inert = false; panel.setAttribute('aria-hidden', 'false'); panel.classList.add('is-open'); el.app.classList.add('profile-open'); $('chatInfo')?.setAttribute('aria-expanded', 'true'); if (matchMedia('(max-width:680px)').matches) document.body.classList.add('profile-page-open'); if (focus) requestAnimationFrame(() => $('profileBack')?.focus({ preventScroll: true })); }

  function closeContactProfilePanel({ restoreFocus = true, clear = true } = {}) { const panel = $('contactProfilePanel'); if (!panel || !isContactProfileOpen()) return; if (panel.classList.contains('media-library-open')) closeMediaLibrary({ restoreFocus: false }); panel.classList.remove('is-open'); panel.inert = true; panel.setAttribute('aria-hidden', 'true'); el.app.classList.remove('profile-open'); $('chatInfo')?.setAttribute('aria-expanded', 'false'); document.body.classList.remove('profile-page-open'); if (clear) clearProfileThumbnails(); const target = profileReturnFocus; profileReturnFocus = null; if (restoreFocus && target?.isConnected) requestAnimationFrame(() => target.focus({ preventScroll: true })); }

  async function loadProfileThumbnail(item, image) { if (profileThumbnailCache.has(item.id)) { image.src = profileThumbnailCache.get(item.id); return; } if (profileThumbnailPending.has(item.id)) return; profileThumbnailPending.add(item.id); const epoch = profileThumbnailEpoch; try { const opened = await openEncryptedAttachment(item), url = URL.createObjectURL(opened.blob); if (epoch !== profileThumbnailEpoch || !isContactProfileOpen()) { URL.revokeObjectURL(url); return; } profileThumbnailCache.set(item.id, url); if (image.isConnected) image.src = url; } catch { if (epoch === profileThumbnailEpoch) image.classList.add('profile-thumbnail-unavailable'); } finally { if (epoch === profileThumbnailEpoch) profileThumbnailPending.delete(item.id); } }
  function queueProfileThumbnail(item, image) { if (profileThumbnailCache.has(item.id)) { image.src = profileThumbnailCache.get(item.id); return; } if (!('IntersectionObserver' in window)) { loadProfileThumbnail(item, image); return; } if (!profileThumbnailObserver) profileThumbnailObserver = new IntersectionObserver(entries => { for (const entry of entries) if (entry.isIntersecting) { const image = entry.target, item = profileThumbnailItems.get(image); profileThumbnailObserver.unobserve(image); if (item) loadProfileThumbnail(item, image); } }, { rootMargin: '120px' }); profileThumbnailItems.set(image, item); profileThumbnailObserver.observe(image); }

  function openAttachmentItem(item) { return getMessageMedia(item).then(opened => showAttachmentPreview(opened, attachmentKind(item.attachment))).catch(error => { if (error.code === 'attachment_missing') item.attachmentUnavailable = true; toast(`Attachment could not be opened: ${error.message}`); }); }

  function profileMediaGlyph(kind) { const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path'), paths = { image: 'M3.5 5.5h17v13h-17zM4 16l5-5 4 4 3-3 4 5M8 9h.01', video: 'M4.5 6.5h10a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-10a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2ZM16.5 10l5-3v10l-5-3', audio: 'M4 10v4M8 7v10M12 4v16M16 8v8M20 10v4', document: 'M6 3.5h8l4 4v13h-12zM14 3.5v5h4M9 12h6M9 15h6' }; svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('focusable', 'false'); svg.classList.add('profile-media-glyph'); path.setAttribute('d', paths[kind] || paths.document); svg.append(path); return svg; }
  function createMediaPreview(item, kind) { const preview = document.createElement('span'); preview.className = 'profile-media-preview'; const fallback = document.createElement('span'); fallback.className = 'profile-media-fallback'; fallback.append(profileMediaGlyph(kind === 'gif' ? 'image' : kind)); preview.append(fallback); if (kind === 'image' || kind === 'gif') { const image = document.createElement('img'); image.alt = ''; image.loading = 'lazy'; image.addEventListener('load', () => fallback.classList.add('hidden'), { once: true }); const cached = profileThumbnailCache.get(item.id); if (cached) image.src = cached; preview.append(image); if (!cached) queueProfileThumbnail(item, image); } if (kind === 'video') { const play = document.createElement('span'); play.className = 'profile-media-play'; play.setAttribute('aria-hidden', 'true'); play.textContent = '▶'; preview.append(play); } return preview; }
  function createProfileMediaTile(item) { const kind = profileMediaKind(item), name = item.attachment.filename || 'Attachment', button = document.createElement('button'); button.type = 'button'; button.className = 'profile-media-item profile-latest-item'; button.setAttribute('aria-label', `Open ${kind} ${name}`); button.append(createMediaPreview(item, kind)); const title = document.createElement('span'); title.className = 'profile-media-title'; title.textContent = name; const detail = document.createElement('small'); detail.className = 'profile-media-detail'; detail.textContent = `${kind === 'document' ? 'File' : kind.toUpperCase()} · ${formatBytes(item.attachment.size || 0)}`; button.append(title, detail); button.addEventListener('click', () => openAttachmentItem(item)); return button; }
  function createViewAllMediaTile(count) { const button = document.createElement('button'); button.type = 'button'; button.className = 'profile-media-item profile-latest-item profile-view-all-tile'; button.setAttribute('aria-label', `View all ${count} shared files`); const preview = document.createElement('span'); preview.className = 'profile-media-preview profile-view-all-preview'; const arrow = document.createElement('span'); arrow.className = 'profile-view-all-arrow'; arrow.setAttribute('aria-hidden', 'true'); arrow.textContent = '→'; preview.append(arrow); button.append(preview); const title = document.createElement('span'); title.className = 'profile-media-title'; title.textContent = 'View all'; const detail = document.createElement('small'); detail.className = 'profile-media-detail'; detail.textContent = `${count} shared ${count === 1 ? 'file' : 'files'}`; button.append(title, detail); button.addEventListener('click', () => openMediaLibrary()); return button; }
  function renderProfileMedia() { const contact = state.selected, grid = $('profileMediaGrid'); if (!contact || !grid) return; const all = profileAttachments(contact.id), latest = all.slice(0, 10); $('profileMediaCount').textContent = all.length ? `${all.length} shared ${all.length === 1 ? 'file' : 'files'} · newest first` : 'No shared files yet'; grid.replaceChildren(); if (!latest.length) { const empty = document.createElement('p'); empty.className = 'profile-media-empty'; empty.textContent = 'Photos, videos and files shared here will appear in this gallery.'; grid.append(empty); } else for (const item of latest) grid.append(createProfileMediaTile(item)); grid.append(createViewAllMediaTile(all.length)); }

  function setMediaLibraryTab(tab) { mediaLibraryTab = tab; document.querySelectorAll('#mediaLibraryView [data-library-tab]').forEach(button => { const selected = button.dataset.libraryTab === tab; button.setAttribute('aria-selected', String(selected)); button.tabIndex = selected ? 0 : -1; }); $('mediaLibraryGrid').setAttribute('aria-labelledby', tab === 'documents' ? 'mediaLibraryDocumentsTab' : 'mediaLibraryMediaTab'); $('mediaLibraryFilters').classList.toggle('hidden', tab !== 'media'); renderMediaLibrary(); }
  function renderMediaLibrary() { const grid = $('mediaLibraryGrid'); if (!grid || !state.selected) return; const all = profileAttachments(state.selected.id), rows = all.filter(item => { const kind = profileMediaKind(item); return mediaLibraryTab === 'documents' ? kind === 'document' : kind !== 'document' && (libraryMediaFilter === 'all' || kind === libraryMediaFilter); }); $('mediaLibraryCount').textContent = `${rows.length} ${mediaLibraryTab === 'documents' ? 'document' : 'media'} ${rows.length === 1 ? 'item' : 'items'} · newest first`; grid.replaceChildren(); if (!rows.length) { const empty = document.createElement('p'); empty.className = 'profile-media-empty'; empty.textContent = all.length ? (mediaLibraryTab === 'documents' ? 'No documents in this conversation.' : 'No media in this category.') : 'Shared files will appear here after they are sent in this chat.'; grid.append(empty); return; } for (const item of rows) { const kind = profileMediaKind(item), button = document.createElement('button'); button.type = 'button'; button.className = 'profile-media-item library-media-item'; button.setAttribute('aria-label', `Open ${kind} ${item.attachment.filename || 'attachment'}`); button.append(createMediaPreview(item, kind)); const title = document.createElement('span'); title.className = 'profile-media-title'; title.textContent = item.attachment.filename || 'Attachment'; const detail = document.createElement('small'); detail.className = 'profile-media-detail'; detail.textContent = `${item.attachment.contentType || 'File'} · ${formatBytes(item.attachment.size || 0)} · ${new Date(item.createdAt).toLocaleDateString()}`; button.append(title, detail); button.addEventListener('click', () => openAttachmentItem(item)); grid.append(button); } }

  function openMediaLibrary() { const panel = $('contactProfilePanel'), details = $('profileDetailsView'), library = $('mediaLibraryView'); if (!state.selected || !panel || !details || !library) return; mediaLibraryReturnFocus = document.activeElement; library.scrollTop = 0; libraryMediaFilter = 'all'; document.querySelectorAll('#mediaLibraryFilters [data-library-filter]').forEach(button => button.setAttribute('aria-selected', String(button.dataset.libraryFilter === 'all'))); panel.classList.add('media-library-open'); details.inert = true; details.setAttribute('aria-hidden', 'true'); library.inert = false; library.setAttribute('aria-hidden', 'false'); $('profileHeaderEyebrow').textContent = 'SHARED FILES'; $('profileHeaderTitle').textContent = 'Media & documents'; $('profileBack').setAttribute('aria-label', 'Back to contact profile'); setMediaLibraryTab('media'); requestAnimationFrame(() => document.querySelector('#mediaLibraryView [data-library-tab="media"]')?.focus({ preventScroll: true })); }
  function closeMediaLibrary({ restoreFocus = true } = {}) { const panel = $('contactProfilePanel'), details = $('profileDetailsView'), library = $('mediaLibraryView'); if (!panel?.classList.contains('media-library-open')) return; panel.classList.remove('media-library-open'); library.inert = true; library.setAttribute('aria-hidden', 'true'); details.inert = false; details.setAttribute('aria-hidden', 'false'); $('profileHeaderEyebrow').textContent = 'CONTACT'; $('profileHeaderTitle').textContent = 'Contact profile'; $('profileBack').setAttribute('aria-label', 'Back to conversation'); const target = mediaLibraryReturnFocus; mediaLibraryReturnFocus = null; if (restoreFocus) requestAnimationFrame(() => { if (target?.isConnected) target.focus({ preventScroll: true }); else $('profileHeaderTitle')?.focus({ preventScroll: true }); }); }
  function renderSelectedContactProfilePresence(contact = state.selected) { const node = $('profilePresence'); if (!node || !contact) return; const hidden = !contact.deleted && (contact.presenceVisible === false || contact.historyOnly); node.hidden = hidden; node.textContent = hidden ? '' : contact.deleted ? 'Deleted account · archived read-only' : contact.online ? 'Online now' : contact.lastSeenAt ? `Last seen ${formatLastSeen(contact.lastSeenAt)}` : 'Offline'; node.classList.toggle('is-online', !!contact.online && !contact.deleted && !hidden); }
  function openContactProfile() { const contact = state.selected; if (!contact) return; if ($('contactProfilePanel').classList.contains('media-library-open')) closeMediaLibrary({ restoreFocus: false }); $('profileDetailsView').scrollTop = 0; $('mediaLibraryView').scrollTop = 0; clearProfileThumbnails(); const name = contact.name.replace(/\s+\(Deleted User\)$/, ''); $('profileName').textContent = name; $('profileHandle').textContent = `@${contact.username || 'unknown'}`; $('profileAvatar').setAttribute('label', name); $('profileAvatar').setAttribute('tone', colorFor(name)); const verified = !!contact.verified; $('profileVerification').textContent = verified ? '✓ Email verified' : 'Email not verified'; $('profileVerification').classList.toggle('is-unverified', !verified); renderSelectedContactProfilePresence(contact); $('profileUsername').textContent = `@${contact.username || 'unknown'}`; $('profileEmailStatus').textContent = verified ? 'Verified · address kept private' : 'Not verified'; $('profileConnected').textContent = contact.connectedAt ? new Date(contact.connectedAt).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' }) : 'Connection date unavailable'; $('profileDevices').textContent = contact.deleted ? 'No active devices' : `${contact.devices?.length || 0} active device${contact.devices?.length === 1 ? '' : 's'}`; const favorite = $('profileFavorite'); favorite.textContent = contact.favorite ? '★ Remove from favorites' : '☆ Add to favorites'; favorite.disabled = !!contact.deleted || !!contact.historyOnly; $('profileBlock').disabled = !!contact.deleted || !!contact.historyOnly; renderProfileMedia(); openContactProfilePanel(); }

  function toggleSelectedFavorite() { const contact = state.selected; if (!contact || contact.deleted || contact.historyOnly) return; contact.favorite = !contact.favorite; syncFavoriteButton(); saveContacts(); $('profileFavorite').textContent = contact.favorite ? '★ Remove from favorites' : '☆ Add to favorites'; toast(contact.favorite ? 'Added to favorites.' : 'Removed from favorites.'); }
  function focusComposerIfAvailable() { if (!state.selected || el.messageInput.disabled || $('conversation').classList.contains('hidden') || isContactProfileOpen() || document.querySelector('dialog[open]')) return; el.messageInput.focus({ preventScroll: true }); }
  async function openContact(contact) {
    if (callPreviewState && callPreviewState.contactId !== contact.id) { if (activeCallState && callPreviewState.callId === activeCallState.callId) minimizeCallReadiness(); else clearCallPreview(); } if (state.pendingAttachment && state.attachmentContactId !== contact.id) { if (!await askConfirmation({ title: 'Discard attachment draft?', message: 'The selected file belongs to another conversation. Discard it and open this chat?', confirmLabel: 'Discard and switch', danger: true })) return; clearComposerAttachment(); } if (state.selected?.id !== contact.id && isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); if (state.selected?.id) state.drafts[state.selected.id] = el.messageInput.value; if (state.selected?.id && state.selected.id !== contact.id) { clearMessageMediaCache(); state.selectedMessages.clear(); updateMessageSelectionBar(); } state.selected = contact; syncFavoriteButton(); contact.unread = 0; state.conversationKeys.clear(); state.peerKeyState = 'Loading contact device keys…'; $('peerKeyControls').replaceChildren(); saveContacts(); $('emptyState').classList.add('hidden'); $('settings').classList.add('hidden'); $('conversation').classList.remove('hidden'); if (matchMedia('(max-width: 650px)').matches) el.app.classList.add('chat-open');
    $('chatName').textContent = contact.name; renderChatPresence(contact); $('chatAvatar').setAttribute('label', contact.name); $('chatAvatar').setAttribute('tone', colorFor(contact.name)); renderSelectedConversation({ scrollToBottom: true }); el.messageInput.value = state.drafts[contact.id] || ''; updateComposerCounter(); setConnected(); focusComposerIfAvailable(); if (contact.historyOnly || contact.deleted || contact.blocked) { state.peerKeyState = contact.blocked ? 'Blocked contact · saved history only.' : contact.deleted ? 'Deleted account · archived read-only chat.' : 'Saved chat history · read-only.'; $('chatState').textContent = contact.blocked ? 'Blocked · saved history only' : contact.deleted ? 'This account was deleted. New messages are disabled; history remains readable on this device.' : 'Saved history · unblock or reconnect to message again.'; $('e2eeProgressText').textContent = contact.blocked ? 'This account is blocked. Unblock it in Settings → Privacy; the removed connection must be restored with a new request accepted by the other person.' : contact.deleted ? 'This contact is permanently disconnected. A reused username creates a different account and cannot access this conversation.' : 'This saved history is local to this device. Send a fresh connection request and wait for acceptance before messaging again.'; setConnected(); return; } markConversationMessagesRead(contact.id); syncExpiredNotices(contact.id).catch(error => console.info('Expired-message notices will retry.', error)); refreshOutgoingReceipts(contact.id).catch(error => console.info('Outgoing receipt refresh deferred.', error));
    try { const result = await deriveCandidateConversationKeys(contact); if (state.selected?.id !== contact.id) return; renderPeerKeyControls(contact, result.devices, result.missingDevices); state.peerKeyState = peerKeyStatus(result); $('e2eeProgressText').textContent = `${state.peerKeyState} The app checks both public-key layers against the combined fingerprint and pins first use locally.`; setConnected(); } catch (error) { if (state.selected?.id !== contact.id) return; state.peerKeyState = `Key agreement unavailable: ${error.message}`; $('e2eeProgressText').textContent = state.peerKeyState; $('peerKeyControls').replaceChildren(); } if (state.selected?.id === contact.id) $('chatState').textContent = state.peerKeyState;
  }
  async function sendMessage(event, attachment = null, contactOverride = null, expectedRecipientDeviceIds = null, retry = null) {
    event?.preventDefault();
    if (!retry && !attachment && state.pendingAttachment) { if (state.uploadingAttachment) return false; if (state.attachmentContactId !== state.selected?.id) { toast('This attachment belongs to a different conversation. Re-select it before sending.'); return false; } const file = state.pendingAttachment; state.uploadingAttachment = true; setConnected(); $('attachmentDraftProgress').textContent = 'Encrypting and uploading…'; try { const sent = await encryptAndUploadAttachment(file); if (sent !== false) { clearComposerAttachment(); return true; } return false; } catch (error) { toast(`Encrypted upload failed: ${attachmentUploadError(error)}`); $('attachmentDraftProgress').textContent = 'Upload did not start or complete. Your file remains staged; retry or discard it.'; return false; } finally { state.uploadingAttachment = false; setConnected(); } }
    let contact = contactOverride || state.selected; const caption = retry ? String(retry.text || '').trim() : el.messageInput.value.trim(), text = attachment ? (caption || `📎 ${attachment.filename}`) : caption;
    if (contact?.deleted || contact?.historyOnly) { toast('This archived conversation is read-only.'); return; }
    if (messageLimits.characterCount(text) > messageLimits.maxCharacters()) { toast(`Messages are limited to ${messageLimits.maxCharacters()} characters.`); updateComposerCounter(); return; }
    if (!text || !contact || !state.user || !state.deviceKeyPair || !state.localKey) { toast('This device is not ready to send encrypted messages.'); return; }
    el.sendButton.disabled = true; let persisted = false;
    try {
      await refreshContacts(); contact = state.contacts.find(item => item.id === contact.id) || contact; if (contact.deleted) { throw new Error('This account is no longer an active contact.'); } if (state.selected?.id === contact.id) state.selected = contact;
      const targets = contact.devices.filter(device => device.id !== state.device.id);
      if (expectedRecipientDeviceIds) { const expected = [...expectedRecipientDeviceIds].sort(), actual = targets.map(device => device.id).sort(); if (JSON.stringify(actual) !== JSON.stringify(expected)) { const error = new Error('The recipient-device set changed after the encrypted file manifest was created.'); error.code = 'stale_attachment_targets'; throw error; } }
      const keyStatus = await deriveCandidateConversationKeys(contact); renderPeerKeyControls(contact, keyStatus.devices, keyStatus.missingDevices);
      if (!targets.length) { setConnected(); throw new Error('No active recipient devices are available.'); }
      if (keyStatus.missing) { setConnected(); throw new Error('An active recipient device has not published both public-key layers. Sending is blocked until key enrollment completes.'); }
      if (targets.some(device => !state.conversationKeys.get(`${contact.id}:${device.id}`)?.trusted)) { setConnected(); throw new Error('A recipient device key changed or its ratchet capability was downgraded. Sending remains blocked by the local pin.'); }
      const id = crypto.randomUUID(), createdAt = new Date().toISOString(), envelopes = [];
      await ratchetTransaction(async () => { const states = []; for (const device of targets) { const peer = state.conversationKeys.get(`${contact.id}:${device.id}`); const metadata = { conversationId: ratchetConversationId(state.user.id, contact.id), messageId: id, senderUserId: state.user.id, senderDeviceId: state.device.id, recipientUserId: contact.id, recipientDeviceId: device.id }; const content = { version: 1, text, conversation_id: ratchetConversationId(state.user.id, contact.id), sender_user_id: state.user.id, sender_device_id: state.device.id, recipient_user_id: contact.id, recipient_device_id: device.id }; if (attachment) content.attachment = { transfer_id: attachment.transferId, filename: attachment.filename, content_type: attachment.contentType, size: attachment.size }; if (peer.ratchetVersion >= 3) { const opened = await openLayeredRatchet(peer); try { const clear = enc.encode(JSON.stringify(content)); let encrypted; try { encrypted = opened.ratchet.encrypt(clear, metadata); } finally { clear.fill(0); } envelopes.push({ to: device.id, crypto_version: 3, iv: encrypted.iv, ciphertext: encrypted.ciphertext }); states.push(...await snapshotRows(opened)); } finally { opened.ratchet.close(); } } else { const encrypted = await window.SereinDeviceCrypto.encryptMessage(peer.key, peer.layer2Key, JSON.stringify(content), metadata); envelopes.push({ to: device.id, crypto_version: 2, iv: encrypted.iv, ciphertext: encrypted.ciphertext }); } } await commitRatchetMessage(contact.id, id, { text, sender: state.name, mine: true, envelopes, attachment, retryOf: retry?.retryOf || null }, 'pending', createdAt, states); }); if (await isLocalMessageDeleted(id)) throw new Error('This message was deleted before it could be sent.'); persisted = true; state.seenIds.add(id); rememberMessage(contact, text, true, state.name, id, createdAt, 'pending', attachment, retry?.retryOf ? { retryOf: retry.retryOf } : {}); contact.lastPreview = attachment ? `📎 ${attachment.filename}` : `You: ${text.slice(0, 48)}`; saveContacts(); if (!retry) { el.messageInput.value = ''; state.drafts[contact.id] = ''; updateComposerCounter(); }
      state.pendingSends.set(id, { expected: envelopes.length, accepted: new Set(), contactId: contact.id });
      let accepted = 0;
      for (const envelope of envelopes) {
        await api('/api/v1/messages', { method: 'POST', body: JSON.stringify({ id, to: envelope.to, crypto_version: envelope.crypto_version || 2, iv: envelope.iv, ciphertext: envelope.ciphertext }) });
        accepted++; state.pendingSends.get(id)?.accepted.add(envelope.to);
      }
      await updateLocalMessageStatus(id, 'accepted', { recipientCount: envelopes.length, deliveredCount: 0, readCount: 0 }); state.pendingSends.delete(id); const item = (state.messages[contact.id] || []).find(value => value.id === id); if (item) { item.status = 'accepted'; item.recipientCount = envelopes.length; item.deliveredCount = 0; item.readCount = 0; } if (state.selected?.id === contact.id) { renderSelectedConversation({ scrollToBottom: true }); refreshOutgoingReceipts(contact.id).catch(() => { }); } toast(`Encrypted message sent · accepted by ${accepted} recipient device${accepted === 1 ? '' : 's'}.`); return true;
    } catch (error) { if (error.code === 'stale_attachment_targets' && expectedRecipientDeviceIds) throw error; if (persisted) { toast(`Encrypted message saved locally; delivery will retry: ${error.message}`); return true; } toast(`Message was not sent: ${error.message}`); return false; }
    finally { setConnected(); el.messageInput.focus(); }
  }
  async function encryptAndUploadAttachment(file, retryManifestSnapshot = true, expectedContactId = state.selected?.id, contactsAlreadyRefreshed = false) {
    let contact = state.contacts.find(item => item.id === expectedContactId) || state.selected; if (!contact || contact.id !== expectedContactId || !state.user || !state.deviceKeyPair || !state.localKey) throw new Error('Select a contact and finish device-key setup before attaching a file.');
    if (contact.deleted || contact.historyOnly) throw new Error('This archived conversation is read-only.');
    if (!file || file.size < 0) throw new Error('The selected file is unavailable.');
    if (!contactsAlreadyRefreshed) await refreshContacts(); contact = state.contacts.find(item => item.id === expectedContactId); if (!contact || contact.deleted) throw new Error('This account is no longer an active contact.'); if (state.selected?.id === contact.id) state.selected = contact;
    const transferId = crypto.randomUUID(), chunkCount = Math.max(1, Math.ceil(file.size / TRANSFER_CHUNK_PLAINTEXT)), cipherBytes = file.size + chunkCount * 32;
    if (chunkCount > MAX_TRANSFER_CHUNKS || cipherBytes > MAX_TRANSFER_CIPHERTEXT_BYTES) throw new Error('This file exceeds the encrypted-transfer limit (about 64 MiB).');
    const keyStatus = await deriveCandidateConversationKeys(contact); if (keyStatus.missing || !keyStatus.total) throw new Error('Every active recipient device must publish both public-key layers before receiving encrypted files.');
    const targets = contact.devices.filter(device => device.id !== state.device.id);
    if (!targets.length) throw new Error('No active recipient devices are available for this encrypted file.');
    const blockedTargets = targets.map(device => ({ device, peer: state.conversationKeys.get(`${contact.id}:${device.id}`) })).filter(item => !item.peer?.trusted);
    if (blockedTargets.length) {
      const changed = blockedTargets.some(({ peer }) => peer?.previousFingerprint && peer.previousFingerprint !== peer.fingerprint);
      const downgraded = blockedTargets.some(({ peer }) => !!peer?.previousFingerprint && peer.previousFingerprint === peer.fingerprint && peer.ratchetVersion < peer.previousRatchetVersion);
      if (changed) throw new Error('A recipient device key differs from its local pin. File sending is blocked; a page reload cannot approve or replace a changed key.');
      if (downgraded) throw new Error('A recipient device lowered its pinned ratchet capability. File sending is blocked.');
      throw new Error('A recipient device key could not be validated against the current device directory. Refresh the contact list and retry; file sending remains blocked until checks pass.');
    }
    const envelopeKeys = []; const selfKey = await window.SereinDeviceCrypto.deriveCandidateConversationKey(state.deviceKeyPair.privateKey, state.user.id, state.device.id, state.user.id, state.device.id, state.deviceKeyPair.publicJwk);
    const selfLayer2Key = await window.SereinDeviceCrypto.deriveLayer2ConversationKey(state.deviceKeyPair.layer2PrivateKey, state.user.id, state.device.id, state.user.id, state.device.id, state.deviceKeyPair.layer2PublicJwk); envelopeKeys.push({ deviceId: state.device.id, userId: state.user.id, key: selfKey, layer2Key: selfLayer2Key, manifestVersion: 2 });
    for (const device of targets) { const peer = state.conversationKeys.get(`${contact.id}:${device.id}`); envelopeKeys.push({ deviceId: device.id, userId: contact.id, key: peer.key, layer2Key: peer.layer2Key, manifestVersion: peer.ratchetVersion >= 3 ? 2 : 1 }); }
    const metadata = { transferId, senderUserId: state.user.id, senderDeviceId: state.device.id, recipientUserId: contact.id, recipientDeviceId: state.device.id };
    const contentKey = await window.SereinDeviceCrypto.generateTransferKey(), layer2ContentKey = await window.SereinDeviceCrypto.generateTransferKey(), noncePrefix = crypto.getRandomValues(new Uint8Array(4)), layer2NoncePrefix = crypto.getRandomValues(new Uint8Array(4));
    const filename = safeAttachmentName(file.name), contentType = (file.type || 'application/octet-stream').slice(0, 128), manifest = { version: 1, chunk_crypto_version: 2, transfer_id: transferId, filename, content_type: contentType, size: file.size, chunk_count: chunkCount, content_key: window.SereinDeviceCrypto.encodeBase64(contentKey.rawKey), nonce_prefix: window.SereinDeviceCrypto.encodeBase64(noncePrefix), layer2_content_key: window.SereinDeviceCrypto.encodeBase64(layer2ContentKey.rawKey), layer2_nonce_prefix: window.SereinDeviceCrypto.encodeBase64(layer2NoncePrefix) };
    const deviceEnvelopes = []; try { for (const target of envelopeKeys) { const routing = { ...metadata, recipientDeviceId: target.deviceId }; if (target.manifestVersion === 2) { const layer1 = await window.SereinDeviceCrypto.encryptTransferManifest(target.key, manifest, routing); const envelope = await window.SereinDeviceCrypto.encryptTransferManifestLayer2(target.layer2Key, layer1, routing); deviceEnvelopes.push({ device_id: target.deviceId, crypto_version: 2, iv: envelope.iv, ciphertext: envelope.ciphertext }); } else { const envelope = await window.SereinDeviceCrypto.encryptTransferManifest(target.key, manifest, routing); deviceEnvelopes.push({ device_id: target.deviceId, crypto_version: 1, iv: envelope.iv, ciphertext: envelope.ciphertext }); } } } finally { contentKey.rawKey.fill(0); layer2ContentKey.rawKey.fill(0); }
    let created = false, complete = false; const attachButton = $('attachBtn'); attachButton.disabled = true; attachButton.classList.add('is-uploading');
    try {
      await api('/api/v1/transfers', { method: 'POST', body: JSON.stringify({ id: transferId, recipient_user_id: contact.id, chunk_count: chunkCount, chunk_crypto_version: 2, total_ciphertext_bytes: cipherBytes, device_envelopes: deviceEnvelopes }) }); created = true;
      const chunkMetadata = { transferId, senderUserId: state.user.id, senderDeviceId: state.device.id, recipientUserId: contact.id, recipientDeviceId: 'all-recipient-devices' };
      for (let index = 0; index < chunkCount; index++) {
        const start = index * TRANSFER_CHUNK_PLAINTEXT, end = Math.min(file.size, start + TRANSFER_CHUNK_PLAINTEXT), plain = new Uint8Array(await file.slice(start, end).arrayBuffer()), iv1 = window.SereinDeviceCrypto.transferChunkIv(noncePrefix, index), iv2 = window.SereinDeviceCrypto.transferChunkIv(layer2NoncePrefix, index); let encrypted, digest; try { encrypted = await window.SereinDeviceCrypto.encryptTransferChunkLayer2(contentKey.key, layer2ContentKey.key, plain, chunkMetadata, index, chunkCount, iv1, iv2); digest = await window.SereinDeviceCrypto.sha256Hex(encrypted.ciphertext); } finally { plain.fill(0); }
        const uploaded = await transferRequest(`/api/v1/transfers/${encodeURIComponent(transferId)}/chunks/${index}`, { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream', 'X-Chunk-SHA256': digest }, body: encrypted.ciphertext }); await uploaded.arrayBuffer();
        const progress = Math.min(100, Math.round((index + 1) * 100 / chunkCount)); attachButton.title = `Encrypted upload ${progress}%`; attachButton.setAttribute('aria-label', `Encrypted file upload ${progress}%`); if ($('attachmentDraftProgress')) $('attachmentDraftProgress').textContent = `Encrypting and uploading · ${progress}%`;
      }
      complete = true; contentKey.rawKey.fill(0); const attachment = { transferId, filename, contentType, size: file.size, senderDeviceId: state.device.id }; const sent = await sendMessage(null, attachment, contact, targets.map(device => device.id));
      if (!sent) { toast('Encrypted transfer completed, but its chat notice was not accepted. The recipient has not been notified.'); return false; }
      toast(`Encrypted file sent to ${targets.length} recipient device${targets.length === 1 ? '' : 's'}.`); return true;
    } catch (error) {
      if (created && complete && error.code === 'stale_attachment_targets') {
        try { await api(`/api/v1/transfers/${encodeURIComponent(transferId)}`, { method: 'DELETE' }); } catch { throw new Error('Recipient devices changed during upload and the previous encrypted transfer could not be cancelled. No chat notice was sent; try again later.'); }
        created = false; complete = false;
        if (retryManifestSnapshot) { try { await refreshContacts(); } catch (refreshError) { throw new Error(`The old transfer was cancelled, but recipient devices could not be refreshed: ${refreshError.message}. Retry when the account service is reachable.`); } return await encryptAndUploadAttachment(file, false, contact.id, true); }
        throw new Error('Recipient devices changed again during upload. The previous transfer was cancelled and no chat notice was sent. Contacts were refreshed; retry shortly. A changed pinned key remains blocked.');
      }
      if (!created && error.status === 400 && error.message === 'manifest must include the sending session and every active recipient device') {
        try { await refreshContacts(); } catch (refreshError) { throw new Error(`Recipient devices changed, but this browser could not refresh the contact list: ${refreshError.message}. No transfer was created; retry when the account service is reachable.`); }
        if (retryManifestSnapshot) return await encryptAndUploadAttachment(file, false, contact.id, true);
        throw new Error('Recipient devices changed again while preparing the encrypted upload. No transfer was created. Contacts were refreshed; retry shortly. A changed pinned key will remain blocked.');
      }
      if (created && !complete) { try { await api(`/api/v1/transfers/${encodeURIComponent(transferId)}`, { method: 'DELETE' }); } catch { } }
      throw error;
    }
    finally { contentKey.rawKey.fill(0); layer2ContentKey.rawKey.fill(0); noncePrefix.fill(0); layer2NoncePrefix.fill(0); attachButton.classList.remove('is-uploading'); attachButton.title = 'Send an encrypted file'; attachButton.setAttribute('aria-label', 'Send an encrypted file'); if (state.selected && !state.uploadingAttachment) setConnected(); }
  }
  function clearAttachmentPreview() { if (state.attachmentObjectUrl && state.attachmentObjectUrlOwned) URL.revokeObjectURL(state.attachmentObjectUrl); state.attachmentObjectUrl = ''; state.attachmentObjectUrlOwned = true; const ids = ['attachmentPreviewImage', 'attachmentPreviewVideo', 'attachmentPreviewAudio', 'attachmentPreviewDocument', 'attachmentPreviewText', 'attachmentPreviewMessage']; for (const id of ids) { const node = $(id); node.hidden = true; node.classList.add('hidden'); if (node.tagName === 'IFRAME') node.removeAttribute('src'); } for (const id of ['attachmentPreviewImage', 'attachmentPreviewVideo', 'attachmentPreviewAudio']) $(id).removeAttribute('src'); $('attachmentPreviewDownload').removeAttribute('href'); $('attachmentPreviewVideo').pause(); $('attachmentPreviewAudio').pause(); }
  async function showAttachmentPreview(result, kind) { clearAttachmentPreview(); const { blob, filename, contentType } = result; state.attachmentObjectUrl = URL.createObjectURL(blob); $('attachmentPreviewTitle').textContent = filename; $('attachmentPreviewDetails').textContent = `${contentType} · ${formatBytes(blob.size)} · Stored in browser-managed data; filesystem path unavailable`; $('attachmentPreviewDownload').href = state.attachmentObjectUrl; $('attachmentPreviewDownload').download = filename; $('attachmentPreviewDownload').removeAttribute('aria-disabled'); const show = node => { node.hidden = false; node.classList.remove('hidden'); }; const image = $('attachmentPreviewImage'), video = $('attachmentPreviewVideo'), audio = $('attachmentPreviewAudio'), documentFrame = $('attachmentPreviewDocument'), text = $('attachmentPreviewText'), message = $('attachmentPreviewMessage'); if (kind === 'image') { image.src = state.attachmentObjectUrl; image.alt = filename; image.loading = 'eager'; show(image); } else if (kind === 'video') { video.autoplay = false; video.controls = true; video.playsInline = true; video.src = state.attachmentObjectUrl; show(video); } else if (kind === 'audio') { audio.src = state.attachmentObjectUrl; show(audio); } else if (contentType === 'application/pdf') { documentFrame.src = state.attachmentObjectUrl; show(documentFrame); } else if (contentType.startsWith('text/') || /\/(json|xml)$/.test(contentType)) { if (blob.size <= 2 * 1024 * 1024) { text.textContent = await blob.text(); show(text); } else { message.textContent = 'Text preview is limited to 2 MiB. Use Save file to open the complete document.'; show(message); } } else { message.textContent = 'This document is decrypted on this device. Use Save file to open or export it with an app on this device.'; show(message); } $('attachmentPreviewDialog').showModal(); $('attachmentPreviewClose').focus({ preventScroll: true }); }
  async function openEncryptedAttachment(item) {
    const attachment = item.attachment; if (!attachment || !state.user || !state.device) throw new Error('This encrypted file is not ready on the current session.');
    const records = await api('/api/v1/transfers'); const transfer = Array.isArray(records) ? records.find(row => row.id === attachment.transferId) : null; if (!transfer || !transfer.ready_at) { const missing = new Error('Media file was removed or is no longer available.'); missing.code = 'attachment_missing'; throw missing; }
    if (transfer.recipient_user_id !== state.user.id && transfer.sender_user_id !== state.user.id) throw new Error('Transfer account binding did not match this session.');
    let key, layer2Key; if (transfer.sender_user_id === state.user.id) { if (transfer.sender_device_id !== state.device.id) throw new Error('This transfer belongs to a different sending device.'); key = await window.SereinDeviceCrypto.deriveCandidateConversationKey(state.deviceKeyPair.privateKey, state.user.id, state.device.id, state.user.id, state.device.id, state.deviceKeyPair.publicJwk); layer2Key = await window.SereinDeviceCrypto.deriveLayer2ConversationKey(state.deviceKeyPair.layer2PrivateKey, state.user.id, state.device.id, state.user.id, state.device.id, state.deviceKeyPair.layer2PublicJwk); } else {
      const contact = state.contacts.find(row => row.id === transfer.sender_user_id); if (!contact) throw new Error('The sender must be an accepted contact.'); let peer = state.conversationKeys.get(`${contact.id}:${transfer.sender_device_id}`); if (!peer) { await deriveCandidateConversationKeys(contact); peer = state.conversationKeys.get(`${contact.id}:${transfer.sender_device_id}`); } if (!peer?.trusted) throw new Error('The sender device key is not locally pinned or has changed; this attachment remains locked.'); key = peer.key; layer2Key = peer.layer2Key;
    }
    const routing = { transferId: transfer.id, senderUserId: transfer.sender_user_id, senderDeviceId: transfer.sender_device_id, recipientUserId: transfer.recipient_user_id, recipientDeviceId: state.device.id };
    let manifest; if (transfer.manifest_crypto_version === 2) { const outer = await window.SereinDeviceCrypto.decryptTransferManifestLayer2(layer2Key, { version: 2, algorithm: 'AES-256-GCM-LAYER2', iv: transfer.manifest_iv, ciphertext: transfer.manifest_ciphertext }, routing); manifest = await window.SereinDeviceCrypto.decryptTransferManifest(key, outer, routing); } else if (transfer.manifest_crypto_version === 1 || transfer.manifest_crypto_version == null) { manifest = await window.SereinDeviceCrypto.decryptTransferManifest(key, { version: 1, algorithm: 'AES-256-GCM', iv: transfer.manifest_iv, ciphertext: transfer.manifest_ciphertext }, routing); } else throw new Error('Unsupported encrypted-transfer crypto version.');
    if (manifest?.version !== 1 || manifest.transfer_id !== transfer.id || !Number.isSafeInteger(manifest.size) || manifest.size < 0 || manifest.size > MAX_TRANSFER_CIPHERTEXT_BYTES || !Number.isInteger(manifest.chunk_count) || manifest.chunk_count < 1 || manifest.chunk_count > MAX_TRANSFER_CHUNKS || manifest.chunk_count !== transfer.chunk_count || manifest.filename !== attachment.filename || manifest.content_type !== attachment.contentType || manifest.size !== attachment.size) throw new Error('Encrypted manifest did not match the signed-in chat notice or transfer limits.');
    const chunkCryptoVersion = Number(transfer.chunk_crypto_version || manifest.chunk_crypto_version || 1); if (![1, 2].includes(chunkCryptoVersion) || Number(manifest.chunk_crypto_version || 1) !== chunkCryptoVersion) throw new Error('Unsupported or inconsistent file-chunk crypto version.'); const tagBytes = chunkCryptoVersion === 2 ? 32 : 16; if (transfer.total_ciphertext_bytes !== manifest.size + manifest.chunk_count * tagBytes) throw new Error('Encrypted transfer byte count did not match its authenticated manifest.');
    const rawKey = window.SereinDeviceCrypto.decodeStandardBase64(manifest.content_key), prefix = window.SereinDeviceCrypto.decodeStandardBase64(manifest.nonce_prefix); if (rawKey.length !== 32 || prefix.length !== 4) { rawKey.fill(0); prefix.fill(0); throw new Error('Encrypted manifest has an invalid content key or nonce prefix.'); } let fileKey; try { fileKey = await window.SereinDeviceCrypto.importTransferKey(rawKey); } finally { rawKey.fill(0); }
    let layer2FileKey = null, layer2RawKey = null, layer2Prefix = null; if (chunkCryptoVersion === 2) { layer2RawKey = window.SereinDeviceCrypto.decodeStandardBase64(manifest.layer2_content_key); layer2Prefix = window.SereinDeviceCrypto.decodeStandardBase64(manifest.layer2_nonce_prefix); if (layer2RawKey.length !== 32 || layer2Prefix.length !== 4) { layer2RawKey.fill(0); layer2Prefix.fill(0); prefix.fill(0); throw new Error('Encrypted manifest has invalid Layer 2 chunk key material.'); } try { layer2FileKey = await window.SereinDeviceCrypto.importTransferKey(layer2RawKey); } finally { layer2RawKey.fill(0); } }
    const chunkMetadata = { transferId: transfer.id, senderUserId: transfer.sender_user_id, senderDeviceId: transfer.sender_device_id, recipientUserId: transfer.recipient_user_id, recipientDeviceId: 'all-recipient-devices' }, parts = []; let clearBytes = 0, blob;
    try {
      for (let index = 0; index < manifest.chunk_count; index++) {
        const response = await transferRequest(`/api/v1/transfers/${encodeURIComponent(transfer.id)}/chunks/${index}`), ciphertext = new Uint8Array(await response.arrayBuffer()), expected = response.headers.get('X-Chunk-SHA256'); if (!expected || await window.SereinDeviceCrypto.sha256Hex(ciphertext) !== expected.toLowerCase()) throw new Error(`Encrypted chunk ${index + 1} failed its transport checksum.`);
        const iv = window.SereinDeviceCrypto.transferChunkIv(prefix, index), plaintext = new Uint8Array(chunkCryptoVersion === 2 ? await window.SereinDeviceCrypto.decryptTransferChunkLayer2(fileKey, layer2FileKey, iv, window.SereinDeviceCrypto.transferChunkIv(layer2Prefix, index), ciphertext, chunkMetadata, index, manifest.chunk_count) : await window.SereinDeviceCrypto.decryptTransferChunk(fileKey, iv, ciphertext, chunkMetadata, index, manifest.chunk_count)); clearBytes += plaintext.length; if (clearBytes > manifest.size) { plaintext.fill(0); throw new Error('Decrypted file exceeds its authenticated manifest size.'); } parts.push(plaintext);
      }
      if (clearBytes !== manifest.size) throw new Error('Decrypted file size did not match its authenticated manifest.'); blob = new Blob(parts, { type: manifest.content_type || 'application/octet-stream' });
    } finally { prefix.fill(0); layer2Prefix?.fill(0); layer2RawKey?.fill(0); for (const part of parts) part.fill(0); }
    await api(`/api/v1/transfers/${encodeURIComponent(transfer.id)}/ack`, { method: 'POST', body: '{}' }); return { blob, filename: manifest.filename, contentType: manifest.content_type || 'application/octet-stream' };
  }
  async function addContact(event) { event.preventDefault(); const identity = clean(el.contactUsername.value, 254); if (!normalizeContactLookupIdentity(identity)) { lookupContactIdentity(identity, 'dialog', { immediate: true }); $('contactRequestStatus').textContent = ''; return; } lookupContactIdentity(identity, 'dialog', { immediate: true }); $('contactRequestStatus').textContent = 'Profile lookup is privacy-aware. We never reveal whether an email is registered unless its owner enabled email discovery.'; $('contactRequestStatus').className = 'connection-status'; }

  async function blockSelectedAccount() { const contact = state.selected; if (!contact || contact.deleted || contact.historyOnly || contact.blocked || !await askConfirmation({ title: `Block @${contact.username}?`, message: 'This removes the connection for both accounts and stops new requests, messages, and transfers. This device’s saved chat history will remain available as read-only; the server does not provide a browsable chat archive.', confirmLabel: 'Block contact', danger: true })) return; try { await api(`/api/v1/blocks/${contact.id}`, { method: 'PUT' }); const archive = { ...contact, blocked: true, historyOnly: true, lastPreview: 'Blocked · saved history only', devices: [], online: false }; state.selected = archive; if (!state.archivedContacts.some(item => item.id === contact.id)) state.archivedContacts.push(archive); else Object.assign(state.archivedContacts.find(item => item.id === contact.id), archive); await persistBlockedChatArchive(contact); state.conversationKeys.clear(); state.selectedMessages.clear(); updateMessageSelectionBar(); renderSelectedConversation(); syncFavoriteButton(); setConnected(); await Promise.all([refreshContacts(), refreshContactRequests(), refreshBlocks()]); toast('Account blocked. This chat stays open as read-only saved history; manage it in Settings → Privacy.'); } catch (e) { toast(e.message); } }
  async function refreshBackupStatus() { try { const last = await getLocalMeta('backup:last-success'), restored = await getLocalMeta('backup:last-restore'); if (last?.created_at) setBackupStatus(`Last downloaded backup: ${new Date(last.created_at).toLocaleString()} · ${Number(last.messages) || 0} messages.`, 'success'); else if (restored?.created_at) setBackupStatus(`Last restore: ${new Date(restored.created_at).toLocaleString()} · ${Number(restored.imported) || 0} new messages merged.`, 'success'); else setBackupStatus('No backup created in this browser yet.'); } catch { setBackupStatus('Backup status is unavailable in this browser.', 'warning'); } }
  function showSettings(section = 'profile') { if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); $('conversation').classList.add('hidden'); $('emptyState').classList.add('hidden'); $('settings').classList.remove('hidden'); if (matchMedia('(max-width: 650px)').matches) el.app.classList.add('chat-open'); selectSettings(section); if (section === 'devices') refreshDevices().catch(() => { }); if (section === 'storage') refreshBackupStatus(); if (section === 'notifications') { bindWebPushRow(); bindWebPushWakeUps(); } }
  function selectSettings(section) { document.querySelectorAll('.settings-nav button[data-section]').forEach(b => b.classList.toggle('selected', b.dataset.section === section)); document.querySelectorAll('.settings-section[data-panel]').forEach(p => { const active = p.dataset.panel === section; p.classList.toggle('hidden', !active); p.classList.toggle('active', active); }); }
  function relativeTime(value) { const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000)); if (seconds < 60) return `${seconds} seconds ago`; const minutes = Math.floor(seconds / 60); if (minutes < 60) return `${minutes} minute${minutes === 1 ? '' : 's'} ago`; const hours = Math.floor(minutes / 60); if (hours < 24) return `${hours} hour${hours === 1 ? '' : 's'} ago`; const days = Math.floor(hours / 24); return `${days} day${days === 1 ? '' : 's'} ago`; }
  async function refreshDevices() { const list = $('deviceList'); if (list) list.replaceChildren(); try { const devices = await api('/api/v1/devices'); state.devices = Array.isArray(devices) ? devices : []; for (const d of state.devices) { if (!list) continue; const row = document.createElement('div'); row.className = 'device-item'; const glyph = document.createElement('div'); glyph.className = 'device-glyph'; glyph.textContent = '▣'; const info = document.createElement('div'); const name = document.createElement('b'); name.textContent = d.name; const seen = document.createElement('span'); seen.textContent = `${d.main ? `${d.platform === 'android' ? 'ANDROID' : d.platform === 'ios' ? 'IOS' : 'WEB'} MAIN · ` : ''}${d.online ? 'Online now' : `${d.current ? 'This device · signed in · last active' : 'Signed in · last active'} ${relativeTime(d.last_seen_at)}`}`; info.append(name, seen); row.append(glyph, info); if (d.current) { const badge = document.createElement('span'); badge.className = 'current-badge'; badge.textContent = 'CURRENT'; row.append(badge); } else { const revoke = document.createElement('button'); revoke.className = 'btn btn-small btn-danger-outline'; revoke.textContent = 'Revoke'; revoke.addEventListener('click', async () => { try { await api(`/api/v1/devices/${d.id}`, { method: 'DELETE' }); await refreshDevices(); toast('Device access revoked.'); } catch (e) { toast(e.message); } }); row.append(revoke); } list.append(row); } refreshHistorySyncPanel().catch(() => { }); return state.devices; } catch (error) { if (list) list.textContent = error.message; throw error; } }
  async function terminateOthers() { try { await api('/api/v1/devices/revoke-others', { method: 'POST', body: '{}' }); await refreshDevices(); toast('Other signed-in devices and their public-key registrations were revoked.'); } catch (error) { toast(error.message); } }
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  function validHistoryMessageId(id, payload) { return typeof id === 'string' && (UUID_RE.test(id) || (payload?.system === true && /^[A-Za-z0-9:._-]{1,128}$/.test(id))); }
  function stableJsonStringify(value) { if (Array.isArray(value)) return `[${value.map(stableJsonStringify).join(',')}]`; if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stableJsonStringify(value[key])}`).join(',')}}`; return JSON.stringify(value); }
  async function trustSelfSyncDevice(entry) { if (!entry || !entry.public_key || !entry.layer2_public_key) throw new Error('Device is missing an approved public-key bundle.'); const fingerprint = await window.SereinDeviceCrypto.fingerprintDeviceKeyBundle(entry.public_key, entry.layer2_public_key); if (fingerprint !== entry.fingerprint) throw new Error('The device key directory fingerprint does not match its public-key bundle.'); const key = `self-device-pin:${entry.device_id}`; let pin = await getLocalMeta(key); const signing = entry.signing_public_key || null, epoch = Number(entry.key_epoch) || 1; if (!pin) { pin = { fingerprint, keyEpoch: epoch, signingPublicKey: signing, ratchetVersion: Number(entry.ratchet_version) || 2 }; await setLocalMeta(key, pin); return { fingerprint, publicJwk: entry.public_key }; } const signingMatches = !pin.signingPublicKey || !!signing && pin.signingPublicKey.x === signing.x && pin.signingPublicKey.y === signing.y; let accepted = pin.fingerprint === fingerprint && signingMatches; if (accepted && !pin.signingPublicKey && signing) accepted = await window.SereinDeviceCrypto.verifyDeviceKeyRotation(signing, state.user.id, entry.device_id, '', fingerprint, Number(entry.rotation_timestamp), 1, entry.rotation_proof); if (pin.fingerprint !== fingerprint && pin.signingPublicKey && signingMatches) { let expectedFingerprint = pin.fingerprint, expectedEpoch = Number(pin.keyEpoch) || 0; for (const step of (entry.rotation_chain || []).filter(row => Number(row.key_epoch) > expectedEpoch).sort((a, b) => Number(a.key_epoch) - Number(b.key_epoch))) { if (Number(step.key_epoch) !== expectedEpoch + 1 || step.old_fingerprint !== expectedFingerprint || !await window.SereinDeviceCrypto.verifyDeviceKeyRotation(pin.signingPublicKey, state.user.id, entry.device_id, step.old_fingerprint, step.new_fingerprint, Number(step.timestamp), Number(step.key_epoch), step.proof)) { accepted = false; break; } expectedFingerprint = step.new_fingerprint; expectedEpoch = Number(step.key_epoch); accepted = expectedFingerprint === fingerprint && expectedEpoch === epoch; } } if (!accepted) throw new Error('This device key changed without a complete, locally verifiable continuity chain. History sync is blocked.'); const oldVersion = Number(pin.ratchetVersion) || 2, newVersion = Number(entry.ratchet_version) || 2; if (newVersion < oldVersion) throw new Error('The device key directory reports a capability downgrade.'); await setLocalMeta(key, { fingerprint, keyEpoch: epoch, signingPublicKey: pin.signingPublicKey || signing, ratchetVersion: newVersion }); return { fingerprint, publicJwk: entry.public_key }; }
  async function refreshHistorySyncPanel() { const box = $('historySyncRequests'), status = $('historySyncStatus'); if (!state.user || !state.device) return; try { const [requests, directory] = await Promise.all([api('/api/v1/history-sync/requests'), api('/api/v1/device-keys')]), devices = state.devices.length ? state.devices : await api('/api/v1/devices'), mainId = directory.main_device_id || null, main = devices.find(row => row.id === mainId), currentMain = mainId === state.device.id, mainOnline = !!directory.main_device_online; $('historySyncRequest').disabled = currentMain; $('historySyncRequest').textContent = currentMain ? 'This is the main device' : 'Request “Sync everything” from main'; const canPromoteMain = !mainId && (!directory.preferred_mobile_device_id || directory.preferred_mobile_device_id === state.device.id); $('promoteMainDevice').hidden = !canPromoteMain; $('historySyncRequest').hidden = !mainId || !devices.some(row => row.current) || devices.length < 2; $('historySyncRequest').title = mainId ? `Designated main device: ${main?.name || mainId}` : 'No main device is currently designated'; const mainPlatform = directory.main_device_platform === 'android' ? 'Android mobile' : directory.main_device_platform === 'ios' ? 'iOS mobile' : main?.platform === 'android' ? 'Android mobile' : main?.platform === 'ios' ? 'iOS mobile' : 'Web'; status.textContent = mainId ? `Designated main: ${mainPlatform} · ${main?.name || mainId}${mainOnline ? ' · online' : ' · offline or session expired; waiting for the main device'}. Mobile devices take priority over browser devices. History is not stored on the server.` : directory.preferred_mobile_device_id ? 'No main device is designated. The preferred mobile device should be explicitly promoted for future sync.' : 'No main device is designated. A remaining device may be explicitly promoted for future sync.'; box.replaceChildren(); for (const request of requests) { const card = document.createElement('div'); card.className = 'device-item history-sync-request'; const summary = document.createElement('div'); summary.innerHTML = ''; const title = document.createElement('b'); title.textContent = request.caller_is_main ? `Sync request from ${request.child_device_name}` : `History sync · ${request.status}`; const detail = document.createElement('span'); detail.textContent = `${request.status} · expires ${relativeTime(request.expires_at)}`; summary.append(title, detail); card.append(summary); if (request.caller_is_main) { if (request.status === 'pending' || request.status === 'transferring') { const send = document.createElement('button'); send.className = 'btn btn-small btn-primary'; send.textContent = 'Sync everything'; send.addEventListener('click', () => sendHistorySync(request).catch(error => toast(error.message))); card.append(send); } } else if (request.status === 'ready') { const receive = document.createElement('button'); receive.className = 'btn btn-small btn-primary'; receive.textContent = 'Import history'; receive.addEventListener('click', () => receiveHistorySync(request).catch(error => toast(error.message))); card.append(receive); } const cancel = document.createElement('button'); cancel.className = 'btn btn-small btn-outline'; cancel.textContent = 'Cancel'; cancel.addEventListener('click', async () => { try { await api(`/api/v1/history-sync/requests/${request.id}`, { method: 'DELETE' }); await refreshHistorySyncPanel(); } catch (error) { toast(error.message); } }); card.append(cancel); box.append(card); } } catch (error) { status.textContent = `History sync is unavailable: ${error.message}`; } }
  async function requestHistorySync() { try { await api('/api/v1/history-sync/requests', { method: 'POST', body: '{}' }); toast('Request sent to the main device. It must come online and explicitly choose Sync everything.'); await refreshHistorySyncPanel(); } catch (error) { toast(error.message); } }
  async function promoteCurrentDevice() { if (!await askConfirmation({ title: 'Make this device the main device?', message: 'This designates this device as the authority for future explicit history sync. It does not copy or recover older history, and does not make the server an archive.', confirmLabel: 'Make main' })) return; try { await api('/api/v1/devices/main', { method: 'POST', body: '{}' }); await refreshDevices(); await refreshHistorySyncPanel(); toast('Main-device authority updated for future sync only.'); } catch (error) { toast(error.message); } }
  async function rotateCurrentDeviceKeys() { if (!state.deviceKeyPair || !state.localDb || !state.user || !state.device) throw new Error('This device is not ready for a safe key rotation.'); if (!await askConfirmation({ title: 'Rotate this device’s encryption keys?', message: 'The current signed-in device will generate fresh ECDH encryption keys and prove continuity with its separate signing identity. Rotation is blocked while any old-key ciphertext is still queued or an explicit history sync is active. Existing locally decrypted history and fingerprint-namespaced ratchet state are retained.', confirmLabel: 'Rotate keys', danger: true })) return; const storageKey = `serein:ecdh-p256:v1:${state.user.id}:${state.device.id}`, readTx = state.localDb.transaction('keys', 'readonly'), row = await idbRequest(readTx.objectStore('keys').get(storageKey)); await idbDone(readTx); if (!row?.signingPrivateKey) throw new Error('The device signing identity is unavailable; no continuity proof can be made.'); const first = await window.SereinDeviceCrypto.generateDeviceKeyPair(), second = await window.SereinDeviceCrypto.generateDeviceKeyPair(), nextFingerprint = await window.SereinDeviceCrypto.fingerprintDeviceKeyBundle(first.publicJwk, second.publicJwk), timestamp = Math.floor(Date.now() / 1000), epoch = (Number(state.deviceKeyPair.keyEpoch) || 1) + 1, proof = await window.SereinDeviceCrypto.signDeviceKeyRotation(row.signingPrivateKey, state.user.id, state.device.id, state.deviceKeyFingerprint, nextFingerprint, timestamp, epoch), reply = await api('/api/v1/device-key', { method: 'PUT', body: JSON.stringify({ algorithm: 'ECDH-P256', public_key: { kty: first.publicJwk.kty, crv: first.publicJwk.crv, x: first.publicJwk.x, y: first.publicJwk.y }, layer2_public_key: { kty: second.publicJwk.kty, crv: second.publicJwk.crv, x: second.publicJwk.x, y: second.publicJwk.y }, ratchet_version: 3, signing_public_key: row.signingPublicJwk, key_epoch: epoch, rotation_proof: proof, rotation_timestamp: timestamp }) }); if (reply.fingerprint !== nextFingerprint || Number(reply.key_epoch) !== epoch) throw new Error('Server did not confirm the exact signed key rotation.'); const oldFingerprint = state.deviceKeyFingerprint, retiredKey = `serein:retired-device-keys:${state.user.id}:${state.device.id}:${epoch - 1}`, writeTx = state.localDb.transaction('keys', 'readwrite'), store = writeTx.objectStore('keys'); store.put({ ...row, key: retiredKey, retiredAt: Date.now(), retiredFingerprint: oldFingerprint }); const updated = { ...row, privateKey: first.privateKey, publicJwk: first.publicJwk, layer2PrivateKey: second.privateKey, layer2PublicJwk: second.publicJwk, keyEpoch: epoch, ratchetVersion: 3 }; store.put(updated); const entries = await idbRequest(store.getAll()); const retired = entries.filter(item => String(item.key).startsWith(`serein:retired-device-keys:${state.user.id}:${state.device.id}:`)).sort((a, b) => (a.retiredAt || 0) - (b.retiredAt || 0)); for (const item of retired.slice(0, Math.max(0, retired.length - 8))) store.delete(item.key); await idbDone(writeTx); state.deviceKeyPair = { privateKey: first.privateKey, publicJwk: first.publicJwk, layer2PrivateKey: second.privateKey, layer2PublicJwk: second.publicJwk, signingPrivateKey: row.signingPrivateKey, signingPublicJwk: row.signingPublicJwk, keyEpoch: epoch }; state.deviceKeyFingerprint = nextFingerprint; state.conversationKeys.clear(); await refreshContacts(); await refreshDevices(); toast('Encryption keys rotated with a signed continuity proof. Old ratchet snapshots remain namespaced to the prior fingerprint.'); }
  function chunkHistoryRecords(items) { const batches = []; let batch = []; for (const item of items) { const candidate = [...batch, item], size = new TextEncoder().encode(JSON.stringify(candidate)).length; if (size > 300 * 1024 && batch.length) { batches.push(batch); batch = [item]; } else batch = candidate; if (new TextEncoder().encode(JSON.stringify(batch)).length > 480 * 1024) throw new Error('A single history record exceeds the safe batch limit.'); } if (batch.length) batches.push(batch); if (batches.length > 128) throw new Error('History exceeds the 128-batch transfer limit; split the history with a supported bounded export first.'); return batches; }
  async function sendHistorySync(request) { if (!await askConfirmation({ title: 'Sync everything to this child device?', message: 'This sends this browser’s locally stored, decrypted timeline entries in batches encrypted to the requesting child device. Ratchet snapshots, settings, keys, and attachment bytes are excluded. The server relays ciphertext for up to 24 hours and does not archive it.', confirmLabel: 'Sync history' })) return; if (!state.deviceKeyPair || !state.localKey) throw new Error('Unlock this device’s encrypted local history first.'); await syncMessageDeletions(); const directory = await api('/api/v1/device-keys'); if (directory.main_device_id !== state.device.id) throw new Error('Only the currently designated main device can send history.'); const target = (directory.devices || []).find(row => row.device_id === request.child_device_id); if (!target) throw new Error('The requesting child device no longer has an active key.'); await trustSelfSyncDevice(target); const messages = await loadAccountLocalMessagesStrict(); if (messages.length > 100000) throw new Error('The local history exceeds the explicit sync record cap.'); const normalized = messages.map(item => { if (!validHistoryMessageId(item.id, item.payload)) throw new Error('A local message identifier is invalid for history sync.'); return { id: item.id, conversation_id: item.conversationId, created_at: item.createdAt, status: item.status, payload: item.payload }; }), batches = chunkHistoryRecords(normalized), count = Math.max(1, batches.length); for (let index = 0; index < count; index++) { const rows = batches[index] || [], payload = JSON.stringify({ schema_version: 1, account_id: state.user.id, main_device_id: state.device.id, child_device_id: request.child_device_id, request_id: request.id, batch_index: index, batch_count: count, messages: rows }), key = await window.SereinDeviceCrypto.deriveHistorySyncKey(state.deviceKeyPair.privateKey, state.user.id, state.device.id, request.child_device_id, target.public_key, state.device.id, request.child_device_id, request.id, index, count), envelope = await window.SereinDeviceCrypto.encryptHistorySyncBatch(key, payload, state.user.id, state.device.id, request.child_device_id, request.id, index, count), ciphertextJson = stableJsonStringify(envelope), digest = await window.SereinDeviceCrypto.sha256Hex(new TextEncoder().encode(ciphertextJson)); await api(`/api/v1/history-sync/requests/${request.id}/batches`, { method: 'POST', body: JSON.stringify({ batch_index: index, batch_count: count, ciphertext_json: ciphertextJson, digest }) }); } await refreshHistorySyncPanel(); toast(`Sent ${messages.length} history record${messages.length === 1 ? '' : 's'} in ${count} encrypted batch${count === 1 ? '' : 'es'}. The child must import them explicitly.`); }
  async function receiveHistorySync(request) { if (!state.deviceKeyPair || !state.localKey) throw new Error('Unlock this device’s encrypted local history first.'); const directory = await api('/api/v1/device-keys'); if (directory.main_device_id !== request.main_device_id) throw new Error('The source is no longer the designated main device.'); const main = (directory.devices || []).find(row => row.device_id === request.main_device_id); if (!main) throw new Error('The main device key is unavailable.'); await trustSelfSyncDevice(main); const response = await api(`/api/v1/history-sync/requests/${request.id}/batches`); if (response.status !== 'ready' || !Array.isArray(response.batches) || response.batches.length !== response.batch_count) throw new Error('The complete history batch set is not ready.'); const all = []; for (const batch of response.batches) { if (batch.batch_count !== response.batch_count || batch.batch_index < 0 || batch.batch_index >= response.batch_count) throw new Error('History-sync batch sequence is inconsistent.'); const canonical = stableJsonStringify(batch.ciphertext), digest = await window.SereinDeviceCrypto.sha256Hex(new TextEncoder().encode(canonical)); if (digest !== batch.digest) throw new Error('History-sync ciphertext digest mismatch.'); const key = await window.SereinDeviceCrypto.deriveHistorySyncKey(state.deviceKeyPair.privateKey, state.user.id, state.device.id, request.main_device_id, main.public_key, request.main_device_id, state.device.id, request.id, batch.batch_index, batch.batch_count), clear = await window.SereinDeviceCrypto.decryptHistorySyncBatch(key, batch.ciphertext, state.user.id, request.main_device_id, state.device.id, request.id, batch.batch_index, batch.batch_count), payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clear)); if (payload.schema_version !== 1 || payload.account_id !== state.user.id || payload.main_device_id !== request.main_device_id || payload.child_device_id !== state.device.id || payload.request_id !== request.id || payload.batch_index !== batch.batch_index || payload.batch_count !== batch.batch_count || !Array.isArray(payload.messages)) throw new Error('History batch account, source, destination or schema validation failed.'); all.push(...payload.messages); } if (all.length > 100000) throw new Error('History import exceeds the safe record cap.'); await syncMessageDeletions(); const existingRows = new Map((await loadAccountLocalMessages()).map(row => [row.id, row])); let added = 0; for (const item of all) { if (item && await isLocalMessageDeleted(item.id)) continue; if (!item || !validHistoryMessageId(item.id, item.payload) || typeof item.conversation_id !== 'string' || !UUID_RE.test(item.conversation_id) || typeof item.created_at !== 'string' || !Number.isFinite(Date.parse(item.created_at)) || !item.payload || typeof item.payload !== 'object' || Array.isArray(item.payload) || !['pending', 'accepted', 'sent', 'delivered', 'read', 'received', 'expired'].includes(item.status)) throw new Error('A transferred history record failed schema validation; nothing has been acknowledged.'); const previous = existingRows.get(item.id); if (previous) { if (previous.conversationId !== item.conversation_id || previous.createdAt !== item.created_at || stableJsonStringify(previous.payload) !== stableJsonStringify(item.payload)) throw new Error(`History conflict for message ${item.id}; conflicting local history was preserved.`); continue; } await storeLocalMessage(item.conversation_id, item.id, item.payload, item.status, item.created_at); existingRows.set(item.id, item); added++; } await api(`/api/v1/history-sync/requests/${request.id}/ack`, { method: 'POST', body: '{}' }); await loadLocalTimeline(); if (state.selected) renderSelectedConversation(); await refreshHistorySyncPanel(); toast(`Imported ${added} missing history record${added === 1 ? '' : 's'}. Local ratchet state was not changed; attachments remain references.`); }
  async function purgeDeletedAccountLocalData(userId) {
    const db = state.localDb; if (!db) return; const tx = db.transaction(['keys', 'messages', 'meta'], 'readwrite'), done = idbDone(tx), keyStore = tx.objectStore('keys'), messageStore = tx.objectStore('messages'), metaStore = tx.objectStore('meta');
    const eraseCursor = (request, shouldDelete) => { request.onerror = () => tx.abort(); request.onsuccess = event => { const cursor = event.target.result; if (!cursor) return; if (shouldDelete(cursor.key, cursor.value)) cursor.delete(); cursor.continue(); }; };
    eraseCursor(keyStore.openCursor(), key => String(key) === userId || String(key).startsWith(`serein:ecdh-p256:v1:${userId}:`) || String(key).startsWith(`serein:retired-device-keys:${userId}:`));
    eraseCursor(messageStore.index('accountKey').openCursor(IDBKeyRange.only(userId)), () => true);
    eraseCursor(metaStore.openCursor(), key => String(key).startsWith(`${userId}:`));
    await done;
  }
  async function submitAccountDeletion(event) {
    event.preventDefault(); const status = $('deleteAccountStatus'), submit = $('deleteAccountSubmit');
    if (state.restoreJob) { status.textContent = 'Wait for the active backup restore to finish first.'; status.className = 'connection-status error'; return; }
    if ($('deleteAccountPhrase').value !== 'DELETE') { status.textContent = 'Type DELETE exactly to confirm.'; status.className = 'connection-status error'; return; }
    submit.disabled = true; status.textContent = 'Deleting account and revoking server access…'; status.className = 'connection-status'; let localDataCleared = false;
    try {
      const password = $('deleteAccountPassword').value; $('deleteAccountPassword').value = ''; await api('/api/v1/me', { method: 'DELETE', body: JSON.stringify({ password }) });
      try { await purgeDeletedAccountLocalData(state.user.id); localDataCleared = true; try { localStorage.removeItem(metaKey()); localStorage.removeItem('serein.stable-device-id.v1'); } catch { } } catch (error) { console.warn('Local account data could not be fully removed', error); }
      $('deleteAccountDialog').close(); $('deleteAccountPassword').value = ''; $('deleteAccountPhrase').value = '';
      await disconnect({ accountAlreadyDeleted: true });
      if (!localDataCleared) toast('Account deleted and server access revoked; some local browser data could not be cleared. Clear this browser’s site data.');
    } catch (error) { status.textContent = error.message || 'Account deletion could not be confirmed. Check your sign-in state before retrying.'; status.className = 'connection-status error'; submit.disabled = false; }
  }
  async function disconnect({ requireServerRevocation = false, accountAlreadyDeleted = false } = {}) {
    if (state.restoreJob) { toast('Please wait for the active backup restore to finish before signing out.'); return false; } if (state.signingOut) return false;
    await closeCallSession();
    clearCallPreview();
    state.signingOut = true;
    let serverRevoked = accountAlreadyDeleted; if (!accountAlreadyDeleted) try { const result = await api('/api/v1/auth/logout', { method: 'POST', body: '{}' }); serverRevoked = result?.ok === true && result?.device_revoked === true; } catch { }
    if (requireServerRevocation && !serverRevoked) { state.signingOut = false; return false; }
    forgetSavedSession();
    clearInterval(state.resendTimer); state.resendTimer = 0; state.resendUntil = 0; state.authMode = 'signin';
    clearTimeout(state.reconnectTimer); state.reconnectTimer = 0; clearInterval(state.heartbeatTimer);
    clearInterval(state.deletionSyncTimer); state.deletionSyncTimer = 0; state.selectedMessages.clear(); clearComposerAttachment(); clearMessageMediaCache(); state.socket?.close(1000, 'user sign out'); state.socket = null; state.user = null; state.device = null; state.localKey = null; state.deviceKeyPair = null; state.deviceKeyFingerprint = ''; state.conversationKeys.clear(); state.peerKeyState = ''; state.selected = null; state.contacts = []; state.contactsLoaded = false; state.archivedContacts = []; state.contactRequests = []; state.requestsLoaded = false; state.blocks = []; state.devices = []; state.messages = {}; state.localDb?.close(); state.localDb = null; state.drafts = {}; el.messageInput.value = ''; updateComposerCounter(); state.seenIds.clear(); state.pendingSends.clear(); state.completedGifAutoplay.clear(); syncUnreadIndicators();
    el.login.classList.remove('hidden'); el.app.classList.add('hidden'); el.app.classList.remove('chat-open'); $('authForm').classList.remove('hidden'); $('authTabs').classList.remove('hidden'); $('authNotice').classList.remove('hidden'); setSessionRestoreNotice(SIGNIN_NOTICE_TITLE, SIGNIN_NOTICE_TEXT); $('restoreSessionRetry').disabled = false; $('verificationPanel').classList.add('hidden'); authMode('signin'); $('conversation').classList.add('hidden'); $('settings').classList.add('hidden');
    toast(accountAlreadyDeleted ? 'Account deleted.' : 'Signed out. Local encrypted message history remains on this device.'); return serverRevoked;
  }
  function setSessionRestoreNotice(title, message, { retry = false } = {}) { $('authNoticeTitle').textContent = title; $('authNoticeText').textContent = message; $('restoreSessionRetry').classList.toggle('hidden', !retry); }
  async function restoreSession() {
    if (state.sessionRestoreInProgress) return;
    const retryButton = $('restoreSessionRetry');
    if (!hasSavedSessionHint()) {
      retryButton.disabled = false; $('authForm').classList.remove('hidden'); $('authTabs').classList.remove('hidden'); $('authNotice').classList.add('visible');
      setSessionRestoreNotice(SIGNIN_NOTICE_TITLE, SIGNIN_NOTICE_TEXT); return;
    }
    state.sessionRestoreInProgress = true; sessionCurtain.show(); retryButton.disabled = true;
    $('authForm').classList.add('hidden'); $('authTabs').classList.add('hidden'); $('authNotice').classList.add('visible');
    setSessionRestoreNotice('Restoring your session…', 'Checking this browser’s saved secure session.');
    let account;
    try {
      account = await window.SereinSessionRestore.fetchAccount(() => api('/api/v1/me', { cache: 'no-store' }), { onRetry: attempt => setSessionRestoreNotice('Reconnecting to your session…', `The account service did not respond. Retrying (${attempt}/2)…`) });
    } catch (error) {
      state.sessionRestoreInProgress = false; retryButton.disabled = false;
      $('authForm').classList.remove('hidden'); $('authTabs').classList.remove('hidden');
      if (error?.status === 401) { forgetSavedSession(); setSessionRestoreNotice(SIGNIN_NOTICE_TITLE, SIGNIN_NOTICE_TEXT); }
      else { setSessionRestoreNotice('Could not confirm your saved session', 'Your session has not been cleared. Check the connection and retry, or sign in again.', { retry: true }); }
      sessionCurtain.hide(); return;
    }
    state.user = account.user; state.device = account.device; rememberSavedSession(); try { localStorage.setItem('serein.stable-device-id.v1', account.device.id); } catch { } state.name = account.user.display_name; state.identity = account.user.username;
    try { await initializeLocalStore(); } catch (error) { toast(`Local encrypted storage unavailable: ${error.message}`); }
    try { await ensureDeviceKeyEnrollment(); } catch (keyError) { state.deviceKeyPair = null; state.deviceKeyFingerprint = ''; toast(`Device key setup is incomplete; encrypted sending is unavailable: ${keyError.message}`); }
    sessionCurtain.show('Preparing Serein', 'Opening your encrypted local history and checking account data…'); await loadAccountSettings(); await loadArchivedContacts(); await showAccountApp(); state.sessionRestoreInProgress = false; retryButton.disabled = false; sessionCurtain.hide();
  }
  let callReadinessMode = 1;
  let callPreviewState = null;
  let activeCallState = null;
  let callLifecycle = null;
  let callRejoinSession = null;
  let callLifecycleCallId = null;
  let callDurationTimer = 0;
  /**
   * The call stage's visual phase. It is derived from call state, never set by hand, and it
   * drives the one thing a person looks for first: whether the line is up. A call screen that
   * says "CALLING" while audio flows (or "CONNECTED" while it does not) is worse than no
   * label at all, so every branch below is a fact the transport or the lifecycle established.
   */
  function callStagePhase() {
    if (!activeCallState) return callPreviewState ? 'ready' : 'idle';
    if (callLifecycle?.phase === 'reconnecting') return 'reconnecting';
    if (callRoomSession?.committed) return 'connecting'; // Room-wide media readiness is not yet proven.
    if (callLifecycle?.phase === 'connected') return 'connected';
    const status = String(activeCallState.status || '');
    if (/DECLINED/.test(status)) return 'declined';
    if (/ENDED|LEFT|EXPIRED|FAILED|REJECTED|TERMINATED/.test(status)) return 'ended';
    if (/RINGING/.test(status)) return 'ringing';
    if (/CALLING/.test(status)) return 'calling';
    return 'connecting';
  }
  function paintCallStagePhase() {
    const shell = $('callReadinessDialog')?.querySelector('.call-preview-shell');
    if (!shell) return;
    const phase = callStagePhase();
    shell.dataset.callPhase = phase;
    const security = $('callSecurityLabel');
    if (security) {
      const inRoom = !!callRoomSession?.committed;
      const hasVideo = activeCallState?.mediaMode === 2 && (activeCallState?.videoProfile === 1 || callRoomMedia?.videoProfile === 1);
      security.textContent = phase === 'connected'
        ? (inRoom ? (hasVideo ? 'Sender-key encrypted group video & audio' : 'Sender-key encrypted group audio') : (hasVideo ? 'Encrypted video & audio on this device pair' : 'Encrypted audio on this device pair'))
        : phase === 'reconnecting'
          ? 'Reconnecting · media paused'
          : activeCallState?.endpointSetupVerified ? 'Encryption keys verified' : activeCallState ? 'Securing connection…' : 'Encryption begins after answer';
    }
    // The accessible name of the stage follows the phase too: a screen reader must not read
    // "Call" while the call is ringing.
    const label = $('callPreviewStatus');
    if (label && !label.textContent) label.textContent = 'CALL NOT STARTED';
    const end = $('callPreviewEnd');
    if (end) end.setAttribute('aria-label', activeCallState ? 'End call' : 'Close call');
    const close = $('callReadinessClose');
    if (close) {
      close.hidden = !!activeCallState;
      close.setAttribute('aria-label', activeCallState ? 'Minimize call' : 'Close call');
    }
    const answer = $('callStartControl');
    if (answer && !activeCallState) answer.textContent = 'Start call';
  }
  /** The dock shows what a phone shows: the controls that can act now, and an end button. */
  function paintCallDock() {
    const mute = $('callPreviewMute');
    const camera = $('callPreviewCamera');
    const speaker = $('callPreviewSpeaker');
    const answer = $('callStartControl');
    const audio = $('callAudioStart');
    const live = !!activeCallState;
    $('callActiveDock').hidden = !live;
    $('callPreviewMode').hidden = true;
    $('callPreviewMinimize').hidden = !live;
    const closeBtn = $('callReadinessClose');
    if (closeBtn) closeBtn.hidden = live;
    const roomReady = !!(window.SereinCore?.roomCallAvailable && window.SereinCallRoomSession?.create);
    const canAdd = !!(live && callStagePhase() === 'connected' && !activeCallState.ending && roomReady);
    $('callHeaderAddPerson').disabled = !canAdd;
    $('callHeaderAddPerson').title = canAdd
      ? 'Add an accepted contact to this call'
      : (roomReady ? 'Connect the call before adding someone' : 'Adding people requires the rebuilt shared WASM core with room exports');
    const addBtn = $('callAddPerson');
    if (addBtn) { addBtn.hidden = !canAdd; addBtn.disabled = !canAdd; }
    const end = $('callPreviewEnd');
    if (end) end.hidden = !live;
    if (answer) { answer.hidden = live; }
    if (audio) {
      // Encrypted audio starts automatically once endpoint keys and hub admission verify.
      // Show this button only if auto-start failed so the user can retry; never duplicate End call.
      const showRetry = !!(live && activeCallState?.audioStartFailed && !callAudioSession?.started && !callRoomMedia?.started);
      audio.hidden = !showRetry;
    }
    if (mute) mute.hidden = !live;
    if (camera) {
      camera.hidden = !live;
      // The camera control is real for a video-mode call whose endpoint handshake negotiated
      // kind 2 (or a Web-only VP8 room), AND on a connected 1:1 audio-only call it offers a
      // fresh encrypted video-call switch carrying the call timer forward.
      const inRoom = !!callRoomSession?.committed;
      const canSwitchAudioToVideo = !inRoom && activeCallState?.mediaMode === 1
        && callLifecycle?.phase === 'connected' && !activeCallState.ending;
      const videoCall = inRoom
        ? (callRoomMedia?.videoProfile === 1 && callLifecycle?.phase === 'connected' && !activeCallState.ending)
        : (activeCallState?.mediaMode === 2 && activeCallState.endpointSetupVerified
          && callLifecycle?.phase === 'connected' && !activeCallState.ending);
      const camOn = inRoom ? !!callRoomMedia?.cameraEnabled : !!callVideoMediaChannel?.cameraEnabled;
      camera.disabled = (!videoCall && !canSwitchAudioToVideo) || !!callVideoStarting;
      camera.setAttribute('aria-disabled', String(camera.disabled));
      camera.setAttribute('aria-pressed', String(videoCall && camOn && !callVideoStarting));
      camera.title = videoCall
        ? 'Turn the camera on or off for this call'
        : canSwitchAudioToVideo
          ? 'Switch to a fresh encrypted video call (keeps call timer)'
          : (inRoom ? 'Group video is enabled only for Web-only VP8 rooms' : 'Video is not negotiated on this call');
      camera.setAttribute('aria-label', videoCall
        ? (camOn ? 'Camera on. Turn the camera off' : 'Camera off. Turn the camera on')
        : canSwitchAudioToVideo
          ? 'Switch to video call'
          : 'Camera, unavailable on this call');
      const camSvg = camera.querySelector('svg');
      if (camSvg) {
        camSvg.innerHTML = (videoCall && camOn && !callVideoStarting)
          ? '<rect x="3" y="6" width="12" height="12" rx="3"/><path d="M15 10.5 21 7v10l-6-3.5z"/>'
          : '<rect x="3" y="6" width="12" height="12" rx="3"/><path d="M15 10.5 21 7v10l-6-3.5zM3 3l18 18"/>';
      }
      const modeToggle = $('callPreviewModeToggle');
      if (modeToggle) {
        modeToggle.hidden = !canSwitchAudioToVideo;
        modeToggle.disabled = !canSwitchAudioToVideo;
      }
    }
    if (speaker) speaker.hidden = !live;
    const shell = $('callReadinessDialog')?.querySelector('.call-preview-shell');
    if (shell) {
      const videoLive = !!(live && activeCallState?.mediaMode === 2 && (callVideoMediaChannel || callRoomMedia?.videoProfile));
      shell.dataset.videoLive = String(videoLive);
      shell.dataset.groupCall = String(callStageParticipants().length > 2);
      if (videoLive && callLifecycle?.phase === 'connected') wakeCallChrome(false);
      else stopCallChromeDim();
    }
    if ($('callPreviewMessageDock')) $('callPreviewMessageDock').hidden = live;
  }
  let callChromeIdleTimer = 0;
  function stopCallChromeDim() {
    if (callChromeIdleTimer) { clearTimeout(callChromeIdleTimer); callChromeIdleTimer = 0; }
    const shell = $('callReadinessDialog')?.querySelector('.call-preview-shell');
    if (shell) shell.dataset.chromeDim = 'false';
  }
  function wakeCallChrome(resetOnly = true) {
    const shell = $('callReadinessDialog')?.querySelector('.call-preview-shell');
    if (!shell || shell.dataset.videoLive !== 'true' || callLifecycle?.phase !== 'connected') {
      stopCallChromeDim();
      return;
    }
    if (resetOnly || shell.dataset.chromeDim === 'true') shell.dataset.chromeDim = 'false';
    if (callChromeIdleTimer) clearTimeout(callChromeIdleTimer);
    callChromeIdleTimer = setTimeout(() => {
      callChromeIdleTimer = 0;
      const cur = $('callReadinessDialog')?.querySelector('.call-preview-shell');
      if (cur && cur.dataset.videoLive === 'true' && callLifecycle?.phase === 'connected'
        && $('callStageMorePanel')?.hidden !== false) {
        cur.dataset.chromeDim = 'true';
      }
    }, 3500);
  }
  function shortCallHeaderLabel(label) {
    const upper = String(label || '').toUpperCase();
    if (!upper) return 'Call';
    if (upper.startsWith('CONNECTED')) return 'Connected';
    if (upper.startsWith('RINGING')) return 'Ringing…';
    if (upper.startsWith('CALLING')) return 'Calling…';
    if (upper.startsWith('RECONNECTING')) return 'Reconnecting…';
    if (upper.startsWith('INVITING')) return 'Inviting…';
    if (upper.startsWith('LOCAL MEDIA READY')) return 'Connecting…';
    if (upper.startsWith('CONNECTING') || upper.startsWith('ENCRYPTED AUDIO STARTING')) return 'Connecting…';
    if (upper.startsWith('ENDPOINT SETUP') || upper.startsWith('WAITING')) return 'Connecting…';
    if (upper.startsWith('GROUP KEYS COMMITTED')) return 'Group call';
    if (upper.startsWith('CALL ENDED')) return 'Call ended';
    if (upper.startsWith('CALL FAILED') || upper.startsWith('CALL SETUP FAILED')) return 'Call failed';
    if (upper.startsWith('CALL NOT STARTED')) return 'Ready to call';
    return label.split('·')[0].trim();
  }
  function shortCallSubtitle(label, detail) {
    const upper = String(label || '').toUpperCase();
    if (upper.startsWith('CONNECTED')) {
      if (callMuted) return 'Microphone muted';
      return activeCallState?.mediaMode === 2 ? 'Encrypted video & audio' : 'End-to-end encrypted audio';
    }
    if (upper.startsWith('RINGING')) return 'Waiting for answer…';
    if (upper.startsWith('CALLING')) return 'Reaching device…';
    if (upper.startsWith('RECONNECTING')) return 'Restoring connection…';
    if (upper.startsWith('CONNECTING') || upper.startsWith('ENCRYPTED AUDIO STARTING')) return 'Setting up encrypted call…';
    return detail || '';
  }
  let callReconnectTimer = 0;
  /** At most one verified peer reconnect proof that arrived before the local attempt. */
  let pendingCallRejoinProof = null;
  let callMuted = false;
  let incomingCallState = null;
  let pendingMicrophonePrompt = null;
  let callSessionTransport = null;
  let callSessionControl = null;
  let callControlConsumer = null;
  let callHandshakeCoordinator = null;
  let callHandshakeCallId = null;
  let callSessionConnectPromise = null;
  let openingCallTransport = null;
  let callAudioSession = null;
  let callRoomSession = null;
  let callRoomMedia = null;
  let callRoomRelayNonce = null;
  // The web video plane for the current call. Its modules were shipped in 0.5.82-dev and were
  // never constructed from this page, so "video is unavailable" was true for a reason that had
  // nothing to do with the code being wrong — nothing called it. It is constructed here, only
  // for a video-mode call whose endpoint handshake negotiated media kind 2, and it reports
  // itself off unless the browser has a camera path, an encoder and a 2D canvas.
  let callVideoMediaChannel = null;
  let callVideoStarting = null;
  let callRemoteVideoTimeout = 0;
  // One evidence ledger per call: what actually arrived and actually decoded, counted per
  // media kind. The stage asks this, never a bare `true`/`false`, so "video is available"
  // means "a peer video frame decoded recently" and nothing weaker.
  let callMediaEvidence = globalThis.SereinCallMediaEvidence?.create?.({}) || null;
  function resetCallMediaEvidence() { callMediaEvidence?.reset(); }
  // Facts reported by the native QUIC/MOQT companion about the media plane. The
  // companion never decides readiness; it reports what it actually moved so the
  // client can prove its readiness verdict is not ahead of the real pipeline.
  let callCompanionReceivedObjects = null;
  let callDecodedInboundFrames = 0;
  /** Mutual media-readiness attempt for the current call (shared-core state machine). */
  let callMediaReadiness = null;
  let pendingCallMediaDeclaration = null;
  const callDeadlines = window.SereinCallDeadlines?.create({
    onExpire: async ({ callId, phase }) => {
      if (phase === 'ringing') {
        if (activeCallState?.callId === callId) {
          const call = activeCallState, control = callSessionControl;
          if (call.ending) return;
          call.ending = true;
          stopCallVideoPlane();
          stopCallMediaReadiness();
          releaseCallLifecycle('ring_timeout');
          stopCallDuration();
          const peerDeviceId = callPeerDeviceId(call);
          if (callAudioSession) { const audio = callAudioSession; callAudioSession = null; await audio.stop().catch(() => { }); }
          if (activeCallState !== call) return;
          clearCallHandshake(call.callId);
          try { if (control && control === callSessionControl) { if (call.isCaller) await control.endCall({ callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: peerDeviceId }); else await control.leaveCall({ callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: peerDeviceId }); } } catch { }
          if (activeCallState !== call) return;
          activeCallState = null;
          renderCallPreviewMinibar();
          $('callStartControl').textContent = 'Start call request'; $('callStartControl').disabled = false;
          $('callPreviewAudio').disabled = false; $('callPreviewVideo').disabled = false;
          showCallTerminal({ title: 'CALL EXPIRED', reason: 'No eligible device answered within 120 seconds. Local media and the shared call lifecycle were stopped, and a signed hub end/leave request was sent when the session was available.', canRetry: true, contactId: call.contactId, mediaKind: call.mediaMode || 1 });
        } else if (incomingCallState?.call_id === callId) {
          stopIncomingRingtone('ring_deadline'); incomingCallState = null; resetIncomingAnswerControl(); const dialog = $('callIncomingDialog'); if (dialog?.open) dialog.close();
          $('callControlStatus').textContent = 'This incoming invitation reached its 120-second ring deadline and was dismissed.';
        }
        return;
      }
      if (activeCallState?.callId === callId) {
        if (callLifecycle?.phase === 'connected' || callRoomSession?.committed) {
          callRoomSession?.abortStage();
          setActiveCallStatus('ROOM UPGRADE TIMED OUT · CALL CONTINUES', 'The invited participant did not finish setup within 60 seconds. Your current call continues.');
          return;
        }
        await failEndpointCallSetup(new Error('Authenticated endpoint setup did not complete within 60 seconds.'));
      }
    }
  });
  let incomingRingtone = null;
  function callRingtone() {
    if (incomingRingtone) return incomingRingtone;
    const factory = window.AudioContext || window.webkitAudioContext;
    if (!factory || !window.SereinCallRingtone) return null;
    try { incomingRingtone = window.SereinCallRingtone.create({ createAudioContext: () => new factory() }); } catch { incomingRingtone = null; }
    return incomingRingtone;
  }
  // A group invitation disables Answer; every dismissal must restore the control so a
  // later one-to-one invitation is always answerable.
  function resetIncomingAnswerControl() {
    const button = $('callAnswerIncoming');
    if (button) {
      button.disabled = false;
      button.title = 'Answer this call with audio';
    }
    const videoBtn = $('callAnswerIncomingVideo');
    if (videoBtn) {
      videoBtn.disabled = true;
      videoBtn.setAttribute('aria-disabled', 'true');
      videoBtn.title = 'Video answer requires a compatible incoming video call.';
    }
  }

  function startIncomingRingtone() {
    const ringtone = callRingtone();
    if (!ringtone) return;
    ringtone.start().then(result => {
      if (result.audible) return;
      if (result.reason === 'blocked' && incomingCallState) { $('incomingCallStatus').textContent = 'Incoming hub-routed invitation. This browser blocked ring audio until you interact with the page, so answer or decline to continue; no media is ready.'; }
    }).catch(() => { });
  }
  function stopIncomingRingtone(reason = 'stopped') {
    if (!incomingRingtone) return;
    try { incomingRingtone.stop(reason); } catch { }
  }
  // Gentle classic dual-tone outgoing ringback (440 + 480 Hz, 1.2s on / 2.8s off,
  // soft gain, 120s max cap). Only plays while waiting for the peer to answer.
  let outgoingRingbackCtx = null;
  let outgoingRingbackTimer = null;
  let outgoingRingbackStopTimer = null;
  function stopOutgoingRingback() {
    if (outgoingRingbackTimer) { clearInterval(outgoingRingbackTimer); outgoingRingbackTimer = null; }
    if (outgoingRingbackStopTimer) { clearTimeout(outgoingRingbackStopTimer); outgoingRingbackStopTimer = null; }
    if (outgoingRingbackCtx) {
      try { outgoingRingbackCtx.close().catch(() => { }); } catch { }
      outgoingRingbackCtx = null;
    }
  }
  function scheduleOutgoingRingbackBurst(ctx) {
    if (!ctx || ctx.state !== 'running') return;
    const start = ctx.currentTime + 0.04;
    for (const freq of [440, 480]) {
      try {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, start);
        gain.gain.setValueAtTime(0, start);
        gain.gain.linearRampToValueAtTime(0.032, start + 0.04);
        gain.gain.setValueAtTime(0.032, start + 1.15);
        gain.gain.linearRampToValueAtTime(0, start + 1.22);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(start);
        osc.stop(start + 1.25);
      } catch { /* ringback must never break the call flow */ }
    }
  }
  function startOutgoingRingback() {
    if (outgoingRingbackTimer) return;
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (typeof Ctor !== 'function') return;
    try {
      const ctx = new Ctor();
      outgoingRingbackCtx = ctx;
      const begin = () => {
        if (outgoingRingbackCtx !== ctx || ctx.state !== 'running') return;
        scheduleOutgoingRingbackBurst(ctx);
        outgoingRingbackTimer = setInterval(() => scheduleOutgoingRingbackBurst(ctx), 4000);
        outgoingRingbackStopTimer = setTimeout(() => stopOutgoingRingback(), 120_000);
      };
      if (ctx.state === 'suspended' && typeof ctx.resume === 'function') {
        ctx.resume().then(begin).catch(() => { });
      } else {
        begin();
      }
    } catch { stopOutgoingRingback(); }
  }
  function localDevicePlatform() {
    const current = state.devices.find(device => device && device.current);
    return (current?.platform || state.device?.platform || 'web').toLowerCase();
  }
  const peerCallPlatforms = new Map();
  const peerCallVideoCaps = new Map();
  function platformCodeFor(value) {
    const text = String(value || '').trim().toLowerCase();
    if (text === 'ios' || text === 'ipados') return 3;
    if (text === 'android') return 2;
    if (text === 'web' || text === 'browser') return 1;
    return 0;
  }
  let callSessionGeneration = 0;
  let closingCallPreviewProgrammatically = false;
  let callTerminalState = null;
  let terminalCloseTimer = 0;
  /**
   * Terminal call screen: an explicit end/expiry always leaves the user with a
   * truthful reason and either a retry path ("Call again") or a plain dismissal.
   * Brief variants (failed outbound attempt, ring timeout) auto-dismiss so the
   * chat is usable again without a stuck dialog.
   */
  /**
   * How long a finished call stays on screen before returning to the chat.
   *
   * A decline is over in a second, but closing the instant it arrives reads as a glitch: the
   * caller never sees why the call stopped. The window is 8 s by default, never shorter than
   * 5 s and never longer than 40 s, so the screen is readable without holding the chat hostage.
   */
  const CALL_TERMINAL_MIN_MS = 5000;
  const CALL_TERMINAL_DEFAULT_MS = 8000;
  const CALL_TERMINAL_MAX_MS = 40000;
  function callTerminalHoldMs(severity) {
    // A failure the caller must act on (retry) holds the full window; a plain "declined" or
    // "ended" is read once and dismissed sooner, but never before the minimum.
    const base = severity === 'failed' ? CALL_TERMINAL_MAX_MS : CALL_TERMINAL_DEFAULT_MS;
    return Math.min(CALL_TERMINAL_MAX_MS, Math.max(CALL_TERMINAL_MIN_MS, base));
  }
  function showCallTerminal({ title = 'CALL ENDED', reason, canRetry = false, contactId = null, mediaKind = 1, brief = false, holdMs = null } = {}) {
    stopOutgoingRingback();
    callTerminalState = { contactId, mediaKind, canRetry, reason };
    const block = $('callTerminal');
    $('callTerminalTitle').textContent = title;
    $('callTerminalReason').textContent = reason || '';
    $('callTerminalRetry').hidden = !canRetry;
    $('callTerminalRetry').disabled = !canRetry || !contactId;
    $('callTerminalCancel').textContent = canRetry ? 'Cancel' : 'Close';
    // The terminal screen is drawn on the same clock as any other finished call.
    const end = $('callPreviewEnd');
    if (end && end.hidden) end.hidden = false;
    setCallMorePanel(false);
    for (const id of ['callPreviewAudio', 'callPreviewVideo', 'callStartControl', 'callAudioStart', 'callPreviewEnd', 'callPreviewMute', 'callPreviewMessage', 'callPreviewMessageDock', 'callPreviewSpeaker', 'callPreviewCamera', 'callPreviewMoreDock', 'callPreviewMore', 'callPreviewMinimize', 'callControlStatus']) {
      const el = $(id); if (el) { el.hidden = true; }
    }
    for (const id of ['callActiveDock', 'callHeaderAddPerson', 'callPreviewTime', 'callVideoStage']) {
      const el = $(id); if (el) { el.hidden = true; }
    }
    const secLine = $('callSecurityLabel')?.closest('.call-stage-security');
    if (secLine) secLine.hidden = true;
    const shell = $('callReadinessDialog')?.querySelector('.call-preview-shell');
    if (shell) shell.dataset.videoLive = 'false';
    setCallMorePanel(false);
    $('callPreviewMode')?.classList?.add('is-hidden');
    block.hidden = false;
    if (activeCallState) { activeCallState.status = title; activeCallState.detail = reason; }
    renderCallPreviewMinibar();
    if (brief) setTimeout(() => { if (callTerminalState && $('callTerminal') && !$('callTerminal').hidden) { callTerminalState = null; clearCallPreview(); } }, 1800);
    // A terminal screen that is waiting to be read closes itself after the hold window, so a
    // declined call never leaves the caller parked on a dead surface.
    const hold = holdMs === null ? callTerminalHoldMs(canRetry ? 'failed' : 'resolved') : Math.min(CALL_TERMINAL_MAX_MS, Math.max(CALL_TERMINAL_MIN_MS, holdMs));
    terminalCloseTimer = setTimeout(() => {
      if (!callTerminalState || $('callTerminal')?.hidden) return;
      callTerminalState = null;
      clearCallPreview();
    }, hold);
  }
  function hideCallTerminal() {
    if (terminalCloseTimer) { clearTimeout(terminalCloseTimer); terminalCloseTimer = 0; }
    callTerminalState = null;
    $('callTerminal').hidden = true;
    for (const id of ['callPreviewAudio', 'callPreviewEnd', 'callStartControl', 'callAudioStart', 'callPreviewMute', 'callPreviewMessage', 'callPreviewMessageDock', 'callPreviewSpeaker', 'callPreviewCamera', 'callPreviewMoreDock', 'callPreviewMore', 'callPreviewMinimize', 'callControlStatus', 'callHeaderAddPerson', 'callPreviewTime']) {
      const el = $(id); if (el) { el.hidden = false; }
    }
    const secLine = $('callSecurityLabel')?.closest('.call-stage-security');
    if (secLine) secLine.hidden = false;
    $('callPreviewVideo').hidden = false;
    paintCallStagePhase(); paintCallDock();
    $('callPreviewMode')?.classList?.remove('is-hidden');
    $('callStartControl').disabled = false;
    $('callAudioStart').disabled = true;
  }
  function renderCallPreviewMinibar() {
    const bar = $('callPreviewMinimized');
    if (!bar) return;
    const active = !!callPreviewState?.minimized && !!activeCallState && activeCallState.callId === callPreviewState.callId && activeCallState.requestSent !== false;
    bar.hidden = !active;
    if (!active) return;
    bar.setAttribute('aria-label', 'Minimized active call');
    const elapsed = callLifecycle?.connectedElapsedMs;
    const miniBadge = $('callPreviewMiniBadge');
    const miniTitle = $('callPreviewMiniTitle');
    const miniDetail = $('callPreviewMiniDetail');
    const miniResume = $('callPreviewResume');
    const miniDismiss = $('callPreviewDismiss');
    if (miniBadge) miniBadge.textContent = callStagePhase() === 'connected' ? 'Tap to return to call' : 'Call in progress';
    if (miniTitle) miniTitle.textContent = `${callPreviewState.mediaKind === 2 ? 'Video call' : 'Audio call'} · ${callPreviewState.name}`;
    if (miniDetail) {
      const miniLabel = typeof shortCallHeaderLabel === 'function' ? shortCallHeaderLabel(activeCallState.status) : activeCallState.status;
      miniDetail.textContent = `${miniLabel}${callStagePhase() === 'connected' && typeof elapsed === 'number' ? ` · ${formatCallDuration(elapsed + (activeCallState.carryElapsedMs || 0))}` : ''}`;
    }
    const miniTimer = $('callPreviewMiniTimer');
    if (miniTimer) {
      const showTimer = callStagePhase() === 'connected' && typeof elapsed === 'number';
      miniTimer.hidden = !showTimer;
      if (showTimer) miniTimer.textContent = formatCallDuration(elapsed + (activeCallState.carryElapsedMs || 0));
    }
    if (miniResume) miniResume.textContent = 'Return to call';
    if (miniDismiss) { miniDismiss.textContent = 'End'; miniDismiss.setAttribute('aria-label', 'End active call'); }
  }
  function setCallPreviewMode(mediaKind) {
    callReadinessMode = mediaKind;
    if (callPreviewState) callPreviewState.mediaKind = mediaKind;
    const audio = mediaKind === 1;
    $('callPreviewAudio').setAttribute('aria-pressed', String(audio));
    $('callPreviewVideo').setAttribute('aria-pressed', String(!audio));
    $('callPreviewModeNote').textContent = audio ? 'Audio call · microphone off' : 'Video call · camera starts after the call connects';
    renderCallVideoStage();
    $('callAddPerson').hidden = true;
    renderCallPreviewMinibar();
  }

  // ---- video call stage (0.5.82-dev) ---------------------------------------------------
  // The stage draws the real call-screen layouts — remote party full-bleed with your own window
  // in the corner, or a grid for a group — from plain call state. It is not a claim that video
  // works: no camera or encoder is verified in this build, so every remote tile is a named
  // placeholder that says NO VIDEO, and the camera control stays disabled.
  let callVideoStageView = null;
  // Paged stage state (0.5.88-dev): which page the viewer is on, whether the page follows the
  // speaker, who they pinned, and the controller that decides who is talking.
  let callStageGridPlan = null;
  let callStagePageIndex = 0;
  let callStageFollowSpeaker = true;
  let callStagePinnedIds = [];
  let callStageTracker = null;
  let callStageSpeakingTimer = null;
  let callRosterState = null;
  function callStageNow() { return typeof performance?.now === 'function' ? performance.now() : Date.now(); }
  function callSpeakerTracker() {
    if (!callStageTracker && window.SereinSpeakerTracker) callStageTracker = window.SereinSpeakerTracker.createTracker();
    return callStageTracker;
  }
  // Levels come from frames the audio session already holds, in both directions. Nothing leaves
  // the device and nothing is stored; this only decides tile order and the speaking ring.
  function noteCallAudioLevel(sample) {
    const tracker = callSpeakerTracker();
    if (!tracker || !sample) return;
    const id = sample.source === 'local'
      ? String(state.device?.id || 'self')
      : String(activeCallState?.contactId || callPreviewState?.contactId || state.selected?.id || 'peer');
    tracker.record(id, Number(sample.rms) || 0, Number(sample.atMs) || callStageNow());
    scheduleCallStageSpeaking();
  }
  function scheduleCallStageSpeaking() {
    if (callStageSpeakingTimer || !callStageTracker) return;
    // The hold and the minimum switch both expire on a clock, not on a new frame: without this
    // tick a room that went quiet would keep its last speaker forever.
    callStageSpeakingTimer = setInterval(() => {
      if (!callVideoStageView || !callStageTracker) { clearInterval(callStageSpeakingTimer); callStageSpeakingTimer = null; return; }
      renderCallVideoStage();
    }, 250);
  }
  function stopCallStageSpeaking() {
    if (callStageSpeakingTimer) clearInterval(callStageSpeakingTimer);
    callStageSpeakingTimer = null;
  }
  function callSelfUserId() {
    return String(state.account?.id || state.user?.id || '');
  }
  function callRosterParticipants() {
    if (!callRosterState || !window.SereinCallRoster) return null;
    const selfId = callSelfUserId();
    if (!selfId) return null;
    const participants = window.SereinCallRoster.toParticipants(callRosterState, {
      selfUserId: selfId,
      selfName: state.profile?.username || state.account?.username || 'You',
      contacts: state.contacts || []
    });
    // A one-person roster is just us: keep whatever the 1:1 preview shows instead.
    return participants.length > 1 ? participants : null;
  }
  function callRosterInCallIds() {
    // Everyone the hub says is in the room, plus the contact this call was started with. The
    // add-person picker must not offer to invite someone who is already there.
    const ids = new Set();
    for (const member of (callRosterState?.members || [])) { const id = String(member.id || ''); if (id) ids.add(id); }
    for (const id of [activeCallState?.contactId, callPreviewState?.contactId]) { if (id) ids.add(String(id)); }
    return [...ids].filter(Boolean);
  }
  function callStageParticipants() {
    const fromRoster = callRosterParticipants();
    if (fromRoster) return fromRoster;
    const selfName = state.profile?.username || state.account?.username || state.user?.display_name || state.user?.username || 'You';
    const selfUserId = callSelfUserId();
    const selfId = selfUserId || String(state.device?.id || 'self');
    const participants = [{ id: selfId, name: selfName, self: true }];
    const seen = new Set([selfId]);
    if (selfUserId) seen.add(selfUserId);
    if (state.device?.id) seen.add(String(state.device.id));
    // The hub roster, once a multi-party call exists, is the source of truth for who is on the
    // call. Until then this is you and the one contact in the preview.
    for (const member of (Array.isArray(activeCallState?.participants) ? activeCallState.participants : [])) {
      const id = String(member?.id ?? member?.user_id ?? '');
      if (!id || seen.has(id)) continue;
      seen.add(id);
      const match = (state.contacts || []).find(contact => String(contact?.id) === id);
      const label = match?.name || match?.username || member.name || member.username || 'Participant';
      participants.push({ id, name: String(label), muted: !!member.muted, videoLive: member.videoLive === true });
    }
    if (participants.length === 1) {
      const peerId = callPreviewState?.contactId || state.selected?.id;
      if (peerId && !seen.has(String(peerId))) {
        const peerName = callPreviewState?.name || state.selected?.name || String($('callPreviewContact').textContent || '').trim() || 'Contact';
        participants.push({ id: String(peerId), name: peerName });
      }
    }
    return participants;
  }
  const MEDIA_KIND_AUDIO = 1, MEDIA_KIND_VIDEO = 2;
  /// The honest answer when the evidence ledger itself is missing: nothing has been proven.
  const NO_MEDIA_EVIDENCE = false;
  /**
   * Attribute one inbound media object to a media kind, from the object itself.
   *
   * The relay frames every delivered object with a public `SRMO` header naming the exact
   * call, epoch, sender and media kind, and the MOQT track alias it arrives on is the one
   * the relay allocated for *this* subscriber — never the publisher's. So the header is the
   * only honest source, and an object that cannot be decoded (or that belongs to another
   * call or epoch) is attributed to nothing rather than guessed into the audio pipeline.
   */
  async function callObjectMediaKind(raw, control) {
    try {
      const bytes = typeof raw?.payload_b64 === 'string' ? Uint8Array.from(atob(raw.payload_b64.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)) : null;
      if (!bytes) return null;
      const declared = await globalThis.SereinCore.decodeCallMediaObject(bytes);
      if (declared.callId?.length !== 16 || declared.senderDeviceId?.length !== 16 || typeof declared.membershipEpoch !== 'bigint') return null;
      const call = activeCallState;
      if (call) {
        if (declared.membershipEpoch !== BigInt(call.membershipEpoch || 1)) return null;
        const expectedCall = callUuidBytes(call.callId);
        if (expectedCall.some((byte, idx) => byte !== declared.callId[idx])) return null;
        const peerId = callPeerDeviceId(call);
        if (peerId) {
          const expectedSender = callUuidBytes(peerId);
          if (expectedSender.some((byte, idx) => byte !== declared.senderDeviceId[idx])) return null;
        }
      }
      return declared.mediaKind === MEDIA_KIND_VIDEO ? MEDIA_KIND_VIDEO : declared.mediaKind === MEDIA_KIND_AUDIO ? MEDIA_KIND_AUDIO : null;
    } catch { return null; }
  }
  /**
   * The stage's video claim, derived from decoded peer frames only.
   *
   * `videoAvailable` is true when a peer video frame was decoded within the evidence
   * window. A received-but-undecoded frame, a speaker ring or a negotiated video mode is
   * not evidence, so the stage keeps the honest audio layout until one really decodes.
   */
  function callStageVideoEvidence() {
    if (!callMediaEvidence) return { videoAvailable: NO_MEDIA_EVIDENCE, videoReason: 'media evidence is unavailable' };
    return callMediaEvidence.snapshot();
  }
  function callStageState() {
    // The call is "secured" only when the endpoint handshake is verified and encrypted media is
    // actually flowing; anything else keeps the stage's weaker, honest label.
    const mediaLive = !!(activeCallState?.endpointSetupVerified && callAudioSession?.started);
    const tracker = callSpeakerTracker();
    const speaking = tracker ? tracker.tick(callStageNow()) : { dominantId: null, speakingId: null };
    return {
      participants: callStageParticipants(),
      mode: callReadinessMode === 2 ? 'video' : 'audio',
      dominantId: speaking.dominantId,
      speakingId: speaking.speakingId,
      pinnedIds: callStagePinnedIds,
      pageIndex: callStagePageIndex,
      followSpeaker: callStageFollowSpeaker,
      previousGridPlan: callStageGridPlan,
      viewport: { width: window.innerWidth || 0, height: window.innerHeight || 0 },
      videoAvailable: callStageVideoEvidence().videoAvailable,
      cameraEnabled: !!callVideoMediaChannel?.cameraEnabled,
      micMuted: $('callPreviewMute').getAttribute('aria-pressed') === 'true',
      secured: mediaLive,
      compact: !!(window.matchMedia && window.matchMedia('(max-width: 720px)').matches),
      connection: {}
    };
  }
  function renderCallVideoStage() {
    const mount = $('callVideoStage');
    if (!mount) return;
    // A video call opens the stage; an audio call keeps the avatar screen and only grows a stage
    // once there is more than one other person to arrange.
    // A live video plane keeps the stage up even if the last state render only knows an audio
    // profile: the camera is running and its preview must not be hidden underneath it.
    const show = !!activeCallState && (callStageParticipants().length > 2 || !!callVideoMediaChannel || !!callRoomMedia?.videoProfile);
    mount.hidden = !show;
    if (!show) {
      if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
      return;
    }
    const stage = window.SereinVideoStage;
    if (!stage) { mount.hidden = true; return; }
    // The tile grid, not the stage itself: the two video canvases are siblings of this
    // container so a re-render cannot clear a frame that is being shown.
    if (!callVideoStageView) callVideoStageView = stage.createStage({ document, root: $('callVideoStageTiles') || mount, onControl: onCallStageControl });
    const model = callVideoStageView.render(stage.plan(callStageState()));
    callStageGridPlan = model?.grid || null;
  }
  function destroyCallVideoStage() {
    stopCallVideoPlane();
    stopCallStageSpeaking();
    if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
    const mount = $('callVideoStage');
    if (mount) mount.hidden = true;
  }
  // ---- add person to a live call ------------------------------------------------------
  // The picker is real; admitting a person is not complete. Group membership requires the
  // staged endpoint sender-key epoch cutover, an authenticated hub commit barrier, and
  // multi-peer media transport/UI on every client. The picker therefore refuses before an
  // invitation is sent and says so, instead of ringing a phone that cannot join.
  let addPersonPicker = null;
  function addPersonContacts() {
    return (state.contacts || [])
      .filter(contact => contact && !contact.deleted && !contact.historyOnly)
      .map(contact => ({
        id: String(contact.id),
        name: contact.name || contact.username || 'Contact',
        blocked: !!contact.blocked,
        deviceCount: Array.isArray(contact.devices) ? contact.devices.length : 0
      }));
  }
  function openAddPerson() {
    if (!activeCallState && !callPreviewState) { toast('Start or answer a call before adding anyone.'); return; }
    const dialog = $('addPersonDialog');
    const root = $('addPersonPicker');
    if (!window.SereinAddPerson || !dialog || !root) { toast('Adding people to a call is not available in this build.'); return; }
    const groupCallsAvailable = !!(activeCallState && (callStagePhase() === 'connected' || callRoomSession?.committed) && !activeCallState.ending
      && window.SereinCore?.roomCallAvailable && window.SereinCallRoomSession?.create);
    if (!addPersonPicker) addPersonPicker = window.SereinAddPerson.createPicker({
      document, root,
      groupCallsAvailable,
      onSelect: id => { void inviteToCall(id); }
    });
    renderAddPersonRoster();
    addPersonPicker.render({
      contacts: addPersonContacts(),
      inCallIds: callRosterInCallIds(),
      groupCallsAvailable
    });
    if (!dialog.open) dialog.showModal();
  }
  function renderAddPersonRoster() {
    const host = $('callRosterSection');
    if (!host) return;
    const rows = callStageParticipants();
    while (host.firstChild) host.removeChild(host.firstChild);
    if (!activeCallState && !callPreviewState) { host.hidden = true; return; }
    host.hidden = false;
    const heading = document.createElement('p');
    heading.className = 'eyebrow call-roster-heading';
    heading.textContent = `IN THIS CALL (${rows.length})`;
    host.appendChild(heading);
    const list = document.createElement('ul');
    list.className = 'call-roster-list';
    for (const member of rows) {
      const item = document.createElement('li');
      item.className = 'call-roster-item';
      const avatar = document.createElement('span');
      avatar.className = 'call-roster-avatar';
      const name = String(member.name || 'Participant');
      avatar.textContent = name.slice(0, 1).toUpperCase();
      const meta = document.createElement('div');
      meta.className = 'call-roster-meta';
      const title = document.createElement('b');
      title.textContent = member.self ? `${name} (You)` : name;
      const status = document.createElement('span');
      if (member.self) {
        const micLabel = callMuted ? 'Muted' : 'Mic on';
        const camActive = !!((callRoomSession?.committed && callRoomMedia?.cameraEnabled) || callVideoMediaChannel?.cameraEnabled);
        status.textContent = activeCallState?.mediaMode === 2 ? `${micLabel} · ${camActive ? 'Camera on' : 'Camera off'}` : `${micLabel} · Audio`;
      } else {
        status.textContent = member.joined === false ? 'Invited' : 'In this call';
      }
      meta.appendChild(title);
      meta.appendChild(status);
      item.appendChild(avatar);
      item.appendChild(meta);
      const icons = document.createElement('div');
      icons.className = 'call-roster-icons';
      if (member.self) {
        const micIcon = document.createElement('span');
        const muted = !!callMuted;
        micIcon.className = muted ? 'call-roster-badge is-warn' : 'call-roster-badge is-live';
        micIcon.textContent = muted ? 'Mic off' : 'Mic';
        icons.appendChild(micIcon);
        if (activeCallState?.mediaMode === 2) {
          const camOn = !!((callRoomSession?.committed && callRoomMedia?.cameraEnabled) || callVideoMediaChannel?.cameraEnabled);
          const camIcon = document.createElement('span');
          camIcon.className = camOn ? 'call-roster-badge is-live' : 'call-roster-badge';
          camIcon.textContent = camOn ? 'Cam' : 'Cam off';
          icons.appendChild(camIcon);
        }
      } else {
        const stateBadge = document.createElement('span');
        stateBadge.className = member.joined === false ? 'call-roster-badge' : 'call-roster-badge is-live';
        stateBadge.textContent = member.joined === false ? 'Invited' : 'Connected';
        icons.appendChild(stateBadge);
      }
      item.appendChild(icons);
      list.appendChild(item);
    }
    host.appendChild(list);
  }
  function closeAddPerson() {
    const dialog = $('addPersonDialog');
    if (dialog && dialog.open) dialog.close();
  }
  async function inviteToCall(targetUserId) {
    const call = activeCallState;
    const who = (state.contacts || []).find(contact => String(contact.id) === String(targetUserId));
    const name = who?.name || who?.username || 'That contact';
    if (!call || call.ending || (callLifecycle?.phase !== 'connected' && !callRoomSession?.committed) || !callSessionControl) {
      toast(`${name} was not invited: connect the call first.`);
      return;
    }
    if (!window.SereinCore?.roomCallAvailable || !window.SereinCallRoomSession?.create) {
      toast(`${name} was not invited: this browser bundle needs the rebuilt shared WASM core with room exports.`);
      return;
    }
    if (!who || who.deleted || who.blocked || who.historyOnly) {
      toast(`${name} is not an active accepted contact.`);
      return;
    }
    if (callRosterInCallIds().includes(String(who.id))) {
      toast(`${name} is already in this call.`);
      return;
    }
    const devices = (Array.isArray(who.devices) ? who.devices : [])
      .filter(device => device?.id && device.id !== state.device?.id)
      .map(device => device.id)
      .sort();
    if (!devices.length) {
      toast(`${name} has no eligible signed-in device right now. Nothing was invited.`);
      return;
    }
    closeAddPerson();
    try {
      await callSessionControl.addMember({
        callId: call.callId,
        membershipEpoch: call.membershipEpoch || 1,
        targetUserId: who.id,
        recipientDeviceId: devices[0],
      });
      setActiveCallStatus('INVITING PARTICIPANT · CALL CONTINUES', `Sent an invitation to ${name}. Your current call continues uninterrupted until they answer and complete key staging.`);
      toast(`Invitation sent to ${name}.`);
    } catch (error) {
      toast(`Could not invite ${name}: ${error?.message || 'signed AddMember failed'}`);
    }
  }

  async function onCallStageControl(control) {
    if (control === 'mic') {
      if (!$('callPreviewMute').disabled) $('callPreviewMute').click();
      else toast('Enable encrypted audio before using the microphone control.');
      return;
    }
    if (control === 'end') {
      if (activeCallState) void endCallControl();
      else clearCallPreview();
      return;
    }
    if (control === 'flip') { toast('Switching cameras is not supported in this call.'); return; }
    if (control === 'camera') {
      if ($('callPreviewCamera').disabled) return;
      if (callRoomSession?.committed && callRoomMedia) {
        const next = !callRoomMedia.cameraEnabled;
        const ok = await callRoomMedia.setCameraEnabled(next);
        paintCallDock();
        $('callControlStatus').textContent = next
          ? (ok ? `Group camera on (${callRoomMedia.videoProfile === 2 ? 'H.264 AVCC' : 'VP8'} sender-key room).` : 'Camera could not start for this group room.')
          : 'Group camera off. Incoming room video can continue.';
        return;
      }
      // One button, two states: the first press opens the camera, the second closes it. A
      // refusal is reported with its own reason instead of a generic "unsupported" toast,
      // because "this call is audio-only" and "this browser has no encoder" are different
      // problems with different fixes.
      if (callVideoMediaChannel && callVideoMediaChannel.cameraEnabled) {
        // Turning the camera off keeps the receive side alive: the peer keeps its video and this
        // device simply stops sending. Closing the whole plane is the end-of-call path.
        const stopped = await callVideoMediaChannel.setCameraEnabled(false);
        paintCallDock();
        if (stopped) {
          $('callVideoLocalTile').hidden = true;
          $('callControlStatus').textContent = 'Camera off. Incoming video can continue.';
        }
        return;
      }
      if (callVideoMediaChannel && !callVideoMediaChannel.cameraEnabled) {
        const resumed = await callVideoMediaChannel.setCameraEnabled(true);
        paintCallDock();
        $('callControlStatus').textContent = resumed ? 'Camera resumed.' : 'The local camera track is no longer available.';
        return;
      }
      if (!callRoomSession?.committed && activeCallState?.mediaMode === 1 && callLifecycle?.phase === 'connected' && !activeCallState.ending) {
        await switchAudioCallToVideo();
        return;
      }
      const call = activeCallState;
      const result = await startCallVideoPlane();
      if (!result.started && activeCallState === call && !call.ending) toast(`Video unavailable: ${result.reason}`);
      return;
    }
    if (control === 'page-next' || control === 'page-prev') {
      const plan = callStageGridPlan;
      if (!plan) return;
      const next = control === 'page-next' ? plan.pageIndex + 1 : plan.pageIndex - 1;
      if (next < 0 || next >= (plan.pageCount || 1)) return;
      // Paging by hand means the viewer wants to stay there, so follow-speaker steps aside.
      callStagePageIndex = next;
      callStageFollowSpeaker = false;
      renderCallVideoStage();
      return;
    }
    if (control === 'follow') {
      callStageFollowSpeaker = !callStageFollowSpeaker;
      if (callStageFollowSpeaker) callStagePageIndex = 0;
      renderCallVideoStage();
    }
  }
  // Volatile active-call-scoped signing keys for cross-contact group co-participants
  // (e.g., Alice calls Bob and Bob invites Sai, where Sai is Bob's contact and not Alice's).
  // Never persisted to IndexedDB/localStorage and never overrides an existing local pin.
  const ephemeralRoomMemberPins = new Map();
  function clearCallHandshake(callId = callHandshakeCallId) {
    if (callId && callHandshakeCallId && callId !== callHandshakeCallId) return;
    const current = callHandshakeCoordinator, finishedId = callHandshakeCallId;
    callHandshakeCoordinator = null; callHandshakeCallId = null;
    if (current) current.close();
    peerCallVideoCaps.clear();
    ephemeralRoomMemberPins.clear();
    stopRoomMediaPlane();
    if (callRoomSession) { try { callRoomSession.close(); } catch { } callRoomSession = null; }
    if (callRoomRelayNonce) { callRoomRelayNonce.fill(0); callRoomRelayNonce = null; }
    if (finishedId) { callControlConsumer?.forgetCall(finishedId); try { callSessionTransport?.clearCallTracks?.(finishedId); } catch {/* teardown must continue */ } }
  }
  function decodeRelayNonceB64(relayNonce) {
    if (typeof relayNonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(relayNonce)) throw new Error('Hub call nonce is malformed.');
    const nonceBinary = atob(relayNonce.replaceAll('-', '+').replaceAll('_', '/') + '=');
    const nonce = Uint8Array.from(nonceBinary, char => char.charCodeAt(0));
    if (nonce.length !== 32) { nonce.fill(0); throw new Error('Hub call nonce has an invalid length.'); }
    return nonce;
  }
  function platformForParticipant(userId, deviceId) {
    const id = String(deviceId || '');
    if (id && id.toLowerCase() === String(state.device?.id || '').toLowerCase()) return platformCodeFor(localDevicePlatform());
    const fromCache = peerCallPlatforms.get(id);
    if (fromCache) return platformCodeFor(fromCache);
    const contact = state.contacts.find(item => item.id === userId);
    const dev = contact?.devices?.find(item => item.id === deviceId);
    return platformCodeFor(dev?.platform || '');
  }
  function ensureCallRoomSession(call, control) {
    if (callRoomSession) return callRoomSession;
    if (!window.SereinCore?.roomCallAvailable || !window.SereinCallRoomSession?.create)
      throw new Error('Updated shared WASM core with room exports is required for group calls.');
    const session = window.SereinCallRoomSession.create({
      core: window.SereinCore,
      deviceCrypto: window.SereinDeviceCrypto,
      callId: call.callId,
      localAccountId: state.user.id,
      localDeviceId: state.device.id,
      localSigningKeyPair: { privateKey: state.deviceKeyPair.signingPrivateKey, publicJwk: state.deviceKeyPair.signingPublicJwk },
      localPlatform: platformCodeFor(localDevicePlatform()),
      resolvePinnedDevice: resolvePinnedCallDevice,
      sendRoomControl: params => {
        if (activeCallState !== call || call.ending || callSessionControl !== control)
          throw new Error('The room control session has changed.');
        return control.sendRoomControl(params);
      },
      sendPairControl: (_peerDeviceId, wire) => {
        if (activeCallState !== call || call.ending || callSessionControl !== control)
          throw new Error('The room pair-control session has changed.');
        return control.sendSignedControlWire(wire);
      },
      onCommitted: snapshot => {
        if (activeCallState !== call || call.ending || callRoomSession !== session) return;
        void onRoomCommitted(call, snapshot);
      },
      onStatus: (label, detail) => {
        if (activeCallState === call && !call.ending) setActiveCallStatus(label, detail);
      },
      onError: error => {
        if (activeCallState === call && !call.ending)
          setActiveCallStatus('ROOM UPGRADE FAILED · CALL CONTINUES', error?.message || 'Staged room epoch failed.');
      },
    });
    callRoomSession = session;
    return session;
  }
  async function maybeStartRoomUpgrade(call, event) {
    if (!call || call.ending || !callSessionControl) return;
    if (!window.SereinCore?.roomCallAvailable || !window.SereinCallRoomSession?.create) return;
    const participants = Array.isArray(event.participants) ? event.participants : [];
    const joined = participants.filter(p => p?.joined && p.device_id);
    const accepted = participants.filter(p => !p?.joined && p.device_id);
    if (joined.length < 2 || accepted.length < 1) return;
    const nonce = decodeRelayNonceB64(event.relay_nonce_b64);
    callRoomRelayNonce?.fill(0);
    callRoomRelayNonce = nonce.slice();
    try {
      let localVideoCaps;
      if (call.mediaMode === 2 && typeof window.SereinVideoSession?.probeCapabilities === 'function') {
        const probed = await window.SereinVideoSession.probeCapabilities();
        if (Number.isInteger(probed?.capabilities)) localVideoCaps = probed.capabilities;
      }
      const capFor = deviceId => {
        const key = String(deviceId || '').toLowerCase();
        if (key === state.device.id.toLowerCase()) return localVideoCaps;
        return peerCallVideoCaps.has(key) ? peerCallVideoCaps.get(key) : undefined;
      };
      const withMeta = p => {
        const caps = capFor(p.device_id);
        return {
          userId: p.user_id,
          deviceId: p.device_id,
          platform: platformForParticipant(p.user_id, p.device_id),
          ...(Number.isInteger(caps) ? { videoCapabilities: caps } : {}),
        };
      };
      const session = ensureCallRoomSession(call, callSessionControl);
      const joinedWithPlatform = joined.map(withMeta);
      const acceptedWithPlatform = accepted.map(withMeta);
      const isJoinedLocal = joinedWithPlatform.some(p => p.deviceId.toLowerCase() === state.device.id.toLowerCase());
      if (!isJoinedLocal) return;
      await session.proposeCandidate({
        currentEpoch: event.membership_epoch,
        joinedMembers: joinedWithPlatform,
        acceptedMembers: acceptedWithPlatform,
        mediaMode: call.mediaMode || 1,
        relayNonce: nonce,
      });
    } catch (error) {
      callRoomSession?.abortStage();
      setActiveCallStatus('ROOM STAGING FAILED · CALL CONTINUES', error?.message || 'Could not stage the new participant. Existing call continues.');
    } finally {
      nonce.fill(0);
    }
  }
  async function handleRoomControlMessage(message) {
    const call = activeCallState, control = callSessionControl;
    if (!call || call.ending || !control || message.callId !== call.callId) return;
    if (!callRoomRelayNonce) return;
    try {
      const session = ensureCallRoomSession(call, control);
      const participants = Array.isArray(call.participants) ? call.participants : [];
      const joinedBefore = participants
        .filter(p => p?.joined && p.device_id)
        .map(p => ({ userId: p.user_id, deviceId: p.device_id, platform: platformForParticipant(p.user_id, p.device_id) }));
      if (!joinedBefore.length && call.contactId && callPeerDeviceId(call)) {
        joinedBefore.push(
          { userId: state.user.id, deviceId: state.device.id, platform: platformCodeFor(localDevicePlatform()) },
          { userId: call.contactId, deviceId: callPeerDeviceId(call), platform: platformForParticipant(call.contactId, callPeerDeviceId(call)) },
        );
      }
      await session.handleRoomControl({
        phase: message.phase,
        payload: message.payload,
        senderDeviceId: message.senderDeviceId,
        membershipEpoch: message.membershipEpoch,
        relayNonce: callRoomRelayNonce,
        joinedBefore,
      });
    } catch (error) {
      callRoomSession?.abortStage();
      if (call.isGroupInvitee && !callRoomSession?.committed) await failEndpointCallSetup(error);
      else setActiveCallStatus('ROOM CONTROL REJECTED · CALL CONTINUES', error?.message || 'A staged room control failed verification; the existing room continues.');
    }
  }
  function stopRoomMediaPlane() {
    const media = callRoomMedia;
    callRoomMedia = null;
    if (!media) return;
    media.closed = true;
    for (const waiter of media.waiters.values()) waiter.reject(new Error('Room media closed.'));
    media.waiters.clear();
    try { media.tap?.port.close(); media.tap?.disconnect(); } catch { }
    try { media.source?.disconnect(); media.mutedGain?.disconnect(); } catch { }
    try { for (const t of media.audioStream?.getTracks() || []) t.stop(); } catch { }
    try { media.audioEncoder?.close(); } catch { }
    for (const dec of media.audioDecoders.values()) { try { dec.close(); } catch { } }
    media.audioDecoders.clear();
    try { media.videoStop?.(); } catch { }
    for (const dec of media.videoDecoders.values()) { try { dec.close(); } catch { } }
    media.videoDecoders.clear();
    media.videoAvcc?.clear();
    try { void media.audioContext?.close(); } catch { }
    for (const node of media.videoCanvases.values()) { try { node.remove(); } catch { } }
    media.videoCanvases.clear();
    paintCallDock();
  }
  async function startRoomMediaPlane(call, snapshot) {
    const transport = callSessionTransport, session = callRoomSession;
    if (!transport || !session?.committed || session.epoch !== snapshot.epoch
        || activeCallState !== call || call.ending) return;
    stopRoomMediaPlane();
    const audioProfile = snapshot.audioProfile === 2 ? 2 : 1;
    const videoProfile = snapshot.videoProfile === 2 ? 2 : (snapshot.videoProfile === 1 ? 1 : 0);
    const localId = state.device.id.toLowerCase();
    const peers = snapshot.roster.filter(m => m.deviceId.toLowerCase() !== localId);
    const baseAlias = 100 + ((snapshot.epoch % 500) * 4);
    const media = {
      epoch: snapshot.epoch,
      audioProfile,
      videoProfile,
      audioTrackAlias: baseAlias,
      videoTrackAlias: baseAlias + 1,
      started: false,
      closed: false,
      cameraEnabled: false,
      waiters: new Map(),
      audioStream: null,
      audioContext: null,
      source: null,
      tap: null,
      mutedGain: null,
      audioEncoder: null,
      audioDecoders: new Map(),
      playAt: new Map(),
      pcmOut: new Uint8Array(0),
      pcmDownsampleOffset: 0,
      txTimestamp: 0,
      rxTimestamp: new Map(),
      videoCanvases: new Map(),
      videoDecoders: new Map(),
      videoAvcc: new Map(),
      videoStop: null,
      handleTrackEvent(ev) {
        const w = media.waiters.get(ev.stream_id);
        if (!w) return false;
        media.waiters.delete(ev.stream_id);
        if (ev.kind === 'request_error') w.reject(new Error(`Room track denied (${ev.error_code ?? '?'}): ${ev.reason || ''}`));
        else w.resolve(ev);
        return true;
      },
      async requestRoomTrack(op, deviceId, kind, profile, alias = null) {
        const result = await transport.requestTrack({
          operation: op,
          namespace: 'rooms',
          request_id: Math.max(1, Math.floor(Math.random() * 0x1fffff) * 0x100000000 + Math.floor(Math.random() * 0xffffffff)),
          call_id: call.callId,
          membership_epoch: snapshot.epoch,
          track_device_id: deviceId,
          media_kind: kind,
          codec_profile: profile,
          ...(alias === null ? {} : { track_alias: alias }),
        });
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => { media.waiters.delete(result.request_stream_id); reject(new Error('Room track request timed out.')); }, 15000);
          media.waiters.set(result.request_stream_id, {
            resolve: ev => { clearTimeout(timer); resolve(ev); },
            reject: err => { clearTimeout(timer); reject(err); },
          });
        });
      },
      async setCameraEnabled(enabled) {
        if (media.closed || (media.videoProfile !== 1 && media.videoProfile !== 2)) return false;
        if (!enabled) {
          try { media.videoStop?.(); } catch { }
          media.videoStop = null;
          media.cameraEnabled = false;
          const tile = $('callVideoLocalTile');
          if (tile) tile.hidden = true;
          return true;
        }
        if (media.cameraEnabled) return true;
        if (!window.SereinVideoCapture?.probe?.().supported || typeof VideoEncoder !== 'function') return false;
        const isH264 = media.videoProfile === 2;
        const VideoMod = window.SereinVideoSession;
        if (isH264 && (!VideoMod?.normalizeH264KeyframePayload || !VideoMod?.normalizeH264DeltaPayload)) return false;
        try {
          await media.requestRoomTrack('publish', state.device.id, 'video', media.videoProfile, media.videoTrackAlias);
          const localCanvas = $('callVideoLocalCanvas'), localTile = $('callVideoLocalTile'), localLabel = $('callVideoLocalLabel');
          const localCtx = localCanvas?.getContext?.('2d') || null;
          let cachedAvcc = null;
          const encoder = new VideoEncoder({
            output: (chunk, metadata) => {
              if (media.closed || !media.cameraEnabled) return;
              const isKey = (metadata && metadata.type) === 'key' || chunk.type === 'key';
              const raw = new Uint8Array(chunk.byteLength);
              chunk.copyTo(raw);
              let payload = raw;
              let framed;
              try {
                if (isH264) {
                  const desc = metadata?.decoderConfig?.description;
                  const descBytes = desc instanceof Uint8Array ? desc : (desc ? new Uint8Array(desc) : null);
                  if (descBytes && descBytes.length >= 7) cachedAvcc = descBytes.slice();
                  payload = isKey
                    ? VideoMod.normalizeH264KeyframePayload(raw, descBytes || cachedAvcc)
                    : VideoMod.normalizeH264DeltaPayload(raw);
                  if (!payload) return;
                }
                framed = window.SereinCore.frameVideoPayload(payload, { keyframe: isKey, profile: media.videoProfile });
                void session.sealAndSendMedia({
                  mediaKind: 2,
                  codecProfile: media.videoProfile,
                  plaintext: framed,
                  trackAlias: media.videoTrackAlias,
                  sendPacket: pkt => transport.sendMediaPacket(pkt),
                }).catch(() => { });
              } catch { } finally {
                raw.fill(0);
                if (payload && payload !== raw) payload.fill(0);
                framed?.fill(0);
              }
            },
            error: () => { media.cameraEnabled = false; paintCallDock(); },
          });
          encoder.configure(isH264
            ? { codec: 'avc1.42E01F', avc: { format: 'avc' }, width: 640, height: 360, bitrate: 450_000, framerate: 15, latencyMode: 'realtime' }
            : { codec: 'vp8', width: 640, height: 360, bitrate: 450_000, framerate: 15 });
          const keyInterval = isH264 ? 15 : 30;
          let frameCount = 0;
          const capture = await window.SereinVideoCapture.startCapture({
            width: 640, height: 360, frameRate: 15,
            onFrame: frame => {
              if (media.closed || !media.cameraEnabled) { try { frame.close(); } catch { } return; }
              try {
                if (localCtx && localCanvas) {
                  if (localCanvas.width !== frame.displayWidth || localCanvas.height !== frame.displayHeight) {
                    localCanvas.width = frame.displayWidth; localCanvas.height = frame.displayHeight;
                  }
                  localCtx.drawImage(frame, 0, 0, localCanvas.width, localCanvas.height);
                  if (localTile) localTile.hidden = false;
                  if (localLabel) localLabel.textContent = 'Your camera';
                }
                if (encoder.encodeQueueSize < 3) {
                  encoder.encode(frame, { keyFrame: frameCount % keyInterval === 0 });
                  frameCount += 1;
                }
              } catch { } finally { try { frame.close(); } catch { } }
            },
            onError: () => { media.cameraEnabled = false; paintCallDock(); },
          });
          media.cameraEnabled = true;
          media.videoStop = () => {
            try { capture?.stop?.(); } catch { }
            try { encoder.close(); } catch { }
          };
          const stage = $('callVideoStage');
          if (stage) stage.hidden = false;
          return true;
        } catch {
          media.cameraEnabled = false;
          return false;
        }
      },
    };
    callRoomMedia = media;
    try {
      await media.requestRoomTrack('publish', state.device.id, 'audio', audioProfile, media.audioTrackAlias);
      for (const peer of peers) {
        await media.requestRoomTrack('subscribe', peer.deviceId, 'audio', audioProfile, null);
        if (videoProfile === 1 || videoProfile === 2) {
          await media.requestRoomTrack('subscribe', peer.deviceId, 'video', videoProfile, null).catch(() => { });
        }
      }
      if (media.closed || callRoomMedia !== media) return;
      const audioStream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, sampleRate: 48000 }, video: false });
      if (media.closed || callRoomMedia !== media) { audioStream.getTracks().forEach(t => t.stop()); return; }
      media.audioStream = audioStream;
      const ctx = new (window.AudioContext || window.webkitAudioContext)({ sampleRate: 48000 });
      await ctx.resume();
      await ctx.audioWorklet.addModule(new URL('call-audio-worklet.js', location.href));
      if (media.closed || callRoomMedia !== media) { void ctx.close(); return; }
      media.audioContext = ctx;
      media.source = ctx.createMediaStreamSource(audioStream);
      media.tap = new AudioWorkletNode(ctx, 'serein-audio-tap', { numberOfInputs: 1, numberOfOutputs: 1, channelCount: 1, channelCountMode: 'explicit', outputChannelCount: [1] });
      media.mutedGain = ctx.createGain(); media.mutedGain.gain.value = 0;
      media.source.connect(media.tap); media.tap.connect(media.mutedGain); media.mutedGain.connect(ctx.destination);
      const sendAudioPlaintext = async plaintext => {
        if (media.closed || callRoomMedia !== media) return;
        try {
          await session.sealAndSendMedia({
            mediaKind: 1,
            codecProfile: audioProfile,
            plaintext,
            trackAlias: media.audioTrackAlias,
            sendPacket: pkt => transport.sendMediaPacket(pkt),
          });
        } catch { }
      };
      if (audioProfile === 2) {
        media.tap.port.onmessage = event => {
          const input = event.data;
          if (!input || !input.length || media.closed) return;
          if (callMuted) input.fill(0);
          let sumSq = 0;
          for (let i = 0; i < input.length; i += 1) sumSq += input[i] * input[i];
          noteCallAudioLevel({ source: 'local', rms: Math.sqrt(sumSq / input.length) });
          const target = Math.max(0, Math.ceil((input.length - media.pcmDownsampleOffset) / 3));
          if (target < 1) { media.pcmDownsampleOffset -= input.length; input.fill(0); return; }
          const out = new Uint8Array(target * 2);
          let src = media.pcmDownsampleOffset;
          for (let i = 0; i < target; i += 1, src += 3) {
            let acc = 0, taps = 0;
            for (let k = 0; k < 3 && src + k < input.length; k += 1) { acc += Number.isFinite(input[src + k]) ? input[src + k] : 0; taps += 1; }
            const v = Math.max(-32768, Math.min(32767, Math.round(Math.max(-1, Math.min(1, taps ? acc / taps : 0)) * 32767)));
            out[i * 2] = v & 0xff; out[i * 2 + 1] = (v >> 8) & 0xff;
          }
          media.pcmDownsampleOffset = src - input.length;
          input.fill(0);
          const merged = new Uint8Array(media.pcmOut.length + out.length);
          merged.set(media.pcmOut, 0); merged.set(out, media.pcmOut.length);
          let at = 0;
          while (merged.length - at >= 640) {
            const frame = merged.slice(at, at + 640); at += 640;
            void sendAudioPlaintext(frame).finally(() => frame.fill(0));
          }
          media.pcmOut = merged.slice(at);
          out.fill(0); merged.fill(0);
        };
      } else {
        const encoder = new AudioEncoder({
          output: chunk => {
            if (media.closed) return;
            const raw = new Uint8Array(chunk.byteLength);
            chunk.copyTo(raw);
            void sendAudioPlaintext(raw).finally(() => raw.fill(0));
          },
          error: () => { },
        });
        encoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1, bitrate: 32000 });
        media.audioEncoder = encoder;
        media.tap.port.onmessage = event => {
          const samples = event.data;
          if (!samples || media.closed || encoder.encodeQueueSize > 8) { samples?.fill(0); return; }
          if (callMuted) samples.fill(0);
          let sumSq = 0;
          for (let i = 0; i < samples.length; i += 1) sumSq += samples[i] * samples[i];
          noteCallAudioLevel({ source: 'local', rms: Math.sqrt(sumSq / samples.length) });
          const ad = new AudioData({ format: 'f32', sampleRate: 48000, numberOfFrames: samples.length, numberOfChannels: 1, timestamp: media.txTimestamp, data: samples });
          media.txTimestamp += Math.round(samples.length * 1_000_000 / 48000);
          samples.fill(0);
          try { encoder.encode(ad); } finally { ad.close(); }
        };
      }
      media.started = true;
      refreshWebCallControls();
      paintCallDock();
      renderCallVideoStage();
      if (call.mediaMode === 2 && (videoProfile === 1 || videoProfile === 2)) {
        void media.setCameraEnabled(true);
      } else if (call.mediaMode === 2 && videoProfile === 0) {
        toast('Group video is unavailable because participants do not share a common supported video codec; continuing with audio.');
      }
    } catch (error) {
      stopRoomMediaPlane();
      setActiveCallStatus('ROOM MEDIA FAILED · RETRY', error?.message || 'Could not start sender-key group media.');
    }
  }
  async function handleRoomMediaObject(raw) {
    const session = callRoomSession, media = callRoomMedia, call = activeCallState;
    if (!session?.committed || !media || media.closed || !call || call.ending) return;
    const epoch = call.membershipEpoch;
    if (typeof raw?.payload_b64 !== 'string' || !Number.isSafeInteger(raw.object_id)) return;
    const payload = Uint8Array.from(atob(raw.payload_b64.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const opened = await session.receiveMediaObject({ objectId: BigInt(raw.object_id), payload });
    if (!opened || !opened.plaintext) return;
    const senderId = opened.senderDeviceId;
    const ctx = media.audioContext;
    try {
      // A decrypt/reassembly await can finish after hangup or a room replacement.
      // Drop the old frame rather than playing it into the next call or epoch.
      if (activeCallState !== call || call.ending || call.membershipEpoch !== epoch
        || callRoomSession !== session || callRoomMedia !== media || media.closed) return;
      if (opened.mediaKind === 1 && ctx) {
        if (opened.codecProfile === 2) {
          const frames = Math.floor(opened.plaintext.length / 2);
          if (frames < 1) return;
          const samples = new Float32Array(frames);
          const view = new DataView(opened.plaintext.buffer, opened.plaintext.byteOffset, opened.plaintext.byteLength);
          let sumSq = 0;
          for (let i = 0; i < frames; i += 1) { const s = view.getInt16(i * 2, true) / 32768; samples[i] = s; sumSq += s * s; }
          const buf = ctx.createBuffer(1, frames, 16000);
          buf.copyToChannel(samples, 0);
          samples.fill(0);
          const src = ctx.createBufferSource();
          src.buffer = buf;
          src.connect(ctx.destination);
          const prev = media.playAt.get(senderId) || 0;
          const at = Math.max(prev, ctx.currentTime + 0.025);
          media.playAt.set(senderId, at > ctx.currentTime + 0.14 ? ctx.currentTime + 0.025 + buf.duration : at + buf.duration);
          src.start(at > ctx.currentTime + 0.14 ? ctx.currentTime + 0.025 : at);
          callSpeakerTracker()?.record(senderId, Math.sqrt(sumSq / frames), callStageNow());
        } else {
          let decoder = media.audioDecoders.get(senderId);
          if (!decoder && typeof AudioDecoder === 'function') {
            decoder = new AudioDecoder({
              output: data => {
                if (media.closed || !media.audioContext) { data.close(); return; }
                const frames = data.numberOfFrames;
                const samples = new Float32Array(frames);
                try { data.copyTo(samples, { planeIndex: 0, format: 'f32-planar' }); } finally { data.close(); }
                let sumSq = 0;
                for (let i = 0; i < frames; i += 1) sumSq += samples[i] * samples[i];
                const buf = media.audioContext.createBuffer(1, frames, data.sampleRate);
                buf.copyToChannel(samples, 0);
                samples.fill(0);
                const src = media.audioContext.createBufferSource();
                src.buffer = buf;
                src.connect(media.audioContext.destination);
                const prev = media.playAt.get(senderId) || 0;
                const at = Math.max(prev, media.audioContext.currentTime + 0.025);
                const clipped = at > media.audioContext.currentTime + 0.14 ? media.audioContext.currentTime + 0.025 : at;
                media.playAt.set(senderId, clipped + buf.duration);
                src.start(clipped);
                callSpeakerTracker()?.record(senderId, Math.sqrt(sumSq / frames), callStageNow());
              },
              error: () => { },
            });
            decoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1 });
            media.audioDecoders.set(senderId, decoder);
          }
          if (decoder) {
            const ts = media.rxTimestamp.get(senderId) || 0;
            media.rxTimestamp.set(senderId, ts + 20000);
            decoder.decode(new EncodedAudioChunk({ type: 'key', timestamp: ts, duration: 20000, data: opened.plaintext }));
          }
        }
      } else if (opened.mediaKind === 2 && (opened.codecProfile === 1 || opened.codecProfile === 2) && typeof VideoDecoder === 'function') {
        const inner = opened.plaintext;
        if (inner.length < 4) return;
        const isH264 = opened.codecProfile === 2;
        const keyframe = (inner[2] & 1) === 1;
        const wirePayload = inner.subarray(3);
        let chunkData = wirePayload;
        let h264Init = null;
        if (isH264) {
          const VideoMod = window.SereinVideoSession;
          if (!VideoMod?.extractH264DecoderInput) return;
          h264Init = VideoMod.extractH264DecoderInput(wirePayload, keyframe);
          if (!h264Init) return;
          chunkData = h264Init.pictureData;
        }
        let decoder = media.videoDecoders.get(senderId);
        const ensureGroupVideoCanvas = frame => {
          if (media.closed) { try { frame.close(); } catch { } return; }
          let canvas = media.videoCanvases.get(senderId);
          if (!canvas) {
            canvas = document.createElement('canvas');
            canvas.className = 'call-video-group-canvas';
            canvas.dataset.sender = senderId;
            const mount = $('callVideoStageTiles') || $('callVideoStage');
            mount?.appendChild(canvas);
            media.videoCanvases.set(senderId, canvas);
            const stage = $('callVideoStage');
            if (stage) stage.hidden = false;
          }
          if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
            canvas.width = frame.displayWidth; canvas.height = frame.displayHeight;
          }
          try { canvas.getContext('2d')?.drawImage(frame, 0, 0, canvas.width, canvas.height); } catch { }
          try { frame.close(); } catch { }
          callMediaEvidence?.noteDecodedFrame(MEDIA_KIND_VIDEO);
        };
        if (isH264) {
          const decoderKey = `avcc:${senderId}`;
          const prevAvcc = media.videoAvcc?.get?.(decoderKey) || null;
          const sameAvcc = !!(h264Init.avcC && prevAvcc && prevAvcc.length === h264Init.avcC.length
            && prevAvcc.every((byte, idx) => byte === h264Init.avcC[idx]));
          if (!decoder) {
            if (!keyframe || !h264Init.avcC) return;
            decoder = new VideoDecoder({ output: ensureGroupVideoCanvas, error: () => { media.videoAvcc?.delete?.(decoderKey); } });
            decoder.configure({ codec: h264Init.codec || 'avc1.42E01F', description: h264Init.avcC, optimizeForLatency: true });
            media.videoDecoders.set(senderId, decoder);
            if (!media.videoAvcc) media.videoAvcc = new Map();
            media.videoAvcc.set(decoderKey, h264Init.avcC.slice());
          } else if (keyframe && h264Init.avcC && !sameAvcc) {
            try { decoder.configure({ codec: h264Init.codec || 'avc1.42E01F', description: h264Init.avcC, optimizeForLatency: true }); } catch { return; }
            media.videoAvcc.set(decoderKey, h264Init.avcC.slice());
          }
        } else if (!decoder) {
          decoder = new VideoDecoder({ output: ensureGroupVideoCanvas, error: () => { } });
          decoder.configure({ codec: 'vp8' });
          media.videoDecoders.set(senderId, decoder);
        }
        const ts = media.rxTimestamp.get(`v:${senderId}`) || 0;
        media.rxTimestamp.set(`v:${senderId}`, ts + 66000);
        try {
          decoder.decode(new EncodedVideoChunk({ type: keyframe ? 'key' : 'delta', timestamp: ts, data: chunkData }));
        } finally {
          if (isH264 && chunkData && chunkData !== wirePayload) chunkData.fill(0);
        }
      }
    } finally {
      opened.plaintext.fill(0);
    }
  }
  async function onRoomCommitted(call, snapshot) {
    if (activeCallState !== call || call.ending) return;
    call.membershipEpoch = snapshot.epoch;
    call.hubMemberJoined = true;
    call.endpointSetupVerified = true;
    call.audioProfile = snapshot.audioProfile;
    call.videoProfile = snapshot.videoProfile;
    call.participants = snapshot.roster.map(m => ({ user_id: m.userId, device_id: m.deviceId, joined: true }));
    callDeadlines?.cancel(call.callId);
    if (callAudioSession) { const audio = callAudioSession; callAudioSession = null; await audio.stop().catch(() => { }); }
    // stop() may settle after hangup, another call, or a newer room commit.
    if (activeCallState !== call || call.ending || call.membershipEpoch !== snapshot.epoch) return;
    stopCallVideoPlane();
    stopCallMediaReadiness();
    try { callSessionTransport?.clearCallTracks?.(call.callId); } catch { }
    // A committed key epoch is not evidence that any room participant has received media.
    // Do not synthesize lifecycle confirmation or show a connected room from key staging alone.
    stopCallDuration();
    setActiveCallStatus(
      'GROUP KEYS COMMITTED · MEDIA UNCONFIRMED',
      `Room epoch ${snapshot.epoch} was committed for ${snapshot.roster.length} participants. Group media is starting; end-to-end media readiness has not been established.`
    );
    renderCallVideoStage();
    paintCallDock();
    refreshWebCallControls();
    await startRoomMediaPlane(call, snapshot);
  }
  function sameSigningJwk(left, right) {
    return !!left && !!right && left.kty === 'EC' && right.kty === 'EC' && left.crv === 'P-256' && right.crv === 'P-256'
      && left.x === right.x && left.y === right.y;
  }
  async function resolvePinnedCallDevice(userId, deviceId) {
    let contact = state.contacts.find(item => item.id === userId && !item.deleted && !item.blocked && !item.historyOnly);
    if (!contact || !contact.devices.some(device => device.id === deviceId)) {
      await refreshContacts();
      contact = state.contacts.find(item => item.id === userId && !item.deleted && !item.blocked && !item.historyOnly);
    }
    if (!contact) {
      // Cross-contact group call co-participant: only allowed while this call is active
      // and the backend confirms both roster membership and zero mutual block.
      const callId = activeCallState?.callId;
      const inActiveRoster = !!callId && (activeCallState?.isGroupInvitee
        || callRosterInCallIds().includes(String(userId))
        || Boolean(callRoomSession?.staging || callRoomSession?.committed));
      if (!inActiveRoster) throw new Error('Call peer device is no longer in the active contact directory.');
      const cacheKey = `${callId}:${String(deviceId).toLowerCase()}`;
      const existingPin = await getLocalMeta(`trusted-peer:${userId}:${deviceId}`);
      let cached = ephemeralRoomMemberPins.get(cacheKey);
      if (!cached) {
        const body = await api(`/api/v1/call-member-keys/${encodeURIComponent(callId)}/${encodeURIComponent(userId)}`);
        const row = (Array.isArray(body?.devices) ? body.devices : [])
          .find(item => String(item?.device_id || '').toLowerCase() === String(deviceId).toLowerCase());
        const jwk = row?.signing_public_key;
        if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y)
          throw new Error('Active call member signing key is unavailable.');
        if (existingPin?.signingPublicKey && !sameSigningJwk(existingPin.signingPublicKey, jwk))
          throw new Error('Call peer signing identity does not match the locally pinned key.');
        const signingPublicSec1 = window.SereinDeviceCrypto.signingPublicKeySec1(jwk);
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', signingPublicSec1));
        const platform = peerCallPlatforms.get(String(deviceId)) || row.platform;
        cached = { userId, deviceId, platform, signingPublicSec1, signingFingerprint: digest, signingPublicJwk: jwk, trust: 'ephemeral_room' };
        ephemeralRoomMemberPins.set(cacheKey, cached);
      } else if (existingPin?.signingPublicKey && !sameSigningJwk(existingPin.signingPublicKey, cached.signingPublicJwk)) {
        throw new Error('Call peer signing identity does not match the locally pinned key.');
      }
      return cached;
    }
    if (!contact.devices.some(device => device.id === deviceId)) throw new Error('Call peer device is no longer in the active contact directory.');
    const derived = await deriveCandidateConversationKeys(contact);
    const peer = derived.devices.find(item => item.deviceId === deviceId);
    const pin = await getLocalMeta(`trusted-peer:${userId}:${deviceId}`);
    if (!peer?.trusted || !peer.signingTrusted || !peer.signingPublicKey || !pin?.signingPublicKey
      || !sameSigningJwk(pin.signingPublicKey, peer.signingPublicKey))
      throw new Error('Call peer signing identity is not locally pinned or changed.');
    const signingPublicSec1 = window.SereinDeviceCrypto.signingPublicKeySec1(peer.signingPublicKey);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', signingPublicSec1));
    const platform = peerCallPlatforms.get(String(deviceId)) || contact.devices.find(device => device.id === deviceId)?.platform;
    return { userId, deviceId, platform, signingPublicSec1, signingFingerprint: digest, signingPublicJwk: peer.signingPublicKey, trust: 'pinned' };
  }
  function promoteWebEndpointReadiness() {
    const call = activeCallState;
    // Hub membership alone does not prove this endpoint verified its peer. Either
    // signal may arrive first; expose keys/audio only after both are established.
    if (!call || !call.hubMemberJoined || callHandshakeCallId !== call.callId || !callHandshakeCoordinator?.mediaReady) return false;
    if (call.endpointSetupVerified) return true;
    call.endpointSetupVerified = true;
    callDeadlines?.cancel(call.callId);
    setActiveCallStatus('KEYS VERIFIED · STARTING AUDIO', 'End-to-end encryption keys verified. Starting encrypted audio…');
    $('callAudioStart').disabled = true;
    $('callAudioStart').textContent = 'Retry audio';
    paintCallDock();
    if (!call.audioAutoStartAttempted && !call.ending) {
      call.audioAutoStartAttempted = true;
      void startCallAudio();
    }
    return true;
  }
  async function handleVerifiedCallSetupControl(message) {
    if (message?.kind === 'rejected') throw new Error(message.reason || 'Signed endpoint setup control was rejected.');
    if (message?.kind === 'rekey_share') {
      await handleRoomControlMessage(message);
      return;
    }
    if ((message?.kind === 'key_share' || message?.kind === 'key_confirmation')
      && (callRoomSession?.staging || activeCallState?.isGroupInvitee)) {
      if (!activeCallState || message.callId !== activeCallState.callId) return;
      await callRoomSession?.acceptPairControl(message);
      return;
    }
    if (message?.kind === 'media_ready') {
      // Mutual media readiness travels in the same signed channel as the key setup;
      // it is only meaningful for the call this page currently holds open.
      if (!activeCallState || message.callId !== activeCallState.callId) return;
      if (message.membershipEpoch !== (activeCallState.membershipEpoch || 1)
        || message.senderDeviceId !== callPeerDeviceId(activeCallState)
        || message.senderUserId !== activeCallState.contactId
        || message.recipientDeviceId !== state.device.id)
        throw new Error('Media readiness does not match the active peer and epoch.');
      if (!callMediaReadiness) {
        // A peer can declare readiness before this device starts its own audio.
        // Proof cannot precede our declaration; bound and validate the single pending item.
        if (message.phase !== 1 || pendingCallMediaDeclaration) throw new Error('Unexpected or duplicate early media readiness control.');
        pendingCallMediaDeclaration = { callId: message.callId, phase: message.phase, payload: message.payload.slice() };
        return;
      }
      await callMediaReadiness.acceptPeer({ phase: message.phase, payload: message.payload });
      return;
    }
    if (message?.kind === 'keyframe_request') {
      const call = activeCallState;
      if (call?.callId !== message.callId || call.mediaMode !== 2 || message.membershipEpoch !== call.membershipEpoch
        || message.senderDeviceId !== callPeerDeviceId(call) || message.senderUserId !== call.contactId
        || message.recipientDeviceId !== state.device.id) return;
      callVideoMediaChannel?.receiveControl(message);
      return;
    }
    if (message?.kind === 'rejoin_proof') {
      if (activeCallState?.callId !== message.callId) return;
      if (message.membershipEpoch !== (activeCallState.membershipEpoch || 1)
        || message.senderDeviceId !== callPeerDeviceId(activeCallState)
        || message.senderUserId !== activeCallState.contactId || message.recipientDeviceId !== state.device.id)
        throw new Error('Reconnect proof does not match the active peer and epoch.');
      if (!callRejoinSession) {
        // The re-established poll loop can deliver the peer's verified proof before this
        // device creates its own attempt. Keep exactly one, bound to this call and peer.
        if (callLifecycle?.phase !== 'reconnecting') return;
        pendingCallRejoinProof?.payload.fill(0);
        pendingCallRejoinProof = { callId: message.callId, senderDeviceId: message.senderDeviceId, payload: message.payload.slice() };
        return;
      }
      // The consumer already verified the signature, pinned identity, route, and
      // replay for this envelope; the payload is the canonical [0x52, nonce, tag].
      const attempt = callRejoinSession, call = activeCallState;
      // Audio restart can wait for track replies from this same poll loop.
      // Don't hold the event pump while the verified proof starts that work.
      const payload = message.payload.slice();
      void attempt.acceptPeerProof(payload).catch(error => {
        if (activeCallState === call && callRejoinSession === attempt && !call.ending)
          void failEndpointCallSetup(error);
      }).finally(() => payload.fill(0));
      return;
    }
    const handshake = callHandshakeCoordinator, call = activeCallState;
    if (!handshake || !call || message.callId !== callHandshakeCallId || message.callId !== call.callId)
      throw new Error('No matching endpoint call handshake is active.');
    const result = await handshake.accept(message);
    if (result.mediaReady && callHandshakeCoordinator === handshake && activeCallState === call && !call.ending) {
      call.audioProfile = handshake.audioProfile;
      call.videoProfile = handshake.videoProfile;
      const verifiedPeerId = callPeerDeviceId(call);
      if (verifiedPeerId && Number.isInteger(handshake.peerVideoCapabilities)) {
        peerCallVideoCaps.set(String(verifiedPeerId).toLowerCase(), handshake.peerVideoCapabilities);
      }
      const epoch = activeCallState?.membershipEpoch || 1;
      const winner = activeCallState?.isCaller ? activeCallState?.recipientDeviceId : state.device?.id;
      if (winner && !callLifecycleGate(lifecycle => {
        if (!call.isCaller) return;
        // Other eligible devices can win. This winner was checked against the
        // signed invite targets and has now confirmed the pinned handshake.
        const winnerBytes = callUuidBytes(winner);
        try {
          if (lifecycle.phase === 'creating' || lifecycle.phase === 'ringing') lifecycle.inviteDelivered(winnerBytes);
          if (activeCallState?.isCaller && lifecycle.phase === 'ringing') lifecycle.answerWon(winnerBytes);
        } finally { winnerBytes.fill(0); }
      })) throw new Error('The shared lifecycle refused the verified answer.');
      if (!callLifecycleGate(lifecycle => lifecycle.peerIdentityVerified())
        || !callLifecycleGate(lifecycle => lifecycle.verifyMembershipEpoch(epoch, epoch))
        || !callLifecycleGate(lifecycle => lifecycle.confirmLayer1())
        || !callLifecycleGate(lifecycle => lifecycle.confirmLayer2()))
        throw new Error('The shared lifecycle refused the confirmed endpoint setup.');
      if (call.mediaMode === 2 && !call.videoProfile) {
        call.mediaMode = 1;
        setCallPreviewMode(1);
        toast('No shared video codec for this device pair. The call will use audio only.');
      }
      if (!promoteWebEndpointReadiness()) setActiveCallStatus('ENDPOINT KEYS VERIFIED · WAITING FOR HUB', 'Both endpoint key confirmations verified locally. Waiting for room admission; audio is not connected.');
    }
  }
  async function startEndpointCallHandshake(event) {
    if (!activeCallState || event.call_id !== activeCallState.callId || callHandshakeCoordinator) return;
    if (!window.SereinCallHandshakeCoordinator || !callControlConsumer) throw new Error('Shared endpoint handshake and pinned call-control consumer are unavailable.');
    const call = activeCallState;
    const peerUserId = call.isCaller ? call.contactId : event.caller_user_id;
    const peerDeviceId = call.isCaller
      ? event.participants?.find(item => item?.user_id === call.contactId)?.device_id
      : (event.caller_device_id || call.callerDeviceId);
    if (!peerDeviceId || peerDeviceId === state.device.id
      || event.membership_epoch !== call.membershipEpoch
      || (call.isCaller ? !call.invitedDeviceIds.includes(peerDeviceId)
        : peerUserId !== call.contactId || peerDeviceId !== call.callerDeviceId
          || !event.participants?.some(member => member.user_id === state.user.id && member.device_id === state.device.id)))
      throw new Error('The hub answer does not match the invitation’s device or epoch.');
    const control = callSessionControl;
    const peer = await resolvePinnedCallDevice(peerUserId, peerDeviceId);
    const relayNonce = event.relay_nonce_b64;
    if (typeof relayNonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(relayNonce)) throw new Error('Hub call nonce is malformed.');
    const nonceBinary = atob(relayNonce.replaceAll('-', '+').replaceAll('_', '/') + '=');
    const nonce = Uint8Array.from(nonceBinary, char => char.charCodeAt(0));
    try {
      if (nonce.length !== 32) throw new Error('Hub call nonce has an invalid length.');
      const localPlatform = platformCodeFor(localDevicePlatform()), peerPlatform = platformCodeFor(peer.platform);
      if (activeCallState !== call || call.ending || callHandshakeCoordinator) return;
      // Probe both VP8 (bit 1) and H.264 Constrained Baseline AVCC (bit 2) via WebCodecs;
      // the coordinator verifies the peer's signed mask before sealing the negotiated profile.
      let localVideoCaps = 0;
      if (call.mediaMode === 2) {
        if (typeof window.SereinVideoSession?.probeCapabilities === 'function') {
          const probed = await window.SereinVideoSession.probeCapabilities();
          localVideoCaps = Number.isInteger(probed?.capabilities) ? probed.capabilities : 0;
        } else if (localPlatform === 1 && peerPlatform === 1) {
          localVideoCaps = (await window.SereinVideoSession?.probe?.())?.supported ? 1 : 0;
        }
      }
      const profiles = await window.SereinCore.callMediaProfiles({
        localPlatform, peerPlatform,
        localVideoCapabilities: localVideoCaps, peerVideoCapabilities: localVideoCaps
      });
      if (activeCallState !== call || call.ending || callHandshakeCoordinator) return;
      const coordinator = window.SereinCallHandshakeCoordinator.create({
        core: window.SereinCore, deviceCrypto: window.SereinDeviceCrypto, callId: call.callId,
        membershipEpoch: event.membership_epoch, relayNonce: nonce, mediaMode: call.mediaMode,
        mediaProfile: profiles.packed, localVideoCapabilities: localVideoCaps, localPlatform, peerPlatform,
        initiator: !!call.isCaller, localDeviceId: state.device.id, peerDeviceId,
        localSigningKeyPair: { privateKey: state.deviceKeyPair.signingPrivateKey, publicJwk: state.deviceKeyPair.signingPublicJwk },
        peerSigningPublicJwk: peer.signingPublicJwk,
        sendControl: wire => {
          if (activeCallState !== call || call.ending || callSessionControl !== control)
            throw new Error('The call setup session has changed.');
          return control.sendSignedControlWire(wire);
        },
      });
      callHandshakeCoordinator = coordinator; callHandshakeCallId = call.callId;
      if (call.isCaller) call.recipientDeviceId = peerDeviceId; else call.callerDeviceId = peerDeviceId;
      call.membershipEpoch = event.membership_epoch;
      await coordinator.begin();
      if (activeCallState === call && !call.ending && callSessionControl === control)
        setActiveCallStatus('CONNECTING · ENDPOINT KEY SETUP', 'Fresh endpoint key shares are being exchanged over the authenticated QUIC/MOQT hub. Media is not ready.');
    } finally { nonce.fill(0); peer.signingPublicSec1.fill(0); peer.signingFingerprint.fill(0); }
  }
  async function ensureCallSession() {
    if (callSessionTransport && callSessionControl) return callSessionControl;
    if (callSessionConnectPromise) return callSessionConnectPromise;
    if (!state.user || state.signingOut || !state.device || !state.deviceKeyPair?.signingPrivateKey || !window.SereinWebCallTransport || !window.SereinCallSessionControl || !window.SereinServerIdentity)
      throw new Error('Secure browser calling, a signed-in device, and an enrolled signing key are required.');
    const generation = ++callSessionGeneration;
    const pending = (async () => {
      await window.SereinCore?.ready;
      if (generation !== callSessionGeneration) throw new Error('Call admission was cancelled.');
      const transport = await window.SereinWebCallTransport.create();
      let control = null;
      try {
        if (generation !== callSessionGeneration) throw new Error('Call admission was cancelled.');
        openingCallTransport = transport;
        const serverOrigin = new URL(configuredApiBase()).origin;
        const result = await transport.connectFromWebSession({ serverOrigin, deviceId: state.device.id, apiRequest: api, identityProvider: window.SereinServerIdentity });
        if (generation !== callSessionGeneration || !state.user || result.quic_moq_session_ready !== true || result.media_ready !== false || result.connected_call !== false) throw new Error('Authenticated WebTransport session did not satisfy the call transport contract.');
        control = window.SereinCallSessionControl.create({ core: window.SereinCore, deviceCrypto: window.SereinDeviceCrypto, signingPrivateKey: state.deviceKeyPair.signingPrivateKey, localDeviceId: state.device.id, transport });
        const consumer = window.SereinCallControlConsumer.create({ core: window.SereinCore, localDeviceId: state.device.id, resolvePinnedDevice: resolvePinnedCallDevice, onControl: handleVerifiedCallSetupControl });
        callSessionTransport = transport; callSessionControl = control; callControlConsumer = consumer;
        // Per-session media evidence: a new QUIC/MOQT session starts with nothing received.
        callCompanionReceivedObjects = 0;
        void pollCallSession(transport, control, generation);
        return control;
      } catch (error) { control?.close(); transport.dispose?.(); throw error; }
      finally { if (openingCallTransport === transport) openingCallTransport = null; }
    })();
    callSessionConnectPromise = pending;
    try { return await pending; } finally { if (callSessionConnectPromise === pending) callSessionConnectPromise = null; }
  }
  async function pollCallSession(transport, control, generation) {
    while (generation === callSessionGeneration && callSessionTransport === transport && callSessionControl === control) {
      try {
        const batch = await transport.poll(500);
        if (generation !== callSessionGeneration || callSessionTransport !== transport) return;
        if (!batch || !Array.isArray(batch.events) || batch.call_connected !== false || batch.media_ready !== false) throw new Error('Call transport returned an invalid readiness or event state.');
        // A missing object count is a broken bridge contract, not evidence of zero media:
        // the readiness check refuses Connected whenever it decoded audio the companion
        // never counted, and an absent count would silently satisfy that check.
        if (!Number.isInteger(batch.received_objects) || batch.received_objects < 0)
          throw new Error('Call companion did not report how many inbound media objects it delivered.');
        callCompanionReceivedObjects = (callCompanionReceivedObjects || 0) + batch.received_objects;
        for (const raw of batch.events) {
          if (generation !== callSessionGeneration || callSessionTransport !== transport) return;
          if (raw?.kind === 'object') {
            const call = activeCallState, audio = callAudioSession, video = callVideoMediaChannel;
            if (!call || call.ending) continue;
            if (raw.namespace === 'rooms') {
              try { await handleRoomMediaObject(raw); } catch { }
              continue;
            }
            // Route by the object's own declared media kind, exactly as the relay stamped it.
            // Audio and video are separate pipelines and separate evidence: an object that
            // this page cannot attribute is not counted as either.
            const kind = await callObjectMediaKind(raw, control);
            if (activeCallState !== call || call.ending || callSessionTransport !== transport) continue;
            if (kind === MEDIA_KIND_VIDEO && video && video === callVideoMediaChannel) {
              callMediaEvidence?.noteObject(kind);
              try { await video.receiveObject(raw); } catch (error) {
                if (activeCallState === call && video === callVideoMediaChannel)
                  callMediaEvidence?.noteVideoBlocked(error.message || 'video object rejected');
              }
              continue;
            }
            if (kind !== MEDIA_KIND_AUDIO || !audio || audio !== callAudioSession) continue;
            callMediaEvidence?.noteObject(kind);
            try { await audio.receiveObject(raw); } catch (error) {
              if (activeCallState === call && !call.ending && audio === callAudioSession)
                await failEndpointCallSetup(error);
            }
            continue;
          }
          if (['publish_ok', 'subscribe_ok', 'request_error'].includes(raw?.kind)) {
            // One poll loop, two media planes: the video channel claims its own track stream
            // and the audio session sees everything else. Both answer by stream id, so a
            // response can never be delivered to the wrong plane.
            let claimed = false;
            if (callRoomMedia) {
              try { claimed = callRoomMedia.handleTrackEvent(raw) === true; } catch { }
            }
            if (!claimed && callVideoMediaChannel) {
              try { claimed = callVideoMediaChannel.handleTrackEvent(raw) === true; } catch (error) {
                if (activeCallState) setActiveCallStatus('VIDEO TRACK FAILED · VIDEO OFF', error.message || 'MOQT video track failed.');
              }
            }
            if (!claimed) {
              try { callAudioSession?.handleTrackEvent(raw); } catch (error) { if (activeCallState) setActiveCallStatus('AUDIO TRACK FAILED · NOT CONNECTED', error.message || 'MOQT media track failed.'); }
            }
            continue;
          }
          if (generation !== callSessionGeneration || callSessionControl !== control) return;
          const event = control.decodeHubEvent(raw);
          if (!event) continue;
          if (event.kind === 'control') {
            const consumer = callControlConsumer;
            if (!consumer || activeCallState?.callId !== event.call_id || activeCallState.ending) continue;
            const call = activeCallState;
            try { await consumer.consume(event); } catch (error) {
              if (callSessionControl === control && activeCallState === call && !call.ending)
                await failEndpointCallSetup(error);
            }
          } else await handleCallHubEvent(event);
        }
      } catch (error) {
        if (generation !== callSessionGeneration || callSessionTransport !== transport) return;
        const call = activeCallState;
        stopCallVideoPlane();
        stopRoomMediaPlane();
        callSessionTransport = null; callSessionControl = null; callControlConsumer?.close(); callControlConsumer = null;
        stopCallMediaReadiness();
        const audio = callAudioSession;
        callAudioSession = null;
        const stoppingAudio = audio?.stop().catch(() => { });
        const canResume = !!call && !call.ending && callLifecycle?.phase === 'connected' && !!callHandshakeCoordinator?.mediaReady;
        // A connected call keeps its confirmed endpoint handshake (and therefore its
        // shared-core media sessions) so the endpoints can prove they still hold both
        // call key layers. Any other loss tears the handshake down immediately.
        if (!canResume) clearCallHandshake();
        control.close(); transport.dispose?.();
        if (canResume && callLifecycleGate(lifecycle => lifecycle.beginReconnect())) {
          call.videoAutoStartAttempted = false;
          callMuted = false;
          stopCallDuration();
          setActiveCallStatus('RECONNECTING · MEDIA PAUSED', 'The authenticated QUIC session dropped. The shared call lifecycle entered its bounded reconnect window; the connected timer is paused and no audio is flowing.');
          armCallReconnectDeadline(call);
          void attemptCallResume();
        } else if (activeCallState === call && call && !call.ending) {
          await finishActiveCall('CALL TRANSPORT LOST · NOT CONNECTED', `The authenticated QUIC session closed. ${error.message || 'Retry the secure connection before placing another call.'}`);
        }
        await stoppingAudio;
        if (!call && state.user && !state.signingOut && generation === callSessionGeneration) {
          setTimeout(() => {
            if (state.user && !state.signingOut && !callSessionTransport && !callSessionConnectPromise && generation === callSessionGeneration)
              void ensureCallSession().catch(() => { });
          }, 3000);
        }
        return;
      }
    }
  }
  function endFailedCallReconnect() {
    const call = activeCallState;
    if (!call || call.ending || callLifecycle?.phase !== 'reconnecting') return;
    call.ending = true;
    stopCallVideoPlane();
    stopCallMediaReadiness();
    const audio = callAudioSession;
    callAudioSession = null;
    if (audio) void audio.stop().catch(() => { });
    if (callRejoinSession) { try { callRejoinSession.close(); } catch {/* ignore */ } callRejoinSession = null; }
    releaseCallLifecycle('reconnect_expired');
    clearCallHandshake();
    activeCallState = null; renderCallPreviewMinibar(); refreshWebCallControls();
    stopCallDuration();
    showCallTerminal({
      title: 'RECONNECT FAILED · CALL ENDED',
      reason: 'The authenticated session did not come back, or the peer did not prove possession of the same call key layers, inside the reconnect window. The call was ended instead of pretending it is still connected.',
      canRetry: !!(call?.contactId), contactId: call?.contactId || null, mediaKind: call?.mediaMode || 1,
    });
  }
  function armCallReconnectDeadline(call) {
    if (callReconnectTimer) { clearTimeout(callReconnectTimer); callReconnectTimer = 0; }
    callReconnectTimer = setTimeout(() => {
      callReconnectTimer = 0;
      if (activeCallState === call && !call.ending && callLifecycle?.phase === 'reconnecting') {
        setActiveCallStatus('RECONNECT FAILED · CALL ENDED', 'The authenticated QUIC session did not come back, or the peer did not prove the call keys, inside the reconnect window. The call was ended instead of pretending it is still connected.');
        endFailedCallReconnect();
      }
    }, 20000);
  }
  async function attemptCallResume() {
    const call = activeCallState;
    if (!call || !callHandshakeCoordinator || callLifecycle?.phase !== 'reconnecting') return;
    setActiveCallStatus('RECONNECTING · PROVING CALL KEYS', 'The shared call lifecycle is re-armed. This device is re-establishing the authenticated QUIC session and will only resume once both endpoints prove they still hold both call key layers.');
    let control = null;
    try { control = await ensureCallSession(); }
    catch (error) {
      if (activeCallState !== call || call.ending || callLifecycle?.phase !== 'reconnecting') return;
      setActiveCallStatus('RECONNECT FAILED · CALL ENDED', `The authenticated QUIC session could not be re-established: ${error.message || 'transport unavailable'}.`);
      endFailedCallReconnect();
      return;
    }
    if (activeCallState !== call || call.ending || callLifecycle?.phase !== 'reconnecting'
      || !control || callSessionControl !== control) return;
    await startCallRejoinProof(call, control);
  }
  async function startCallRejoinProof(call, control) {
    if (activeCallState !== call || call.ending || callLifecycle?.phase !== 'reconnecting'
      || !control || callSessionControl !== control) return false;
    // A peer's reconnected event can follow its reconnecting event while this
    // attempt is in flight. Never replace an in-flight attempt; a completed or
    // expired one from an earlier reconnect window must be replaced.
    if (callRejoinSession && ['sending-proof', 'awaiting-peer', 'resuming'].includes(callRejoinSession.phase)) return true;
    if (callRejoinSession) { try { callRejoinSession.close(); } catch {/* finished */ } callRejoinSession = null; }
    const trackRole = call.isCaller ? 0 : 1;
    let outbound, inbound;
    try {
      outbound = callHandshakeCoordinator.mediaSession(trackRole, 1);
      inbound = callHandshakeCoordinator.mediaSession(1 - trackRole, 1);
    } catch (error) {
      setActiveCallStatus('RECONNECT FAILED · CALL ENDED', `The confirmed endpoint media sessions are no longer available: ${error.message || 'handshake state missing'}.`);
      endFailedCallReconnect();
      return false;
    }
    if (!window.SereinCallRejoin?.createCallRejoin) {
      setActiveCallStatus('RECONNECT FAILED · CALL ENDED', 'This browser build has no shared reconnect driver, so the call cannot be resumed.');
      endFailedCallReconnect();
      return false;
    }
    callRejoinSession = window.SereinCallRejoin.createCallRejoin({
      core: window.SereinCore, outbound, inbound, lifecycle: callLifecycle,
      sendProof: body => control.sendRejoinProof({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: callPeerDeviceId(call), body }),
      onVerified: async () => {
        if (activeCallState !== call || callLifecycle?.phase !== 'reconnecting') throw new Error('Call reconnect context expired.');
        const epoch = call.membershipEpoch || 1;
        if (!callLifecycleGate(lifecycle => lifecycle.peerIdentityVerified())
          || !callLifecycleGate(lifecycle => lifecycle.verifyMembershipEpoch(epoch, epoch))
          || !callLifecycleGate(lifecycle => lifecycle.confirmLayer1())
          || !callLifecycleGate(lifecycle => lifecycle.confirmLayer2())) throw new Error('Reconnect gates could not be re-armed.');
        await restartCallAudioAfterReconnect(call);
      },
      onExpired: async reason => {
        if (activeCallState !== call || call.ending || callLifecycle?.phase !== 'reconnecting') return;
        setActiveCallStatus('RECONNECT FAILED · CALL ENDED', `${reason}. The call was ended instead of pretending it is still connected.`);
        endFailedCallReconnect();
      },
      onStatus: (label, detail) => { if (activeCallState === call && callLifecycle?.phase === 'reconnecting') setActiveCallStatus(label, detail); },
    });
    const attempt = callRejoinSession;
    try {
      const beginning = attempt.begin();
      const pending = pendingCallRejoinProof;
      pendingCallRejoinProof = null;
      if (pending && pending.callId === call.callId && pending.senderDeviceId === callPeerDeviceId(call)) {
        void attempt.acceptPeerProof(pending.payload).catch(error => {
          if (activeCallState === call && callRejoinSession === attempt && !call.ending) void failEndpointCallSetup(error);
        }).finally(() => pending.payload.fill(0));
      } else pending?.payload.fill(0);
      return await beginning;
    }
    catch (error) {
      if (activeCallState !== call || call.ending || callRejoinSession !== attempt) return false;
      setActiveCallStatus('RECONNECT FAILED · CALL ENDED', `The reconnect proof could not be sent over the re-established session: ${error.message || 'call-control failure'}.`);
      endFailedCallReconnect();
      return false;
    }
  }
  async function restartCallAudioAfterReconnect(call) {
    if (activeCallState !== call || call.ending) throw new Error('Call ended during reconnect.');
    if (!callHandshakeCoordinator?.mediaReady || !callSessionTransport)
      throw new Error('The re-established session lost its confirmed endpoint media state.');
    if (callAudioSession?.started) return;
    callMuted = false;
    const audioProfile = callHandshakeCoordinator.audioProfile;
    if (activeCallState !== call || !callSessionTransport) throw new Error('Call ended during reconnect.');
    const session = window.SereinCallAudioSession.create({
      core: window.SereinCore, transport: callSessionTransport, handshake: callHandshakeCoordinator,
      onLevel: noteCallAudioLevel,
      callId: call.callId, membershipEpoch: call.membershipEpoch || 1,
      localDeviceId: state.device.id, peerDeviceId: callPeerDeviceId(call), initiator: !!call.isCaller,
      audioProfile,
      onStatus: (label, detail) => setActiveCallStatus(label, detail),
      onLocalMediaReady: () => callMediaReadiness?.noteLocalMedia({ encoderStarted: true, decoderReady: true }),
      onInboundFrameDecoded: frames => { if (Number.isInteger(frames) && frames >= 0) callDecodedInboundFrames = Math.max(callDecodedInboundFrames, frames); callMediaReadiness?.noteInboundFrameDecoded(frames); },
      onReady: () => {
        if (callLifecycle?.phase !== 'connected') return;
        setActiveCallStatus('RECONNECTED · ENCRYPTED AUDIO BOTH WAYS', 'Both endpoints proved the same call key layers and encrypted audio is flowing again over the re-established QUIC/MOQT session.');
        startCallDuration(); refreshWebCallControls();
      },
    });
    callAudioSession = session;
    // Set up the new proof attempt before the audio callbacks can fire.
    try {
      await startCallMediaReadiness(call);
      if (activeCallState !== call || call.ending || callAudioSession !== session) throw new Error('Call ended during reconnect.');
      await session.start();
      if (activeCallState !== call || call.ending || callAudioSession !== session) throw new Error('Call ended during reconnect.');
    } catch (error) {
      if (callAudioSession === session) { stopCallMediaReadiness(); callAudioSession = null; }
      await session.stop().catch(() => { });
      throw error;
    }
    $('callAudioStart').textContent = 'End call';
    refreshWebCallControls();
  }
  /**
   * Start the mutual media-readiness attempt for the live audio session. Both sides
   * declare the profile they actually run, then each proves it decoded the other's
   * audio; only the peer's signed proof can make the call Connected.
   */
  async function startCallMediaReadiness(call) {
    stopCallMediaReadiness(true);
    callDecodedInboundFrames = 0;
    if (!callAudioSession || !callSessionControl || !window.SereinCallMediaReadiness) throw new Error('Signed media readiness is unavailable.');
    const peerDeviceId = callPeerDeviceId(call), control = callSessionControl, audio = callAudioSession;
    if (!peerDeviceId) throw new Error('The verified call peer is unavailable.');
    const isCurrent = () => activeCallState === call && !call.ending && callSessionControl === control
      && callAudioSession === audio && callMediaReadiness === readiness;
    const readiness = window.SereinCallMediaReadiness.create({
      core: window.SereinCore, callId: call.callId, membershipEpoch: call.membershipEpoch || 1,
      recipientDeviceId: peerDeviceId, mediaProfile: callAudioSession.mediaProfile,
      sendBody: body => {
        if (!isCurrent()) throw new Error('The media-readiness attempt is no longer active.');
        return control.sendMediaReadiness({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: peerDeviceId, body });
      },
      onStatus: (label, detail) => { if (isCurrent()) setActiveCallStatus(label, detail); },
      onError: error => { if (isCurrent()) void failEndpointCallSetup(error); },
      onMutual: () => {
        if (!isCurrent()) return;
        // The audio session can only decode what the QUIC companion really received.
        // If it decoded frames while the companion counted none, the pipeline is
        // lying and the call must not be claimed as Connected.
        if (callDecodedInboundFrames > 0 && callCompanionReceivedObjects === 0) {
          void failEndpointCallSetup(new Error('Call media pipeline decoded audio the QUIC companion never received.'));
          return;
        }
        if (!callLifecycleGate(lifecycle => lifecycle.confirmMutualMedia())) return;
        markWebCallConnected();
      },
    });
    callMediaReadiness = readiness;
    await readiness.begin();
    if (!isCurrent()) throw new Error('The media-readiness attempt is no longer active.');
    if (pendingCallMediaDeclaration) {
      const pending = pendingCallMediaDeclaration; pendingCallMediaDeclaration = null;
      try { if (pending.callId === call.callId) await readiness.acceptPeer(pending); }
      finally { pending.payload.fill(0); }
    }
    return readiness;
  }
  function stopCallMediaReadiness(preservePending = false) {
    if (!preservePending && pendingCallMediaDeclaration) { pendingCallMediaDeclaration.payload.fill(0); pendingCallMediaDeclaration = null; }
    if (!callMediaReadiness) return;
    try { callMediaReadiness.close(); } catch {/* already closed */ }
    callMediaReadiness = null;
  }
  /**
   * The remote device of a two-party call, from either side.
   *
   * `recipientDeviceId` is *the contact the caller dialled* — the callee's device, not the
   * caller's. A callee that reused it would address its own device: rejoin proofs, media
   * readiness and hang-up would all be built for the wrong peer, and the more complete
   * `participants` list on the caller's side is where the callee learns the caller's device.
   * One accessor keeps every caller on the right side of that asymmetry.
   */
  function callPeerDeviceId(call) {
    if (!call) return null;
    if (call.isCaller) return call.recipientDeviceId || null;
    return call.callerDeviceId || null;
  }
  function crewPeerDeviceId(call) { return callPeerDeviceId(call); }
  async function closeCallSession() {
    stopCallVideoPlane();
    callSessionGeneration++;
    openingCallTransport?.dispose(); openingCallTransport = null;
    const transport = callSessionTransport, control = callSessionControl, consumer = callControlConsumer;
    callSessionTransport = null; callSessionControl = null; callControlConsumer = null; callSessionConnectPromise = null;
    consumer?.close();
    stopCallMediaReadiness();
    if (callAudioSession) { await callAudioSession.stop().catch(() => { }); callAudioSession = null; }
    callDeadlines?.cancel();
    clearCallHandshake();
    if (control) control.close();
    if (transport) { try { await transport.close(); } catch { transport.dispose?.(); } }
    const incoming = $('callIncomingDialog'); if (incoming?.open) incoming.close(); stopIncomingRingtone('call_teardown'); incomingCallState = null; resetIncomingAnswerControl();
    releaseCallLifecycle('local_end');
    activeCallState = null;
  }
  function setActiveCallStatus(label, detail) {
    if (callPreviewState?.callId === activeCallState?.callId) {
      $('callPreviewStatus').textContent = shortCallHeaderLabel(label);
      $('callPreviewModeNote').textContent = shortCallSubtitle(label, detail);
    }
    if (activeCallState) { activeCallState.status = label; activeCallState.detail = detail; $('callPreviewEnd').setAttribute('aria-label', 'End call'); $('callReadinessClose').setAttribute('aria-label', 'Minimize call'); }
    paintCallStagePhase(); paintCallDock();
    renderCallPreviewMinibar();
  }
  /**
   * "More" holds the actions that do not deserve a permanent dock slot: the call's own detail
   * line, adding a person, and the audio/video choice. Both the header button and the dock
   * button open the same panel, so the panel's expanded state is mirrored onto both.
   */
  function setCallMorePanel(open) {
    const panel = $('callStageMorePanel');
    if (!panel) return;
    panel.hidden = !open;
    for (const id of ['callPreviewMore', 'callPreviewMoreDock']) {
      const button = $(id);
      if (button) button.setAttribute('aria-expanded', String(!!open));
    }
    if (open) {
      const detail = $('callPreviewDetail');
      if (detail) detail.textContent = activeCallState
        ? `${activeCallState.status}. ${activeCallState.detail || ''}`.trim()
        : 'No call is active. Starting a call creates a transient room; nothing about it is stored.';
    }
  }
  function toggleCallMorePanel() { $('callStageMorePanel').hidden ? setCallMorePanel(true) : setCallMorePanel(false); }
  async function finishActiveCall(label, detail, reason = 'remote_end') {
    const call = activeCallState; if (!call || call.ending) return;
    call.ending = true;
    stopOutgoingRingback();
    stopCallVideoPlane();
    stopRoomMediaPlane();
    stopCallDuration();
    stopCallMediaReadiness();
    releaseCallLifecycle(reason);
    callDeadlines?.cancel(call.callId);
    const audio = callAudioSession;
    callAudioSession = null;
    setActiveCallStatus(label, audio?.started ? `${detail} Encrypted audio capture and playback are stopping.` : detail);
    if (audio) await audio.stop().catch(() => { });
    if (activeCallState !== call) return;
    clearCallHandshake(call.callId);
    callRosterState = null;
    if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
    const stageMount = $('callVideoStage'); if (stageMount) stageMount.hidden = true;
    const terminal = { contactId: call.contactId, mediaKind: call.requestedMediaMode || call.mediaMode || 1 };
    activeCallState = null; renderCallPreviewMinibar();
    $('callAudioStart').disabled = true; $('callAudioStart').textContent = 'Retry audio';
    $('callStartControl').textContent = 'Start call request'; $('callStartControl').disabled = false;
    $('callPreviewAudio').disabled = false;
    $('callPreviewVideo').disabled = false;
    $('callPreviewVideo').title = 'Start a video call; the camera is requested after answer and endpoint verification.';
    showCallTerminal({ title: label, reason: detail, canRetry: true, ...terminal });
  }
  async function failEndpointCallSetup(error) {
    const call = activeCallState; if (!call || call.ending) return;
    call.ending = true;
    stopOutgoingRingback();
    stopCallVideoPlane();
    stopRoomMediaPlane();
    stopCallDuration();
    stopCallMediaReadiness();
    releaseCallLifecycle('media_failed');
    callDeadlines?.cancel(call.callId);
    const description = String(error?.message || 'Endpoint key setup failed.');
    console.warn('Call setup failed:', description);
    const audioWasActive = !!callAudioSession?.started;
    setActiveCallStatus(audioWasActive ? 'MEDIA AUTHENTICATION FAILED · NOT CONNECTED' : 'CALL SETUP FAILED · NOT CONNECTED',
      audioWasActive ? `${description} Audio capture and playback are stopping; the signed call session will be ended.` : `${description} No call media was started.`);
    if (callAudioSession) { await callAudioSession.stop().catch(() => { }); callAudioSession = null; }
    clearCallHandshake(call.callId);
    callRosterState = null;
    if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
    const stageMount = $('callVideoStage'); if (stageMount) stageMount.hidden = true;
    try {
      if (call.isCaller) await callSessionControl?.endCall({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: callPeerDeviceId(call) });
      else await callSessionControl?.leaveCall({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: callPeerDeviceId(call) });
    } catch { }
    const terminal = { contactId: call.contactId, mediaKind: call.requestedMediaMode || call.mediaMode || 1 };
    activeCallState = null; renderCallPreviewMinibar(); $('callStartControl').textContent = 'Start call request'; $('callStartControl').disabled = false;
    $('callPreviewAudio').disabled = false; $('callPreviewVideo').disabled = false;
    showCallTerminal({ title: 'CALL SETUP FAILED', reason: description, canRetry: true, ...terminal });
  }
  function callUuidBytes(value) {
    const text = String(value || '').replaceAll('-', '');
    if (!/^[0-9a-fA-F]{32}$/.test(text)) throw new Error('Call identifier is not a canonical UUID.');
    const bytes = new Uint8Array(16);
    for (let index = 0; index < 16; index += 1)bytes[index] = parseInt(text.slice(index * 2, index * 2 + 2), 16);
    return bytes;
  }
  async function ensureCallLifecycle(callId) {
    if (callLifecycle && callLifecycleCallId === callId) return callLifecycle;
    releaseCallLifecycle('local_end');
    if (!window.SereinCore?.createCallLifecycle) throw new Error('The shared call lifecycle is unavailable in this browser build.');
    const callBytes = callUuidBytes(callId), localBytes = callUuidBytes(state.device?.id);
    try { callLifecycle = await window.SereinCore.createCallLifecycle({ callId: callBytes, localDeviceId: localBytes }); }
    finally { callBytes.fill(0); localBytes.fill(0); }
    callLifecycleCallId = callId;
    return callLifecycle;
  }
  function callLifecycleGate(operation) {
    if (!callLifecycle) return false;
    try { operation(callLifecycle); return true; } catch (error) {
      console.warn('Call lifecycle gate rejected:', error?.message || error, 'phase=', (() => { try { return callLifecycle?.phase; } catch { return 'unknown'; } })());
      if (activeCallState) setActiveCallStatus('CALL GATE REJECTED · NOT CONNECTED', `The shared call lifecycle rejected a setup gate: ${error.message || 'invalid state transition'}. The call cannot be shown as Connected.`);
      return false;
    }
  }
  function stopCallDuration() {
    if (callDurationTimer) { clearInterval(callDurationTimer); callDurationTimer = 0; }
    const time = $('callPreviewTime'); if (time) time.textContent = 'Not connected';
    const mini = $('callPreviewMiniDetail');
    if (mini && !activeCallState) mini.textContent = 'No call is active; this is only a screen preview.';
  }
  function formatCallDuration(ms) {
    const total = Math.max(0, Math.floor(ms / 1000)), hours = Math.floor(total / 3600), minutes = Math.floor((total % 3600) / 60), seconds = total % 60;
    const pad = value => String(value).padStart(2, '0');
    return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${pad(minutes)}:${pad(seconds)}`;
  }
  function startCallDuration() {
    stopCallDuration();
    const paint = () => {
      const raw = callLifecycle?.connectedElapsedMs;
      const elapsed = typeof raw === 'number' ? raw + (activeCallState?.carryElapsedMs || 0) : null;
      const time = $('callPreviewTime');
      if (time && typeof elapsed === 'number') time.textContent = formatCallDuration(elapsed);
      const mini = $('callPreviewMiniDetail');
      if (mini && typeof elapsed === 'number' && activeCallState) mini.textContent = `Connected · ${formatCallDuration(elapsed)} · tap Return to call.`;
      const miniTimer = $('callPreviewMiniTimer');
      if (miniTimer) {
        const showTimer = typeof elapsed === 'number' && callStagePhase() === 'connected';
        miniTimer.hidden = !showTimer;
        if (showTimer) miniTimer.textContent = formatCallDuration(elapsed);
      }
    };
    paint();
    callDurationTimer = setInterval(paint, 1000);
  }
  function refreshWebCallControls() {
    const connected = callLifecycle?.phase === 'connected';
    const mute = $('callPreviewMute'), speaker = $('callPreviewSpeaker');
    if (mute) {
      mute.disabled = !(connected || callRoomMedia?.started) || (!callAudioSession?.started && !callRoomMedia?.started);
      mute.setAttribute('aria-pressed', callMuted ? 'true' : 'false');
      mute.querySelector('small').textContent = callMuted ? 'Unmute' : 'Mute';
      const muteSvg = mute.querySelector('svg');
      if (muteSvg) {
        muteSvg.innerHTML = callMuted
          ? '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3M3 3l18 18"/>'
          : '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/>';
      }
    }
    const pip = $('callPreviewPip'), remote = $('callVideoRemoteTile');
    if (pip) {
      const docPip = typeof window.documentPictureInPicture?.requestWindow === 'function';
      const canvasPip = document.pictureInPictureEnabled === true && typeof HTMLCanvasElement.prototype.captureStream === 'function'
        && typeof HTMLVideoElement.prototype.requestPictureInPicture === 'function';
      const supported = docPip || canvasPip;
      pip.disabled = !callPipOutput && (!supported || !connected || !activeCallState);
      pip.title = supported ? 'Show this call in picture-in-picture.' : 'Picture-in-picture is not supported by this browser.';
      pip.querySelector('small').textContent = callPipOutput ? 'Exit PiP' : 'PiP';
    }
    if (speaker) {
      speaker.disabled = true;
      speaker.title = 'A browser cannot route call audio to a specific output device; use the operating system volume/output picker.';
      speaker.setAttribute('aria-disabled', 'true');
      speaker.querySelector('small').textContent = 'Speaker';
    }
  }
  let callPipOutput = null;
  async function stopCallPip() {
    const output = callPipOutput;
    callPipOutput = null;
    if (output) {
      clearInterval(output.timer);
      if (output.kind === 'document') {
        try { output.win?.close(); } catch { }
      } else {
        output.stream?.getTracks().forEach(track => track.stop());
        output.video.pause();
        output.video.srcObject = null;
        try { output.canvas.getContext('2d')?.clearRect(0, 0, output.canvas.width, output.canvas.height); } catch { }
        if (document.pictureInPictureElement === output.video && typeof document.exitPictureInPicture === 'function')
          try { await document.exitPictureInPicture(); } catch { }
      }
    }
    refreshWebCallControls();
  }
  function drawCallPipCard(context, canvas, remote, tile) {
    if (!activeCallState) return;
    if (callVideoMediaChannel && remote && tile && !tile.hidden && remote.width > 0 && remote.height > 0) {
      if (canvas.width !== remote.width || canvas.height !== remote.height) { canvas.width = remote.width; canvas.height = remote.height; }
      try { context.drawImage(remote, 0, 0, canvas.width, canvas.height); } catch { }
      const elapsed = callLifecycle?.connectedElapsedMs;
      if (typeof elapsed === 'number') {
        const badge = formatCallDuration(elapsed);
        context.fillStyle = 'rgba(4, 12, 9, 0.72)';
        context.beginPath();
        if (context.roundRect) context.roundRect(12, 12, 74, 26, 13);
        else context.rect(12, 12, 74, 26);
        context.fill();
        context.fillStyle = '#f3fff8';
        context.font = '600 13px system-ui, sans-serif';
        context.textAlign = 'center'; context.textBaseline = 'middle';
        context.fillText(badge, 49, 25);
      }
      return;
    }
    const w = canvas.width, h = canvas.height, cx = w / 2, cy = h / 2 - 22;
    const bg = context.createRadialGradient(cx, cy, 18, cx, h / 2, Math.max(w, h) * 0.72);
    bg.addColorStop(0, '#16382c');
    bg.addColorStop(1, '#07110e');
    context.fillStyle = bg;
    context.fillRect(0, 0, w, h);
    const name = String(activeCallState.name || 'Contact');
    const initials = name.trim().split(/\s+/).filter(Boolean).slice(0, 2).map(p => p[0] || '').join('').toUpperCase() || 'S';
    context.strokeStyle = callMuted ? 'rgba(245, 158, 11, 0.55)' : 'rgba(52, 211, 153, 0.48)';
    context.lineWidth = 4;
    context.beginPath(); context.arc(cx, cy, 52, 0, Math.PI * 2); context.stroke();
    context.fillStyle = '#1f5443';
    context.beginPath(); context.arc(cx, cy, 45, 0, Math.PI * 2); context.fill();
    context.fillStyle = '#eafff5';
    context.font = '700 32px system-ui, sans-serif';
    context.textAlign = 'center'; context.textBaseline = 'middle';
    context.fillText(initials, cx, cy + 1);
    context.font = '600 22px system-ui, sans-serif';
    context.fillText(name.slice(0, 24), cx, cy + 72);
    const elapsed = callLifecycle?.connectedElapsedMs;
    const clock = typeof elapsed === 'number' ? formatCallDuration(elapsed) : 'Live';
    const pillText = callMuted ? `Muted · ${clock}` : `Live · ${clock}`;
    context.font = '600 14px system-ui, sans-serif';
    const pillW = Math.max(120, context.measureText(pillText).width + 36);
    context.fillStyle = callMuted ? 'rgba(217, 119, 6, 0.28)' : 'rgba(16, 185, 129, 0.22)';
    context.beginPath();
    if (context.roundRect) context.roundRect(cx - pillW / 2, cy + 92, pillW, 28, 14);
    else context.rect(cx - pillW / 2, cy + 92, pillW, 28);
    context.fill();
    context.fillStyle = callMuted ? '#fcd34d' : '#6ee7b7';
    context.fillText(pillText, cx, cy + 106);
    context.fillStyle = 'rgba(226, 245, 238, 0.45)';
    context.font = '500 11px system-ui, sans-serif';
    context.fillText('Serein · End-to-end encrypted', cx, h - 18);
  }
  async function toggleCallPip() {
    if (callPipOutput) { await stopCallPip(); return; }
    if (document.pictureInPictureElement) return;
    const remote = $('callVideoRemoteCanvas'), tile = $('callVideoRemoteTile');
    const hasRemoteVideo = !!(callVideoMediaChannel && remote && tile && !tile.hidden);
    if (!activeCallState || callLifecycle?.phase !== 'connected') {
      toast('Picture-in-picture is available once the call is connected.');
      return;
    }
    if (typeof window.documentPictureInPicture?.requestWindow === 'function') {
      try {
        const pipWin = await window.documentPictureInPicture.requestWindow({ width: 320, height: 220 });
        const doc = pipWin.document;
        doc.body.style.cssText = 'margin:0;height:100vh;display:flex;flex-direction:column;background:radial-gradient(circle at 50% 35%,#16382c,#07110e);color:#eafff5;font-family:system-ui,sans-serif;overflow:hidden;';
        const canvas = doc.createElement('canvas');
        canvas.width = 480; canvas.height = 320;
        canvas.style.cssText = 'width:100%;flex:1;min-height:0;display:block;object-fit:contain;';
        const bar = doc.createElement('div');
        bar.style.cssText = 'display:flex;gap:8px;padding:8px 10px;background:rgba(4,12,9,0.78);justify-content:center;align-items:center;';
        const mkBtn = (label, bg, fg) => {
          const b = doc.createElement('button');
          b.type = 'button'; b.textContent = label;
          b.style.cssText = `border:0;border-radius:999px;padding:6px 12px;font-size:12px;font-weight:600;cursor:pointer;background:${bg};color:${fg};`;
          return b;
        };
        const muteBtn = mkBtn(callMuted ? 'Unmute' : 'Mute', callMuted ? '#d97706' : 'rgba(255,255,255,0.16)', '#fff');
        const backBtn = mkBtn('Return', 'rgba(255,255,255,0.16)', '#fff');
        const endBtn = mkBtn('End', '#dc2626', '#fff');
        muteBtn.addEventListener('click', () => { void toggleCallMute(); });
        backBtn.addEventListener('click', () => { void stopCallPip(); void resumeCallReadiness(); });
        endBtn.addEventListener('click', () => { void stopCallPip(); void endCallControl(); });
        bar.append(muteBtn, backBtn, endBtn);
        doc.body.append(canvas, bar);
        const context = canvas.getContext('2d');
        const paint = () => {
          if (!activeCallState || !context) return;
          drawCallPipCard(context, canvas, remote, tile);
          muteBtn.textContent = callMuted ? 'Unmute' : 'Mute';
          muteBtn.style.background = callMuted ? '#d97706' : 'rgba(255,255,255,0.16)';
        };
        paint();
        const output = { kind: 'document', win: pipWin, canvas, timer: setInterval(paint, hasRemoteVideo ? 66 : 400) };
        callPipOutput = output;
        pipWin.addEventListener('pagehide', () => {
          if (callPipOutput !== output) return;
          callPipOutput = null;
          clearInterval(output.timer);
          refreshWebCallControls();
        }, { once: true });
        refreshWebCallControls();
        return;
      } catch {
        // Fall through to standard video/canvas Picture-in-Picture.
      }
    }
    const probeCanvas = remote || document.createElement('canvas');
    if (document.pictureInPictureEnabled !== true || typeof probeCanvas.captureStream !== 'function'
      || typeof HTMLVideoElement.prototype.requestPictureInPicture !== 'function') {
      toast('Picture-in-picture is not supported by this browser.');
      return;
    }
    const video = document.createElement('video');
    video.muted = true; video.playsInline = true; video.autoplay = true;
    const canvas = document.createElement('canvas');
    canvas.width = 480;
    canvas.height = 320;
    const context = canvas.getContext('2d');
    if (!context) throw new Error('Picture-in-picture canvas is unavailable.');
    const draw = () => drawCallPipCard(context, canvas, remote, tile);
    draw();
    const stream = canvas.captureStream(15);
    const output = { kind: 'canvas', video, canvas, stream, timer: setInterval(draw, hasRemoteVideo ? 66 : 500) };
    callPipOutput = output;
    video.addEventListener('leavepictureinpicture', () => {
      if (callPipOutput !== output) return;
      callPipOutput = null;
      clearInterval(output.timer);
      output.stream.getTracks().forEach(track => track.stop());
      output.video.pause(); output.video.srcObject = null;
      try { context.clearRect(0, 0, canvas.width, canvas.height); } catch { }
      refreshWebCallControls();
    }, { once: true });
    try {
      video.srcObject = stream;
      await video.play();
      if (callPipOutput !== output) return;
      await video.requestPictureInPicture();
      if (callPipOutput !== output) {
        if (document.pictureInPictureElement === output.video) await document.exitPictureInPicture();
        return;
      }
      refreshWebCallControls();
    } catch (error) {
      if (callPipOutput !== output) return;
      await stopCallPip();
      toast(error.message || 'Picture-in-picture could not start.');
    }
  }
  function markWebCallConnected() {
    if (!activeCallState || activeCallState.ending || !callMediaReadiness?.mutual || callLifecycle?.phase === 'connected') return;
    if (!callLifecycleGate(lifecycle => {
      if (lifecycle.phase === 'reconnecting') lifecycle.resumeConnected();
      else lifecycle.mediaReady();
    })) return;
    if (callLifecycle.phase !== 'connected') {
      setActiveCallStatus('LOCAL MEDIA READY · PEER PROOF PENDING', 'This endpoint is capturing and playing encrypted audio, but the peer has not yet signed the readiness proof for this call. The call is not shown as Connected until it does.');
      return;
    }
    setActiveCallStatus('CONNECTED · MUTUAL MEDIA READINESS PROVEN', `Both endpoints declared the same audio profile (${callAudioSession?.audioProfile === 2 ? 'PCM16 16 kHz' : 'Opus 48 kHz'}), each proved it decoded the other's encrypted audio, and the media is flowing over QUIC/MOQT.`);
    startCallDuration();
    refreshWebCallControls();
    // A video call starts its camera only here: after both endpoints proved media readiness.
    // Asking earlier would open a camera for a call that might never connect.
    const call = activeCallState;
    if (call.mediaMode === 2 && !call.videoAutoStartAttempted) {
      call.videoAutoStartAttempted = true;
      void startCallVideoPlane({ startCameraOff: !!call.startWithCameraOff }).then(result => {
        if (!result.started && activeCallState === call && !call.ending && callLifecycle?.phase === 'connected') {
          $('callControlStatus').textContent = `Audio connected; video unavailable: ${result.reason}`;
          toast($('callControlStatus').textContent);
        }
      });
    }
  }
  async function toggleCallMute() {
    if (!callAudioSession?.started && !callRoomMedia?.started) return;
    try {
      callMuted = callAudioSession?.started ? callAudioSession.setMuted(!callMuted) : !callMuted;
      refreshWebCallControls();
      if (activeCallState && callLifecycle?.phase === 'connected') {
        setActiveCallStatus(callRoomSession?.committed ? 'GROUP KEYS COMMITTED · MEDIA UNCONFIRMED' : 'CONNECTED · ENCRYPTED AUDIO BOTH WAYS', callMuted ? 'Microphone muted' : 'End-to-end encrypted audio active');
      }
    } catch (error) { toast(error.message || 'Microphone mute could not be changed.'); }
  }
  function releaseCallLifecycle(reason) {
    stopCallDuration();
    if (callReconnectTimer) { clearTimeout(callReconnectTimer); callReconnectTimer = 0; }
    if (pendingCallRejoinProof) { pendingCallRejoinProof.payload.fill(0); pendingCallRejoinProof = null; }
    if (callRejoinSession) { try { callRejoinSession.close(); } catch {/* ignore */ } callRejoinSession = null; }
    callMuted = false;
    const lifecycle = callLifecycle;
    callLifecycle = null; callLifecycleCallId = null;
    if (lifecycle) { try { lifecycle.end(reason); } catch {/* already ended */ } try { lifecycle.close(); } catch {/* ignore */ } }
    refreshWebCallControls();
  }
  // ---- web push wake-ups (0.5.100-dev) -------------------------------------------------------
  // A browser tab cannot be woken once it is closed, but a live tab's service worker can be, and
  // that is the difference between "the web client rings while you are looking at it" and "the web
  // client is a client". Registration is explicit (a button, from a click) because a notification
  // permission prompt nobody asked for is denied by reflex and cannot be asked for again.
  let webPushState = { state: 'unknown', label: 'Call wake-ups not checked yet', detail: '', tone: 'warn' };
  let webPushListenerBound = false;
  function webPushRow() {
    const button = $('webPushEnable'), status = $('webPushStatus');
    if (!button || !status) return;
    status.textContent = webPushState.label;
    status.dataset.tone = webPushState.tone || 'warn';
    if (webPushState.detail) status.title = webPushState.detail;
    else status.removeAttribute('title');
    // Only an actionable refusal or an unfinished state gets a button; a registered tab shows
    // what it is and offers no fake switch.
    const actionable = ['needs_permission', 'blocked', 'failed', 'unsupported', 'not_configured'].includes(webPushState.state);
    button.hidden = !actionable;
    button.disabled = webPushState.state === 'unsupported' || webPushState.state === 'not_configured';
    button.textContent = webPushState.state === 'blocked' ? 'Check site settings' : webPushState.state === 'failed' ? 'Try again' : 'Enable call wake-ups';
    if (webPushState.delivery) status.title = `Server reports ${webPushState.delivery}.`;
  }
  async function enableWebPushWakeUps() {
    if (!window.SereinWebPush) { toast('This build did not load the web push module.'); return; }
    webPushState = { ...webPushState, state: 'registering', label: 'Registering this tab for call wake-ups…', tone: 'warn' };
    webPushRow();
    try {
      const result = await window.SereinWebPush.register({
        apiBase: configuredApiBase(),
        permissionRequest: () => Notification.requestPermission(),
      });
      webPushState = result;
    } catch (error) {
      webPushState = { state: 'failed', label: 'Call wake-up registration failed', detail: error.message || 'unknown error', tone: 'bad' };
    }
    webPushRow();
  }
  function bindWebPushRow() {
    const button = $('webPushEnable');
    if (button && !button.dataset.bound) { button.dataset.bound = '1'; button.addEventListener('click', () => { void enableWebPushWakeUps(); }); }
    webPushRow();
  }
  /**
   * A wake-up that reached this page. The worker cannot decide which call is ringing — it has no
   * session — so the page redeems the nonce and then behaves exactly as it does for a hub event:
   * an invitation either appears or it does not.
   */
  async function claimWebPushRing(nonce) {
    if (!state.user) {/* the claim needs the account session; the invitation stays pending server-side */return; }
    if (typeof nonce !== 'string' || !nonce) return;
    try {
      const claimed = await window.SereinWebPush.claim({ nonce, apiBase: configuredApiBase() });
      if (!claimed) return; // redeemed by another device, expired, or withdrawn — silence is correct
      if (incomingCallState && incomingCallState.call_id !== claimed.callId) return;
      // The claim carries the invitation itself: a tab that was woken was asleep when the hub
      // queued `invite`, so nothing else will deliver it. Show the real dialog; if the server
      // sent no invitation (the call ended between redemption and the snapshot), say so instead
      // of ringing for something the user cannot answer.
      if (claimed.invitation && !incomingCallState) {
        try { await handleCallHubEvent(claimed.invitation); } catch {/* the socket path stays authoritative */ }
        return;
      }
      if (incomingCallState && incomingCallState.call_id === claimed.callId) return;
      await refreshContacts().catch(() => { });
      toast('That call ended before this tab could show it. Nothing is ringing.');
    } catch (error) {
      callMediaEvidence?.noteVideoBlocked?.(error.message || 'ring claim failed');
    }
  }
  function bindWebPushWakeUps() {
    if (webPushListenerBound) return;
    if (!('serviceWorker' in navigator)) { webPushState = { state: 'unsupported', label: 'Call wake-ups unavailable on this browser', detail: 'No service worker push in this browser.', tone: 'bad' }; webPushRow(); return; }
    webPushListenerBound = true;
    navigator.serviceWorker.addEventListener('message', event => {
      if (event.data?.kind === 'serein:ring') void claimWebPushRing(event.data.nonce);
    });
    // A notification click opens `?ring=<nonce>`; claim it once and strip it from the URL so a
    // reload cannot replay a redeemed nonce.
    try {
      const url = new URL(location.href);
      const ring = url.searchParams.get('ring');
      if (ring) { url.searchParams.delete('ring'); history.replaceState(null, '', url.toString()); void claimWebPushRing(ring); }
    } catch {/* a malformed URL is not worth a crash */ }
    // Re-register on every load when permission is already granted: a push service can rotate a
    // subscription, and the server row is only as fresh as the last registration.
    if (window.SereinWebPush && typeof Notification !== 'undefined' && Notification.permission === 'granted') {
      void window.SereinWebPush.register({ apiBase: configuredApiBase() }).then(result => { webPushState = result; webPushRow(); }).catch(() => { });
    }
  }
  async function handleCallHubEvent(event) {
    // The hub sends a full roster snapshot with every call event; fold it before anything else so
    // the stage always renders the room the hub actually has. Ids only, in memory, no persistence.
    if (window.SereinCallRoster && event && typeof event === 'object') {
      if (event.kind === 'invite') {
        // An incoming invitation is not a room we are in yet.
      } else if (!callRosterState || !callRosterState.callId || callRosterState.callId === event.call_id) {
        callRosterState = window.SereinCallRoster.apply(callRosterState || window.SereinCallRoster.empty(event.call_id), event, { selfUserId: callSelfUserId() });
        if (callVideoStageView) renderCallVideoStage();
      }
    }
    if (event.kind === 'invite') {
      if (event.caller_user_id === state.user?.id) return;
      let contact = state.contacts.find(item => item.id === event.caller_user_id && !item.deleted && !item.blocked && !item.historyOnly);
      if (!contact || !contact.devices.some(device => device.id === event.caller_device_id)) {
        await refreshContacts().catch(() => { });
        contact = state.contacts.find(item => item.id === event.caller_user_id && !item.deleted && !item.blocked && !item.historyOnly);
      }
      if (!contact || !contact.devices.some(device => device.id === event.caller_device_id)) return;
      if (incomingCallState && incomingCallState.call_id !== event.call_id) return;
      const groupInvite = Array.isArray(event.participants) && event.participants.length > 2;
      const roomCapable = !!(window.SereinCore?.roomCallAvailable && window.SereinCallRoomSession?.create);
      incomingCallState = { ...event, contact, groupInvite };
      callDeadlines?.arm(event.call_id, 'ringing');
      const incomingName = contact.name || contact.username || 'Serein contact';
      $('incomingCallName').textContent = incomingName;
      $('incomingCallInitials').textContent = incomingName.trim().split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0] || '').join('').toUpperCase() || 'S';
      $('incomingCallMode').textContent = groupInvite
        ? (roomCapable
          ? `Group call with ${event.participants.length - 1} other members (${event.media_mode === 'video' ? 'video requested' : 'audio'})`
          : `Group call with ${event.participants.length - 1} other members · rebuilt room WASM required`)
        : event.media_mode === 'video'
          ? 'Video call request · answer with audio or video'
          : 'Audio call request';
      $('incomingCallStatus').textContent = groupInvite && !roomCapable
        ? 'Group calls need the rebuilt shared WASM core with room exports. Declining affects only your invitation and never ends an established call.'
        : 'Incoming hub-routed invitation. Answering claims your account’s single seat for this call — if another of your devices answers first, this one stops ringing. Camera, microphone, keys, and media are not ready.';
      $('callAnswerIncoming').disabled = groupInvite && !roomCapable;
      const declineBtn = $('callDeclineIncoming');
      if (declineBtn) declineBtn.disabled = false;
      $('callAnswerIncoming').title = groupInvite && !roomCapable
        ? 'Rebuilt shared WASM core with room exports is required to join group calls.'
        : 'Answer this call with audio';
      const videoAnswerBtn = $('callAnswerIncomingVideo');
      if (videoAnswerBtn) {
        const allowVideoAnswer = event.media_mode === 'video' && (!groupInvite || roomCapable);
        videoAnswerBtn.disabled = !allowVideoAnswer;
        videoAnswerBtn.setAttribute('aria-disabled', String(!allowVideoAnswer));
        videoAnswerBtn.title = allowVideoAnswer ? 'Answer this call with video (falls back to audio if unsupported)' : 'Video answer requires a compatible incoming video call.';
      }
      $('callIncomingDialog').showModal();
      startIncomingRingtone();
      return;
    }
    if (event.kind === 'security_ended') {
      // The hub destroyed the room because a security violation could not be
      // contained. Every member must start a new call with fresh keys; continuing
      // on this one would keep media flowing in a room the server no longer hosts.
      if (incomingCallState && incomingCallState.call_id === event.call_id) {
        callDeadlines?.cancel(event.call_id);
        stopIncomingRingtone('security_ended');
        incomingCallState = null;
        const dialog = $('callIncomingDialog'); if (dialog.open) dialog.close();
      }
      if (activeCallState && activeCallState.callId === event.call_id)
        await finishActiveCall('CALL ENDED FOR SECURITY', 'The hub destroyed this room because a security violation could not be contained. Start a new call with fresh keys.');
      else $('callControlStatus').textContent = 'The hub ended that call for security reasons. Start a new call with fresh keys.';
      return;
    }
    if (event.kind === 'call_refused') {
      // A refused AddMember (target busy in another call) must never tear down an established call.
      if (callEventKeepsEstablishedRoom(event, activeCallState)) {
        callRoomSession?.abortStage();
        setActiveCallStatus('INVITEE BUSY · CALL CONTINUES', 'That account is already in another call on one of its devices. The existing call continues.');
        return;
      }
      // The hub refused to place the call because one of the two accounts is already
      // inside another call. Anything the caller's UI showed as "calling" is a lie.
      const busyAccount = event.sender_user_id || null;
      if (activeCallState && activeCallState.callId === event.call_id && activeCallState.isCaller) {
        const busyIsSelf = !!busyAccount && !!state.user?.id && busyAccount === state.user.id;
        await finishActiveCall('CALL NOT PLACED', busyIsSelf
          ? 'This account is already in another call on one of its devices. Leave that call before starting a new one.'
          : 'That account is already in another call on one of its devices. The call was not placed.');
      } else {
        $('callControlStatus').textContent = 'The hub refused a call request because one of the accounts is already in another call.';
      }
      return;
    }
    if (event.kind === 'invite_withdrawn') {
      // Either this account joined another call (so its ringing here is withdrawn) or
      // the account this device is calling joined a different call first.
      if (incomingCallState && incomingCallState.call_id === event.call_id) {
        callDeadlines?.cancel(event.call_id);
        stopIncomingRingtone('invite_withdrawn');
        incomingCallState = null;
        const dialog = $('callIncomingDialog'); if (dialog.open) dialog.close();
        $('callControlStatus').textContent = 'That invitation was withdrawn because this account joined another call. One account holds one active call across all of its devices.';
      }
      if (activeCallState && activeCallState.callId === event.call_id && activeCallState.isCaller)
        await finishActiveCall('CALL ENDED', 'The invited account joined another call, so this call could not be placed. One account holds one active call across all of its devices.');
      return;
    }
    if (event.kind === 'seat_taken') {
      // Authoritative single-seat signal from the hub: another device of *this*
      // account claimed the call. This device must stop ringing, because no answer
      // it could send would ever be accepted.
      if (event.sender_device_id && event.sender_device_id === state.device?.id) return;
      if (incomingCallState && incomingCallState.call_id === event.call_id) {
        callDeadlines?.cancel(event.call_id);
        stopIncomingRingtone('answered_elsewhere');
        incomingCallState = null;
        const dialog = $('callIncomingDialog'); if (dialog.open) dialog.close();
      }
      $('callControlStatus').textContent = 'Answered on another of your devices. One account holds one seat per call, so this device cannot answer it too.';
      return;
    }
    if (incomingCallState && event.call_id === incomingCallState.call_id) {
      if (event.kind === 'participant_connecting') {
        const claimed = Array.isArray(event.participants) ? event.participants.find(item => item?.user_id === state.user?.id) : null;
        if (claimed?.device_id && claimed.device_id !== state.device?.id) {
          callDeadlines?.cancel(event.call_id);
          stopIncomingRingtone('answered_elsewhere');
          incomingCallState = null;
          const dialog = $('callIncomingDialog'); if (dialog.open) dialog.close();
          $('callControlStatus').textContent = 'This invitation was answered on another device. Ringing stopped here.';
          return;
        }
      } else if (['declined', 'expired', 'ended', 'setup_failed', 'participant_left'].includes(event.kind)) {
        callDeadlines?.cancel(event.call_id);
        stopIncomingRingtone(event.kind);
        incomingCallState = null;
        const dialog = $('callIncomingDialog'); if (dialog.open) dialog.close();
        $('callControlStatus').textContent = event.kind === 'expired' ? 'This invitation expired.' : event.kind === 'declined' ? 'This invitation was declined.' : 'This call invitation ended.';
        return;
      }
    }
    if (!activeCallState || event.call_id !== activeCallState.callId) return;
    if (event.kind === 'calling') {
      if (activeCallState.isCaller) {
        callLifecycleGate(lifecycle => {
          const peerBytes = callUuidBytes(callPeerDeviceId(activeCallState));
          try { lifecycle.inviteDelivered(peerBytes); } finally { peerBytes.fill(0); }
        });
        startOutgoingRingback();
      }
      setActiveCallStatus('RINGING · INVITE DELIVERED', `The hub authorized this call and delivered the signed request to ${activeCallState.name}'s pinned device. Waiting for an answer; no audio is connected.`);
    } else if (event.kind === 'participant_connecting') {
      stopOutgoingRingback();
      activeCallState.participants = event.participants;
      if (event.media_mode === 'audio' && activeCallState.mediaMode === 2) {
        activeCallState.mediaMode = 1;
        setCallPreviewMode(1);
        toast('The other device answered with audio only.');
      }
      const joinedCount = Array.isArray(event.participants) ? event.participants.filter(p => p?.joined).length : 0;
      const acceptedPending = Array.isArray(event.participants) ? event.participants.filter(p => !p?.joined && p?.device_id).length : 0;
      const isGroupUpgrade = !activeCallState.isGroupInvitee
        && ((joinedCount >= 2 && acceptedPending >= 1) || !!callRoomSession?.committed);
      if (isGroupUpgrade) {
        if (callDeadlines?.active?.callId === event.call_id && callDeadlines.active.phase === 'setup') callDeadlines.cancel(event.call_id);
      } else {
        callDeadlines?.arm(event.call_id, 'setup');
      }
      if (activeCallState.isGroupInvitee || isGroupUpgrade) {
        setActiveCallStatus('UPGRADING ROOM · STAGING KEYS', 'A new participant accepted. Staging the sender-key room epoch over authenticated QUIC/MOQT while the active call continues.');
        void maybeStartRoomUpgrade(activeCallState, event);
        return;
      }
      setActiveCallStatus('CONNECTING · ENDPOINT KEY SETUP', 'The other device accepted. Establishing pinned-device identity and independent endpoint key confirmations over QUIC/MOQT; media is not ready.');
      try { await startEndpointCallHandshake(event); } catch (error) { await failEndpointCallSetup(error); }
    } else if (event.kind === 'participant_joined') {
      const call = activeCallState;
      const epoch = call.membershipEpoch || 1;
      call.participants = event.participants;
      const joined = event.participants.filter(participant => participant.joined);
      const hasSeat = (userId, deviceId) => joined.some(participant =>
        participant.user_id === userId && participant.device_id === deviceId);
      if (callRoomSession?.committed && event.membership_epoch === callRoomSession.epoch && joined.length >= 2 && hasSeat(state.user.id, state.device.id)) {
        call.membershipEpoch = event.membership_epoch;
        call.hubMemberJoined = true;
        renderCallVideoStage();
        return;
      }
      if (call.ending || event.membership_epoch <= epoch) return;
      if (call.hubMemberJoined || joined.length !== 2 || event.membership_epoch !== epoch + 1
        || !hasSeat(state.user.id, state.device.id) || !hasSeat(call.contactId, callPeerDeviceId(call))) {
        await failEndpointCallSetup(new Error('The hub membership update does not match this call’s endpoint devices and epoch.'));
        return;
      }
      call.membershipEpoch = event.membership_epoch;
      call.hubMemberJoined = true;
      if (!promoteWebEndpointReadiness()) setActiveCallStatus('CONNECTING · VERIFYING ENDPOINT KEYS', 'The hub admitted the peer; this device is still verifying the peer’s key confirmations. Audio is not connected.');
    } else if (event.kind === 'participant_reconnecting') {
      // A joined peer's transport dropped. This survivor keeps its confirmed endpoint
      // handshake, stops capture/playback and starts the same signed key-proof attempt
      // used after a local transport loss. The hub still holds the peer's seat inside
      // its bounded grace, so Connected and media readiness must be proven again.
      const call = activeCallState;
      if (call && !call.ending && callLifecycle?.phase === 'connected'
        && callLifecycleGate(lifecycle => lifecycle.beginReconnect())) {
        call.videoAutoStartAttempted = false;
        callMuted = false;
        stopCallVideoPlane();
        stopCallDuration();
        stopCallMediaReadiness();
        const audio = callAudioSession;
        callAudioSession = null;
        if (audio) void audio.stop().catch(() => { });
        if (callRejoinSession) { try { callRejoinSession.close(); } catch {/* superseded */ } callRejoinSession = null; }
        refreshWebCallControls();
        setActiveCallStatus('PEER RECONNECTING · MEDIA PAUSED', 'The other device lost its authenticated QUIC session. The hub holds the room for a bounded grace window; local audio and video are paused and Connected with mutual media readiness must be proven again if it returns.');
        armCallReconnectDeadline(call);
        if (callSessionControl) void startCallRejoinProof(call, callSessionControl);
      }
    } else if (event.kind === 'participant_reconnected') {
      const call = activeCallState;
      if (call && !call.ending && callLifecycle?.phase === 'reconnecting' && callSessionControl) {
        setActiveCallStatus('PEER RECONNECTED · READINESS NOT PROVEN', 'The other device came back inside the grace window. Local media stays paused and the call is not Connected until the endpoints re-prove the call keys and mutual media readiness.');
        armCallReconnectDeadline(call);
        void startCallRejoinProof(call, callSessionControl);
      } else {
        setActiveCallStatus('PEER RECONNECTED · READINESS NOT PROVEN', 'The other device came back inside the grace window. The reconnect cleared this device’s media proof, so the call is not Connected until the endpoints re-run the handshake and mutual media readiness.');
      }
    } else if (event.kind === 'participant_invited') {
      activeCallState.participants = event.participants;
      setActiveCallStatus('PARTICIPANT INVITED · RINGING', 'A contact was invited into this call. Your current call continues while they answer and stage sender keys for the new epoch.');
      renderCallVideoStage();
    } else if (event.kind === 'declined') {
      if (callEventKeepsEstablishedRoom(event, activeCallState)) {
        callRoomSession?.abortStage();
        setActiveCallStatus('INVITEE DECLINED · CALL CONTINUES', 'An invited contact declined. The existing participants remain in the call.');
      } else await finishActiveCall('CALL DECLINED', 'The invited account declined.');
    } else if (event.kind === 'expired') {
      if (callEventKeepsEstablishedRoom(event, activeCallState)) {
        callRoomSession?.abortStage();
        setActiveCallStatus('INVITATION EXPIRED · CALL CONTINUES', 'A pending invitation expired. The existing participants remain in the call.');
      } else await finishActiveCall('CALL EXPIRED', 'The invitation timed out.');
    } else if (event.kind === 'setup_failed') {
      if (callEventKeepsEstablishedRoom(event, activeCallState)) {
        callRoomSession?.abortStage();
        setActiveCallStatus('INVITEE SETUP FAILED · CALL CONTINUES', 'An invited contact could not complete endpoint setup. The existing participants remain in the call.');
      } else await finishActiveCall('CALL SETUP FAILED', 'Endpoint setup did not complete.');
    } else if (event.kind === 'ended') {
      await finishActiveCall('CALL ENDED', 'The hub ended this call-control session.');
    } else if (event.kind === 'participant_left') {
      if (callEventKeepsEstablishedRoom(event, activeCallState)) {
        callRoomSession?.abortStage();
        activeCallState.participants = event.participants;
        renderCallVideoStage();
        setActiveCallStatus('PARTICIPANT LEFT · CALL CONTINUES', 'A participant left. The remaining participants stay connected.');
      } else await finishActiveCall('PARTICIPANT LEFT', 'The hub ended this call-control session.');
    }
  }
  /**
   * A late invitee's decline, expiry, failed setup or departure is a member event,
   * not a room teardown. The hub includes the post-event roster, so the call ends
   * only when fewer than two joined devices (including this device) remain.
   */
  function callEventKeepsEstablishedRoom(event, call) {
    if (!call || !event || event.call_id !== call.callId
      || !['declined', 'expired', 'setup_failed', 'participant_left', 'call_refused'].includes(event.kind))
      return false;
    const committedRoom = !!(callRoomSession?.committed);
    if (!committedRoom && !(callLifecycle?.phase === 'connected' || callLifecycle?.phase === 'reconnecting')) return false;
    const joined = Array.isArray(event.participants) ? event.participants.filter(participant => participant?.joined === true) : [];
    return joined.length >= 2 && joined.some(participant =>
      participant.user_id === state.user?.id && participant.device_id === state.device?.id);
  }
  async function probeWebCallVideo() {
    if (!window.SereinVideoCall?.startVideoCall || typeof window.EncodedVideoChunk !== 'function'
      || !window.SereinVideoCapture?.probe?.().supported || !window.SereinVideoRender?.probe?.().supported)
      return false;
    if (typeof window.SereinVideoSession?.probeCapabilities === 'function') {
      const caps = await window.SereinVideoSession.probeCapabilities();
      return !!(caps && caps.capabilities > 0);
    }
    return !!(await window.SereinVideoSession?.probe?.())?.supported;
  }
  async function requestCallMicrophone(dialog) {
    pendingMicrophonePrompt?.abort();
    const controller = new AbortController();
    pendingMicrophonePrompt = controller;
    const cancel = () => controller.abort();
    dialog?.addEventListener('close', cancel, { once: true });
    try {
      return await window.SereinCallPermissions.requestCapture(1, window, { signal: controller.signal });
    } finally {
      dialog?.removeEventListener('close', cancel);
      if (pendingMicrophonePrompt === controller) pendingMicrophonePrompt = null;
    }
  }
  let pendingCallSwitch = null;
  async function startCallControl() {
    const switchInfo = pendingCallSwitch;
    pendingCallSwitch = null;
    const carryElapsedMs = switchInfo?.carryElapsedMs || 0;
    const selectedId = switchInfo?.targetContactId || state.selected?.id;
    let contact = state.contacts.find(item => item.id === selectedId);
    const button = $('callStartControl'), status = $('callControlStatus');
    if (!contact || contact.deleted || contact.blocked || contact.historyOnly) { status.textContent = 'Calls are available only in an active contact chat.'; return; }
    if (activeCallState) { status.textContent = 'A call-control session is already active.'; return; }
    const transportAvailability = window.SereinWebCallTransport?.availability?.();
    if (!transportAvailability?.ready) { status.textContent = transportAvailability?.reason || 'Browser calling is unavailable. No call was started.'; return; }
    // Refresh contacts before reading eligible devices so a contact who just signed in on
    // another device is invited immediately without closing and reopening the chat.
    try { await refreshContacts(); } catch { }
    contact = state.contacts.find(item => item.id === selectedId) || contact;
    if (contact.deleted || contact.blocked || contact.historyOnly) { status.textContent = 'Calls are available only in an active contact chat.'; return; }
    const devices = (Array.isArray(contact.devices) ? contact.devices : []).filter(device => device?.id && device.id !== state.device?.id).map(device => device.id);
    if (!devices.length) { status.textContent = 'No eligible signed-in device is listed for this contact. Ask them to sign in, then retry.'; return; }
    const mode = callReadinessMode;
    // Capture the selected mode before any awaits. The camera is never opened for a probe.
    const view = callPreviewState;
    button.disabled = true;
    status.textContent = 'Opening an authenticated WebTransport session…';
    try {
      if (mode === 2 && !await probeWebCallVideo()) throw new Error('This browser does not support a compatible WebCodecs camera and rendering path. No call was started.');
      await ensureCallSession();
      if (activeCallState || callPreviewState !== view || callReadinessMode !== mode || !$('callReadinessDialog').open) { button.disabled = false; return; }
      if (!window.SereinCallPermissions?.requestCapture) throw new Error('The browser permission module is unavailable.');
      status.textContent = 'Requesting microphone access…';
      // Never open a camera before endpoint verification and video track authorization.
      await requestCallMicrophone($('callReadinessDialog'));
    } catch (error) {
      status.textContent = error.message || 'Could not request media permissions.';
      button.disabled = false;
      return;
    }
    if (callPreviewState !== view || !$('callReadinessDialog').open) { button.disabled = false; return; }
    button.disabled = true; status.textContent = 'Opening authenticated QUIC/MOQT and preparing a signed invite…';
    try {
      await ensureCallSession();
      if (activeCallState || callPreviewState !== view || callReadinessMode !== mode || !$('callReadinessDialog').open) { button.disabled = false; return; }
      const callId = crypto.randomUUID(), recipientDeviceId = [...devices].sort()[0];
      callRosterState = null;
      if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
      const stageMount = $('callVideoStage'); if (stageMount) stageMount.hidden = true;
      activeCallState = { callId, contactId: contact.id, name: contact.name || contact.username, mediaMode: mode, requestedMediaMode: mode, carryElapsedMs: Math.max(0, Number(carryElapsedMs) || 0), recipientDeviceId, invitedDeviceIds: devices, isCaller: true, requestSent: false, membershipEpoch: 1, status: 'CALLING · REQUEST SENT' };
      resetCallMediaEvidence();
      await ensureCallLifecycle(callId);
      callPreviewState = { ...(callPreviewState || {}), contactId: contact.id, name: contact.name || contact.username, mediaKind: mode, callId, minimized: false };
      await callSessionControl.createOneToOne({ callId, recipientUserId: contact.id, recipientDeviceIds: devices, mediaMode: mode });
      if (!activeCallState || activeCallState.callId !== callId) return;
      activeCallState.requestSent = true;
      callDeadlines?.arm(callId, 'ringing');
      startOutgoingRingback();
      $('callAudioStart').disabled = true; $('callAudioStart').textContent = 'Waiting for endpoint setup';
      $('callPreviewStatus').textContent = 'CALLING · WAITING FOR HUB';
      $('callPreviewModeNote').textContent = 'Signed call request sent through QUIC/MOQT. No camera, microphone, endpoint setup, or media is active.'; $('callPreviewAudio').disabled = true; $('callPreviewVideo').disabled = true;
      status.textContent = 'Signed call request sent through the authenticated QUIC session. Waiting for the hub response; no media is active.';
      button.textContent = 'End call request'; button.disabled = false; paintCallStagePhase(); paintCallDock();
    } catch (error) {
      activeCallState = null;
      if (callPreviewState) callPreviewState.callId = null;
      status.textContent = `Call request was not started: ${error.message || 'authenticated QUIC transport unavailable'}`;
      button.disabled = false; paintCallStagePhase(); paintCallDock();
    }
  }
  /**
   * The web video plane, or `null` with a stated reason.
   *
   * Reached only from the camera control of a live call, so nothing is opened until someone asks
   * for video. Three things are checked in the order that costs least: is this a video-mode call,
   * is the endpoint media negotiable, does this browser actually have capture, encoder and a
   * canvas. A failure returns a reason and never a half-built pipeline.
   */
  async function startCallVideoPlane({ startCameraOff = false } = {}) {
    const call = activeCallState;
    if (!call) return { started: false, reason: 'There is no active call to carry video.' };
    const transport = callSessionTransport, handshake = callHandshakeCoordinator, control = callSessionControl;
    if (call.ending || call.mediaMode !== 2 || !call.endpointSetupVerified || callLifecycle?.phase !== 'connected'
      || !handshake?.mediaReady || !transport?.requestTrack || !control)
      return { started: false, reason: 'Confirmed video keys, hub admission and connected audio are required.' };
    if (call.videoProfile !== 1 && call.videoProfile !== 2) return { started: false, reason: 'The negotiated profile has no browser codec path.' };
    if (callVideoStarting || callVideoMediaChannel) return { started: true };
    const Video = window.SereinVideoCall;
    if (!Video || typeof Video.startVideoCall !== 'function')
      return { started: false, reason: 'This build did not load the web video modules.' };
    // Kind-2 media only exists when the call was negotiated as video on both sides; asking for
    // it on an audio call throws, and the reason is the answer.
    try { callHandshakeCoordinator.mediaSession(0, MEDIA_KIND_VIDEO); }
    catch (error) { return { started: false, reason: `The endpoint handshake did not negotiate video for this call: ${error.message || 'kind 2 media missing'}.` }; }
    // Two surfaces, two owners: decoded peer frames go to the remote canvas, captured frames to
    // the small local preview. Neither is a <video> element fed from the camera stream — that
    // would be a second, unencrypted path to the same pixels.
    const stage = $('callVideoStage');
    const remoteTile = $('callVideoRemoteTile'), remoteCanvas = $('callVideoRemoteCanvas');
    const localTile = $('callVideoLocalTile'), localCanvas = $('callVideoLocalCanvas'), localLabel = $('callVideoLocalLabel');
    const localContext = localCanvas?.getContext?.('2d') || null;
    const attempt = {};
    callVideoStarting = attempt;
    paintCallDock();
    let channel, reassembler;
    const isCurrent = () => activeCallState === call && !call.ending && callSessionTransport === transport
      && callHandshakeCoordinator === handshake && callLifecycle?.phase === 'connected'
      && (callVideoStarting === attempt || (!!channel && callVideoMediaChannel === channel));
    let localFrames = 0;
    const drawLocal = frame => {
      if (!isCurrent()) return;
      // Best effort and never blocking: a preview that throws must not stop the encoder that
      // already owns this frame's pixels.
      try {
        if (!localContext || !localCanvas) return;
        if (localCanvas.width !== frame.displayWidth || localCanvas.height !== frame.displayHeight) { localCanvas.width = frame.displayWidth; localCanvas.height = frame.displayHeight; }
        localContext.drawImage(frame, 0, 0, localCanvas.width, localCanvas.height);
        localFrames += 1;
        if (localLabel) localLabel.textContent = 'Your camera';
        if (localTile) { localTile.hidden = false; localTile.dataset.mirrored = 'true'; }
      } catch {/* the preview is cosmetic; the encoder is not */ }
    };
    const status = (label, detail) => {
      if (!isCurrent()) return;
      if (!label && detail && typeof detail === 'object' && Number(detail.drawn) > 0) {
        // The renderer reports each draw. Only a frame that really decoded is allowed to make
        // the remote tile visible; a negotiated mode never does.
        if (remoteTile?.hidden) {
          remoteTile.hidden = false;
          refreshWebCallControls();
        }
        clearTimeout(callRemoteVideoTimeout);
        callRemoteVideoTimeout = setTimeout(() => {
          if (!isCurrent() || !remoteTile) return;
          remoteTile.hidden = true;
          void channel?.requestKeyframe?.(2).catch?.(() => { });
          void stopCallPip();
        }, 6500);
      }
      if (typeof detail === 'string' && detail) $('callControlStatus').textContent = detail;
      // Capture-level failures reach the page only through this hook. Saying "camera off" here
      // is what keeps the stage from showing a frozen last frame as if it were live.
      if (label && /CAMERA (ENDED|PERMISSION|UNAVAILABLE)|CAPTURE/i.test(label)) {
        if (localLabel) localLabel.textContent = 'Your camera is off';
        if (localTile) localTile.hidden = true;
        paintCallDock();
      }
    };
    try {
      reassembler = await window.SereinCore.createCallPacketReassembler();
      if (!isCurrent()) throw new Error('Video setup was cancelled.');
      channel = await Video.startVideoCall({
        core: window.SereinCore, handshake, transport,
        reassembler,
        membershipEpoch: call.membershipEpoch || 1, initiator: !!call.isCaller, callId: call.callId,
        localDeviceId: state.device.id, peerDeviceId: callPeerDeviceId(call), profile: call.videoProfile,
        mount: null, canvas: remoteCanvas || null,
        // A keyframe demand travels as its own signed control; the raw setup-wire sender
        // speaks a different control, so using it would make every demand malformed.
        sendControl: ({ reason } = {}) => isCurrent() && control.requestVideoKeyframe({
          profile: call.videoProfile,
          callId: call.callId, membershipEpoch: call.membershipEpoch || 1,
          recipientDeviceId: callPeerDeviceId(call), reason,
        }),
        onStatus: status,
        // Only a decoded peer frame is video evidence; the local preview is a separate claim.
        onDecodedFrame: () => { if (activeCallState === call) callMediaEvidence?.noteDecodedFrame(MEDIA_KIND_VIDEO); },
        onSentFrame: () => { if (activeCallState === call) callMediaEvidence?.noteSentFrame(MEDIA_KIND_VIDEO); },
        // The local preview draws only frames that were captured; if capture never starts,
        // nothing draws and the label keeps saying the camera is off.
        onLocalFrame: drawLocal,
        startCameraOff,
      });
      if (!isCurrent()) throw new Error('Video setup was cancelled.');
      // Register before awaiting authorization so the poll loop can deliver both track replies.
      callVideoMediaChannel = channel;
      paintCallDock();
      await channel.start();
      if (!isCurrent()) throw new Error('Video setup was cancelled.');
      if (stage) { stage.hidden = false; }
      if (localLabel) localLabel.textContent = startCameraOff ? 'Your camera is off' : (localFrames > 0 ? 'Your camera' : 'Starting camera…');
      if (localTile && startCameraOff) localTile.hidden = true;
      paintCallDock();
      status(null, 'Camera ready. Remote video appears after a peer frame decodes.');
      return { started: true, channel };
    } catch (error) {
      if (channel && callVideoMediaChannel === channel) stopCallVideoPlane();
      if (channel) channel.stop(); else reassembler?.close();
      return { started: false, reason: error?.message || 'Video could not be started.' };
    } finally {
      if (callVideoStarting === attempt) callVideoStarting = null;
      paintCallDock();
    }
  }
  function stopCallVideoPlane() {
    const channel = callVideoMediaChannel;
    callVideoMediaChannel = null;
    callVideoStarting = null;
    clearTimeout(callRemoteVideoTimeout);
    callRemoteVideoTimeout = 0;
    if (channel) { try { channel.stop(); } catch {/* already stopped */ } }
    const stage = $('callVideoStage');
    if (stage) stage.hidden = true;
    const tile = $('callVideoLocalTile'), label = $('callVideoLocalLabel'), canvas = $('callVideoLocalCanvas');
    if (label) label.textContent = 'Your camera is off';
    if (tile) { tile.hidden = true; delete tile.dataset.mirrored; }
    const remoteTileEl = $('callVideoRemoteTile'), remoteCanvasEl = $('callVideoRemoteCanvas');
    if (remoteTileEl) remoteTileEl.hidden = true;
    void stopCallPip();
    if (remoteCanvasEl) { try { remoteCanvasEl.getContext?.('2d')?.clearRect(0, 0, remoteCanvasEl.width, remoteCanvasEl.height); } catch {/* nothing to clear */ } }
    if (canvas) { try { canvas.getContext?.('2d')?.clearRect(0, 0, canvas.width, canvas.height); } catch {/* nothing to clear */ } }
    paintCallDock();
  }
  async function startCallAudio() {
    const button = $('callAudioStart');
    if (!activeCallState?.endpointSetupVerified || activeCallState.ending || !callHandshakeCoordinator?.mediaReady || !callSessionTransport) {
      $('callControlStatus').textContent = 'Audio stays unavailable until both pinned endpoint key confirmations and the QUIC/MOQT session are ready.'; return;
    }
    if (callAudioSession?.started) { await endCallControl(); return; }
    button.disabled = true; $('callControlStatus').textContent = 'Starting encrypted audio tracks…';
    const call = activeCallState;
    let session = null;
    try {
      const peerDeviceId = callPeerDeviceId(call);
      const audioProfile = callHandshakeCoordinator.audioProfile;
      if (activeCallState !== call || !callHandshakeCoordinator?.mediaReady || !callSessionTransport)
        throw new Error('Call ended during audio setup.');
      session = window.SereinCallAudioSession.create({
        core: window.SereinCore, transport: callSessionTransport, handshake: callHandshakeCoordinator,
        onLevel: noteCallAudioLevel,
        callId: call.callId, membershipEpoch: call.membershipEpoch || 1,
        localDeviceId: state.device.id, peerDeviceId, initiator: !!call.isCaller, audioProfile,
        onStatus: (label, detail) => { if (activeCallState === call) { setActiveCallStatus(label, detail); $('callControlStatus').textContent = detail; } },
        onLocalMediaReady: () => { if (activeCallState === call) callMediaReadiness?.noteLocalMedia({ encoderStarted: true, decoderReady: true }); },
        onInboundFrameDecoded: frames => { if (activeCallState !== call) return; if (Number.isInteger(frames) && frames >= 0) callDecodedInboundFrames = Math.max(callDecodedInboundFrames, frames); callMediaReadiness?.noteInboundFrameDecoded(frames); },
        // Local audio flow is evidence, not authority to update Connected.
      });
      callAudioSession = session;
      await startCallMediaReadiness(call);
      if (activeCallState !== call || call.ending || callAudioSession !== session) throw new Error('Call ended during audio setup.');
      await session.start();
      if (activeCallState !== call || call.ending || callAudioSession !== session) throw new Error('Call ended during audio setup.');
      call.audioStartFailed = false;
      refreshWebCallControls();
      button.disabled = true;
      button.hidden = true;
    } catch (error) {
      if (callAudioSession === session && session) { stopCallMediaReadiness(); callAudioSession = null; }
      if (session) await session.stop().catch(() => { });
      if (activeCallState === call && !call.ending) {
        call.audioStartFailed = true;
        setActiveCallStatus('AUDIO START FAILED · NOT CONNECTED', error.message || 'Audio capture or media setup failed.');
        $('callControlStatus').textContent = error.message || 'Audio capture or media setup failed.';
        button.textContent = 'Retry audio';
        button.disabled = false;
        paintCallDock();
      }
    } finally { button.disabled = false; }
  }
  async function switchAudioCallToVideo() {
    const call = activeCallState;
    if (!call || call.ending || call.mediaMode !== 1 || callRoomSession?.committed || callLifecycle?.phase !== 'connected') return;
    if (!await probeWebCallVideo()) {
      toast('This browser does not support video calling.');
      return;
    }
    const carryElapsedMs = (call.carryElapsedMs || 0) + (callLifecycle?.connectedElapsedMs || 0);
    setCallMorePanel(false);
    setActiveCallStatus('SWITCHING TO VIDEO…', 'Starting a fresh encrypted video call while keeping your call timer.');
    await endCallControl({ silent: true });
    if (activeCallState) return;
    setCallPreviewMode(2);
    paintCallStagePhase();
    paintCallDock();
    pendingCallSwitch = { carryElapsedMs, targetContactId: call.contactId };
    try { await startCallControl(); } finally { pendingCallSwitch = null; }
  }
  async function endCallControl({ silent = false } = {}) {
    const call = activeCallState;
    const button = $('callStartControl'), status = $('callControlStatus');
    if (!call || call.ending) return;
    stopOutgoingRingback();
    if (!callSessionControl) {
      await finishActiveCall('CALL ENDED', 'The transport is unavailable. Local media has been stopped.', 'local_end');
      return;
    }
    call.ending = true;
    stopCallVideoPlane();
    stopRoomMediaPlane();
    stopCallDuration();
    paintCallDock();
    button.disabled = true; status.textContent = 'Stopping local audio and sending signed end/leave request…';
    const stoppedAudio = callAudioSession;
    callAudioSession = null;
    stopCallMediaReadiness();
    const control = callSessionControl;
    if (stoppedAudio) await stoppedAudio.stop().catch(() => { });
    try {
      if (activeCallState !== call) return;
      if (callSessionControl !== control) throw new Error('The authenticated call session closed.');
      if (call.isCaller) await control.endCall({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: callPeerDeviceId(call) });
      else await control.leaveCall({ callId: call.callId, membershipEpoch: call.membershipEpoch || 1, recipientDeviceId: callPeerDeviceId(call) });
      if (activeCallState !== call) return;
      callDeadlines?.cancel(call.callId);
      clearCallHandshake(call.callId); callRosterState = null; releaseCallLifecycle('local_end'); activeCallState = null; renderCallPreviewMinibar();
      if (callVideoStageView) { callVideoStageView.destroy(); callVideoStageView = null; }
      const stageMount = $('callVideoStage'); if (stageMount) stageMount.hidden = true;
      $('callAudioStart').disabled = true; $('callAudioStart').textContent = 'Retry audio';
      button.textContent = 'Start call request'; $('callPreviewAudio').disabled = false; $('callPreviewVideo').disabled = false;
      if (!silent) showCallTerminal({ title: 'CALL ENDED', reason: 'You ended this call. Capture, playback, endpoint media handles, and the shared call lifecycle were stopped.', canRetry: true, contactId: call.contactId, mediaKind: call.requestedMediaMode || call.mediaMode || 1 });
    } catch (error) {
      if (activeCallState !== call) return;
      clearCallHandshake(call.callId);
      releaseCallLifecycle('local_end');
      call.ending = false;
      call.endpointSetupVerified = false;
      setActiveCallStatus('END REQUEST FAILED · LOCAL MEDIA STOPPED', `The signed hub teardown failed: ${error.message || 'QUIC session unavailable'}. Local capture/playback and endpoint media handles were stopped. Retry end/leave while the authenticated hub session is available.`);
      status.textContent = `End/leave request failed: ${error.message || 'QUIC session unavailable'}. Local audio has been stopped; retry hub teardown.`;
    }
    finally { button.disabled = false; }
  }
  async function answerIncomingCall({ allowVideo = null } = {}) {
    const invite = incomingCallState;
    const roomCapable = !!(window.SereinCore?.roomCallAvailable && window.SereinCallRoomSession?.create);
    if (!invite || (invite.groupInvite && !roomCapable) || activeCallState) return;
    hideCallTerminal();
    const button = $('callAnswerIncoming'); button.disabled = true;
    const videoButton = $('callAnswerIncomingVideo'); if (videoButton) videoButton.disabled = true;
    let call = null;
    try {
      const wantsVideo = allowVideo === null ? invite.media_mode === 'video' : !!allowVideo;
      const canVideo = invite.media_mode === 'video' && await probeWebCallVideo();
      // Answering a video invite with the audio button keeps the call video-capable
      // (so you still see the caller's video), with only *your* camera starting off.
      const answerMode = canVideo ? 2 : 1;
      const startWithCameraOff = canVideo && !wantsVideo;
      const control = await ensureCallSession();
      if (incomingCallState !== invite || activeCallState) return;
      if (!window.SereinCallPermissions?.requestCapture) throw new Error('The browser permission module is unavailable.');
      $('incomingCallStatus').textContent = 'Requesting microphone access…';
      await requestCallMicrophone($('callIncomingDialog'));
      if (incomingCallState !== invite || activeCallState || callSessionControl !== control) return;
      $('incomingCallStatus').textContent = 'Claiming this device’s answer through the authenticated QUIC hub…';
      const contact = invite.contact;
      call = {
        callId: invite.call_id,
        contactId: contact.id,
        name: invite.groupInvite ? `Group call (${invite.participants.length} people)` : (contact.name || contact.username),
        mediaMode: answerMode,
        requestedMediaMode: invite.media_mode === 'video' ? 2 : 1,
        startWithCameraOff,
        callerDeviceId: invite.caller_device_id,
        isCaller: false,
        isGroupInvitee: !!invite.groupInvite,
        participants: invite.participants,
        membershipEpoch: invite.membership_epoch,
        status: 'CONNECTING · MEDIA NOT READY',
      };
      activeCallState = call;
      resetCallMediaEvidence();
      if (invite.groupInvite) {
        callRoomRelayNonce?.fill(0);
        callRoomRelayNonce = decodeRelayNonceB64(invite.relay_nonce_b64);
        ensureCallRoomSession(call, control);
      }
      callPreviewState = { contactId: contact.id, name: call.name, mediaKind: answerMode, callId: invite.call_id, minimized: false };
      await ensureCallLifecycle(invite.call_id);
      if (activeCallState !== call || incomingCallState !== invite || callSessionControl !== control) throw new Error('The invitation is no longer active.');
      callLifecycleGate(lifecycle => {
        const localBytes = callUuidBytes(state.device.id);
        try {
          lifecycle.inviteDelivered(localBytes);
          lifecycle.answerWon(localBytes);
        } finally { localBytes.fill(0); }
      });
      await control.answerInvite(invite, { video: answerMode === 2 });
      if (activeCallState !== call || incomingCallState !== invite) return;
      stopIncomingRingtone('answered');
      callDeadlines?.arm(invite.call_id, 'setup');
      $('callIncomingDialog').close(); incomingCallState = null;
      $('callPreviewContact').textContent = activeCallState.name;
      $('callPreviewInitials').textContent = activeCallState.name.trim().split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0] || '').join('').toUpperCase() || 'S';
      setCallPreviewMode(activeCallState.mediaMode); paintCallStagePhase(); paintCallDock();
      $('callAudioStart').disabled = true; $('callAudioStart').textContent = 'Waiting for endpoint setup';
      $('callPreviewStatus').textContent = 'CONNECTING · MEDIA NOT READY';
      $('callPreviewModeNote').textContent = invite.groupInvite
        ? 'This device won the answer request. Waiting for the room leader to stage sender keys for the new epoch.'
        : 'This device won the answer request. Endpoint handshake and media are not available; do not treat this as connected.';
      $('callPreviewAudio').disabled = true; $('callPreviewVideo').disabled = true; $('callStartControl').textContent = 'Leave setup'; $('callStartControl').disabled = false;
      if (!$('callReadinessDialog').open) $('callReadinessDialog').showModal();
    } catch (error) {
      if (call && activeCallState === call) {
        clearCallHandshake(call.callId);
        releaseCallLifecycle('media_failed');
        activeCallState = null;
        if (callPreviewState?.callId === call.callId) callPreviewState = null;
      }
      if (incomingCallState === invite) $('incomingCallStatus').textContent = `Answer failed: ${error.message || 'QUIC transport unavailable'}.`;
    } finally { if (incomingCallState === invite) { button.disabled = false; if (videoButton && invite.media_mode === 'video') videoButton.disabled = false; } }
  }
  async function declineIncomingCall() {
    const invite = incomingCallState; if (!invite) return;
    pendingMicrophonePrompt?.abort();
    const button = $('callDeclineIncoming'); button.disabled = true;
    try { await ensureCallSession(); await callSessionControl.declineInvite(invite); stopIncomingRingtone('declined'); $('incomingCallStatus').textContent = 'Decline sent securely through QUIC/MOQT.'; $('callIncomingDialog').close(); incomingCallState = null; }
    catch (error) { $('incomingCallStatus').textContent = `Decline was not sent: ${error.message || 'QUIC transport unavailable'}`; }
    finally { button.disabled = false; }
  }
  function clearCallPreview() {
    pendingMicrophonePrompt?.abort();
    void stopCallPip();
    callPreviewState = null;
    destroyCallVideoStage();
    stopOutgoingRingback();
    callStageGridPlan = null; callStagePageIndex = 0; callStageFollowSpeaker = true; callStagePinnedIds = [];
    if (callStageTracker && typeof callStageTracker.reset === 'function') callStageTracker.reset(callStageNow());
    callStageTracker = null; callRosterState = null;
    closeAddPerson();
    setCallMorePanel(false);
    $('callAddPerson').hidden = true;
    $('callPreviewMinimized').hidden = true;
    const dialog = $('callReadinessDialog');
    if (dialog.open) { closingCallPreviewProgrammatically = true; dialog.close(); }
  }
  function closeCallReadinessSurface() {
    if (activeCallState && callPreviewState?.callId === activeCallState.callId) { minimizeCallReadiness(); return; }
    clearCallPreview();
  }
  function dismissMinimizedCall() {
    if (activeCallState && callPreviewState?.callId === activeCallState.callId) { void endCallControl(); return; }
    clearCallPreview();
  }
  async function retryEndedCall() {
    const terminal = callTerminalState;
    if (!terminal?.contactId) { hideCallTerminal(); clearCallPreview(); return; }
    hideCallTerminal();
    const contact = state.contacts.find(item => item.id === terminal.contactId);
    if (!contact || contact.deleted || contact.blocked || contact.historyOnly) {
      toast('That contact is no longer available for a new call.');
      clearCallPreview();
      return;
    }
    try { await openContact(contact); } catch (error) { toast(error.message || 'That conversation could not be reopened.'); clearCallPreview(); return; }
    if (activeCallState) {
      showCallTerminal({ title: 'CALL ALREADY ACTIVE', reason: 'Another call-control session is still active on this device.', canRetry: false });
      return;
    }
    openCallReadiness(terminal.mediaKind || 1);
  }
  function openCallReadiness(mediaKind) {
    hideCallTerminal();
    const contact = state.selected;
    if (!contact || contact.deleted || contact.blocked || contact.historyOnly) { toast('Calls are available only from an active contact chat.'); return; }
    if (activeCallState && activeCallState.contactId !== contact.id) { toast('End the current call-control session before starting another call.'); return; }
    const name = (contact.name || 'Contact').replace(/\s+\(Deleted User\)$/, '');
    callPreviewState = { contactId: contact.id, name, mediaKind: activeCallState?.mediaMode || mediaKind, minimized: false, callId: activeCallState?.callId || null };
    $('callPreviewContact').textContent = name;
    $('callPreviewInitials').textContent = name.trim().split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0] || '').join('').toUpperCase() || 'S';
    if (activeCallState) {
      $('callAudioStart').disabled = !activeCallState.audioStartFailed;
      $('callAudioStart').textContent = activeCallState.audioStartFailed ? 'Retry audio' : 'Starting encrypted audio…';
      $('callPreviewStatus').textContent = activeCallState.status;
      $('callPreviewModeNote').textContent = activeCallState.detail || 'Call control is active; media is not ready.';
      $('callControlStatus').textContent = 'A signed call-control session exists. Media starts only after endpoint verification.';
      $('callStartControl').textContent = activeCallState.isCaller ? 'End call request' : 'Leave setup';
      $('callPreviewAudio').disabled = true; $('callPreviewVideo').disabled = true;
    } else {
      $('callPreviewStatus').textContent = 'CALL NOT STARTED';
      $('callControlStatus').textContent = mediaKind === 2
        ? 'Video calling needs WebCodecs and camera capture in this browser; the camera is requested only after answer and endpoint verification.'
        : (() => {
            const avail = window.SereinWebCallTransport?.availability?.();
            return avail?.ready
              ? 'WebTransport ready; microphone access is requested only after you click Start call request.'
              : (avail?.reason || 'Browser calling is unavailable.');
          })();
      $('callStartControl').textContent = 'Start call request'; $('callStartControl').disabled = false;
      $('callPreviewAudio').disabled = false; $('callPreviewVideo').disabled = false;
    }
    setCallPreviewMode(activeCallState?.mediaMode || mediaKind);
    setCallMorePanel(false);
    $('callPreviewEnd').setAttribute('aria-label', activeCallState ? 'End call' : 'Close call');
    $('callReadinessClose').hidden = !!activeCallState;
    $('callReadinessClose').setAttribute('aria-label', activeCallState ? 'Minimize call' : 'Close call');
    paintCallStagePhase();
    paintCallDock();
    if (activeCallState) { $('callPreviewStatus').textContent = shortCallHeaderLabel(activeCallState.status); $('callPreviewModeNote').textContent = shortCallSubtitle(activeCallState.status, activeCallState.detail || ''); }
    $('callPreviewMinimized').hidden = true;
    $('callAddPerson').hidden = true;
    if (!$('callReadinessDialog').open) $('callReadinessDialog').showModal();
  }
  function minimizeCallReadiness() {
    if (!callPreviewState) return;
    if (!activeCallState || activeCallState.callId !== callPreviewState.callId || activeCallState.requestSent === false) { if (!activeCallState) clearCallPreview(); return; }
    stopCallChromeDim();
    callPreviewState.minimized = true;
    renderCallPreviewMinibar();
    closingCallPreviewProgrammatically = true;
    $('callReadinessDialog').close();
  }
  async function resumeCallReadiness() {
    if (!callPreviewState) return;
    const contactId = callPreviewState.contactId;
    if (state.selected?.id !== contactId) {
      const contact = state.contacts.find(item => item.id === contactId) || state.archivedContacts.find(item => item.id === contactId);
      if (!contact) { $('callPreviewMiniDetail').textContent = 'The original conversation is no longer available in this chat list. End the call to clear this strip.'; return; }
      await openContact(contact);
      if (state.selected?.id !== contactId) return;
    }
    callPreviewState.minimized = false;
    $('callPreviewContact').textContent = callPreviewState.name;
    $('callPreviewInitials').textContent = callPreviewState.name.trim().split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0] || '').join('').toUpperCase() || 'S';
    setCallPreviewMode(activeCallState?.mediaMode || callPreviewState.mediaKind);
    paintCallStagePhase();
    paintCallDock();
    if (activeCallState) {
      $('callPreviewStatus').textContent = shortCallHeaderLabel(activeCallState.status);
      $('callPreviewModeNote').textContent = shortCallSubtitle(activeCallState.status, activeCallState.detail || '');
    }
    $('callPreviewMinimized').hidden = true;
    if (!$('callReadinessDialog').open) $('callReadinessDialog').showModal();
    wakeCallChrome(true);
    if (callVideoMediaChannel && callLifecycle?.phase === 'connected') {
      void callVideoMediaChannel.requestKeyframe?.(2).catch?.(() => { });
    }
  }
  function init() {
    loadTheme(); loadFontScale(); loadUnreadBadgePreference(); try { const savedSound = localStorage.getItem(NOTIFICATION_SOUND_KEY); if (savedSound !== null) state.settings.notification_sound = savedSound === 'true'; } catch { } syncNotificationControls(); enableBackdropDismissal(); $('conversation').addEventListener('click', event => { if (event.detail === 0 || matchMedia('(pointer: coarse)').matches || !(event.target instanceof Element) || window.getSelection()?.toString()) return; if (event.target.closest('button,a,input,textarea,select,[contenteditable="true"],[tabindex],[role="dialog"],dialog,.contact-profile-panel') || state.selectedMessages.size) return; focusComposerIfAvailable(); }); $('authTheme').addEventListener('change', e => setTheme(e.target.value)); $('signinTab').addEventListener('click', () => authMode('signin')); $('registerTab').addEventListener('click', () => authMode('register')); el.authForm.addEventListener('submit', handleAuthSubmit);['accountPassword', 'confirmPassword', 'regName', 'regHandle', 'regEmail', 'loginIdentity'].forEach(id => $(id).addEventListener('input', updateAuthValidation)); document.querySelectorAll('[data-toggle-password]').forEach(button => button.addEventListener('click', () => { const input = $(button.dataset.togglePassword), revealed = input.type === 'password'; input.type = revealed ? 'text' : 'password'; button.setAttribute('aria-pressed', String(revealed)); button.setAttribute('aria-label', `${revealed ? 'Hide' : 'Show'} ${button.dataset.togglePassword === 'confirmPassword' ? 'confirmation password' : 'password'}`); input.focus(); })); updateAuthValidation(); window.SereinCore?.ready.then(() => { updateAuthValidation(); setConnected(); }); document.querySelectorAll('.otp-digit').forEach(input => { input.addEventListener('input', handleOtpInput); input.addEventListener('keydown', handleOtpKeydown); input.addEventListener('focus', () => input.select()); });
    $('verificationForm').addEventListener('submit', handleVerificationSubmit); $('resendCode').addEventListener('click', handleResendCode); $('backToVerificationAuth').addEventListener('click', backToAuth); $('authConnectionOpen').addEventListener('click', openConnectionSettings); $('connectionOpen').addEventListener('click', openConnectionSettings); $('connectionSettingsOpen').addEventListener('click', openConnectionSettings); $('connectionClose').addEventListener('click', () => $('connectionDialog').close()); $('connectionForm').addEventListener('submit', saveConnection); $('checkConnection').addEventListener('click', checkServerConnection); $('whatsNewClose').addEventListener('click', closeWhatsNew); $('whatsNewDialog').addEventListener('close', () => { const version = $('whatsNewDialog').dataset.versionToRemember; if (version) try { localStorage.setItem('serein.whats-new.version', version); } catch { } });
    const openContactDialog = () => { if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); el.contactForm.reset(); lookupContactIdentity('', 'dialog'); $('contactRequestStatus').textContent = ''; $('contactRequestStatus').className = 'connection-status'; el.contactDialog.showModal(); el.contactUsername.focus(); }; $('addContact').addEventListener('click', openContactDialog); $('emptyAdd').addEventListener('click', openContactDialog); $('newChat').addEventListener('click', openContactDialog); $('contactClose').addEventListener('click', () => el.contactDialog.close()); $('contactCancel').addEventListener('click', () => el.contactDialog.close()); el.contactForm.addEventListener('submit', addContact); el.contactUsername.addEventListener('input', () => lookupContactIdentity(el.contactUsername.value, 'dialog')); $('requestsOpen').addEventListener('click', () => { if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); $('requestDialog').showModal(); refreshContactRequests().catch(e => toast(e.message)); }); $('requestClose').addEventListener('click', () => $('requestDialog').close()); $('manageBlocks').addEventListener('click', () => { $('blockDialog').showModal(); refreshBlocks().catch(e => toast(e.message)); }); $('blockClose').addEventListener('click', () => $('blockDialog').close()); $('blockContact').addEventListener('click', blockSelectedAccount);
    $('deleteAccountOpen').addEventListener('click', () => { if (state.restoreJob) { toast('Wait for the active backup restore to finish before deleting this account.'); return; } $('deleteAccountPassword').value = ''; $('deleteAccountPhrase').value = ''; $('deleteAccountStatus').textContent = ''; $('deleteAccountStatus').className = 'connection-status'; $('deleteAccountDialog').showModal(); }); $('deleteAccountClose').addEventListener('click', () => $('deleteAccountDialog').close()); $('deleteAccountCancel').addEventListener('click', () => $('deleteAccountDialog').close()); $('deleteAccountForm').addEventListener('submit', submitAccountDeletion); $('deleteAccountDialog').addEventListener('cancel', event => { if ($('deleteAccountSubmit').disabled) event.preventDefault(); }); $('deleteAccountDialog').addEventListener('close', () => { $('deleteAccountPassword').value = ''; $('deleteAccountPhrase').value = ''; });
    $('search').addEventListener('focus', () => { if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); }); $('search').addEventListener('input', e => { renderContacts(e.target.value); lookupContactIdentity(e.target.value, 'sidebar'); }); document.querySelectorAll('.filter-chip').forEach(b => b.addEventListener('click', () => { if (isContactProfileOpen()) closeContactProfilePanel({ restoreFocus: false }); state.filter = b.dataset.filter; document.querySelectorAll('.filter-chip').forEach(x => x.classList.toggle('active', x === b)); renderContacts($('search').value); }));
    populateEmojiPicker(); $('emojiToggle').addEventListener('click', () => setEmojiPickerOpen($('emojiPicker').hidden || $('emojiPicker').classList.contains('is-closing'))); $('emojiTab').addEventListener('click', () => setPickerTab('emoji')); $('gifTab').addEventListener('click', () => setPickerTab('gif')); $('emojiBackspace').addEventListener('click', deletePreviousComposerCharacter); $('emojiPickerClose').addEventListener('click', () => { setEmojiPickerOpen(false); el.messageInput.focus({ preventScroll: true }); }); window.addEventListener('serein:gif-selected', event => { setEmojiPickerOpen(false); if (event.detail?.file) sendComposerFile(event.detail.file); }); document.addEventListener('pointerdown', event => { const picker = $('emojiPicker'), toggle = $('emojiToggle'); if (!picker.hidden && !picker.contains(event.target) && !toggle.contains(event.target)) setEmojiPickerOpen(false); }); document.addEventListener('keydown', event => { if (event.key === 'Escape' && !$('emojiPicker').hidden) { setEmojiPickerOpen(false); el.messageInput.focus({ preventScroll: true }); } }); $('messageForm').addEventListener('submit', sendMessage); el.messageList.addEventListener('contextmenu', event => { const row = event.target.closest('.message-row[data-message-id]'); if (!row) return; event.preventDefault(); selectMessageForDeletion(row.dataset.messageId, false); }); el.messageList.addEventListener('click', event => { if (!state.selectedMessages.size) return; const row = event.target.closest('.message-row[data-message-id]'); if (!row) return; event.preventDefault(); event.stopPropagation(); selectMessageForDeletion(row.dataset.messageId, true); }, true); el.messageList.addEventListener('keydown', event => { const row = event.target.closest('.message-row[data-message-id]'); if (!row) return; if (event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey)) { event.preventDefault(); selectMessageForDeletion(row.dataset.messageId, false); } else if (state.selectedMessages.size && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); selectMessageForDeletion(row.dataset.messageId, true); } }); $('messageSelectionCancel').addEventListener('click', () => { state.selectedMessages.clear(); updateMessageSelectionBar(); renderSelectedConversation(); }); $('messageSelectionDelete').addEventListener('click', () => { if (state.selectedMessages.size) $('messageDeleteDialog').showModal(); }); $('messageDeleteMe').addEventListener('click', () => confirmMessageDeletion('me')); $('messageDeleteEveryone').addEventListener('click', () => confirmMessageDeletion('everyone')); document.addEventListener('keydown', event => { if (event.key === 'Escape' && state.selectedMessages.size) { state.selectedMessages.clear(); updateMessageSelectionBar(); renderSelectedConversation(); } }); el.messageList.addEventListener('scroll', updateJumpToLatest, { passive: true }); $('jumpToLatest').addEventListener('click', () => { el.messageList.scrollTo({ top: el.messageList.scrollHeight, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); updateJumpToLatest(); }); el.messageInput.addEventListener('input', handleComposerInput); el.messageInput.addEventListener('compositionend', () => handleComposerInput({ isComposing: false })); el.messageInput.addEventListener('paste', handleComposerPaste); el.messageInput.addEventListener('keydown', e => { if (e.key === 'Tab' && !e.shiftKey && !$('emojiPicker').hidden) { const first = $('emojiPicker').querySelector('button:not([disabled]),input:not([disabled])'); if (first) { e.preventDefault(); first.focus({ preventScroll: true }); return; } } if (e.key === 'Enter' && !e.shiftKey && MESSAGING_ENABLED) { e.preventDefault(); $('messageForm').requestSubmit(); } }); $('conversation').addEventListener('dragover', event => { if (Array.from(event.dataTransfer?.types || []).includes('Files')) { event.preventDefault(); $('conversation').classList.add('drop-target'); } }); $('conversation').addEventListener('dragleave', event => { if (!$('conversation').contains(event.relatedTarget)) $('conversation').classList.remove('drop-target'); }); $('conversation').addEventListener('drop', handleComposerDrop); $('attachmentDraftDiscard').addEventListener('click', discardComposerAttachment);
    $('settingsOpen').addEventListener('click', () => showSettings()); $('settingsBack').addEventListener('click', () => { $('settings').classList.add('hidden'); if (state.selected) { $('conversation').classList.remove('hidden'); el.app.classList.add('chat-open'); markSelectedConversationViewed(); } else { $('emptyState').classList.remove('hidden'); el.app.classList.remove('chat-open'); } }); document.querySelectorAll('.settings-nav button[data-section]').forEach(b => b.addEventListener('click', () => showSettings(b.dataset.section))); $('createBackupOpen').addEventListener('click', () => openBackupDialog('create')); $('restoreBackupOpen').addEventListener('click', () => openBackupDialog('restore')); $('backupDialogClose').addEventListener('click', () => $('backupDialog').close()); $('backupDialogCancel').addEventListener('click', () => $('backupDialog').close()); $('backupDialog').addEventListener('cancel', event => { if ($('backupDialogSubmit').disabled) event.preventDefault(); }); $('backupDialog').addEventListener('close', () => { $('backupPassword').value = ''; $('backupFileInput').value = ''; $('backupLegacyPasswordLabel').classList.add('hidden'); $('backupDialogStatus').textContent = ''; }); $('backupFileInput').addEventListener('change', inspectSelectedBackup); $('backupForm').addEventListener('submit', handleBackupDialogSubmit); $('attachmentPreviewClose').addEventListener('click', () => $('attachmentPreviewDialog').close()); $('attachmentPreviewDone').addEventListener('click', () => $('attachmentPreviewDialog').close()); $('attachmentPreviewDialog').addEventListener('cancel', event => { event.preventDefault(); $('attachmentPreviewDialog').close(); }); document.addEventListener('keydown', event => { const preview = $('attachmentPreviewDialog'); if (event.key === 'Escape' && preview.open) { event.preventDefault(); event.stopPropagation(); preview.close(); } }, true); $('attachmentPreviewDialog').addEventListener('close', () => { for (const id of ['attachmentPreviewVideo', 'attachmentPreviewAudio']) $(id).pause(); clearAttachmentPreview(); });
    document.querySelectorAll('[data-theme-choice]').forEach(b => b.addEventListener('click', () => setTheme(b.dataset.themeChoice))); $('fontScale').addEventListener('change', e => { applyFontScale(e.target.value); persistSettings({ font_scale: e.target.value }); }); $('presenceVisibility').addEventListener('change', e => persistSettings({ presence_visibility: e.target.value })); $('allowContactRequests').addEventListener('click', e => { const enabled = e.currentTarget.getAttribute('aria-pressed') !== 'true'; setPrivacySwitch('allowContactRequests', enabled); persistSettings({ allow_contact_requests: enabled }); }); $('discoverableByEmail').addEventListener('click', e => { const enabled = e.currentTarget.getAttribute('aria-pressed') !== 'true'; setPrivacySwitch('discoverableByEmail', enabled); persistSettings({ discoverable_by_email: enabled }); }); $('motionToggle').addEventListener('click', e => { const on = e.currentTarget.classList.toggle('on'); document.documentElement.classList.toggle('reduce-motion', on); persistSettings({ reduce_motion: on }); }); $('notificationToggle').addEventListener('click', toggleBrowserNotifications); bindWebPushRow(); bindWebPushWakeUps(); $('unreadBadgeToggle').addEventListener('click', toggleUnreadBadge); $('notificationSoundPreview').addEventListener('click', playIncomingTone); document.addEventListener('pointerdown', () => { if (!state.settings.notification_sound) return; const AudioContextClass = window.AudioContext || window.webkitAudioContext; if (!AudioContextClass) return; try { state.notificationAudioContext = state.notificationAudioContext || new AudioContextClass(); if (state.notificationAudioContext.state === 'suspended') state.notificationAudioContext.resume().catch(() => { }); } catch { } }); $('notificationSoundToggle').addEventListener('click', () => { const enabled = !state.settings.notification_sound; state.settings.notification_sound = enabled; try { localStorage.setItem(NOTIFICATION_SOUND_KEY, String(enabled)); } catch { } if (enabled) try { const AudioContextClass = window.AudioContext || window.webkitAudioContext; if (AudioContextClass) { state.notificationAudioContext = state.notificationAudioContext || new AudioContextClass(); if (state.notificationAudioContext.state === 'suspended') state.notificationAudioContext.resume().catch(() => { }); } } catch { } syncNotificationControls(); toast(enabled ? 'In-tab message sound enabled on this device.' : 'In-tab message sound turned off.'); }); window.addEventListener('focus', () => { syncNotificationControls(); markSelectedConversationViewed(); if (state.user) refreshContacts().catch(() => { }); }); window.addEventListener('focus', () => { if (state.user) syncMessageDeletions().catch(() => { }); }); document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') { syncNotificationControls(); markSelectedConversationViewed(); if (state.user) refreshContacts().catch(() => { }); } }); document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && state.user) syncMessageDeletions().catch(() => { }); }); window.addEventListener('storage', event => { if (!state.user) return; if (event.key === UNREAD_BADGE_KEY) { state.unreadBadgeEnabled = event.newValue !== 'false'; syncUnreadIndicators(); return; } if (event.key !== metaKey()) return; let meta = {}; try { meta = JSON.parse(event.newValue || '{}'); } catch { } for (const contact of state.contacts) { const item = meta[contact.user_id] || {}; contact.unread = Math.max(0, Number(item.unread) || 0); contact.favorite = !!item.favorite; } syncUnreadIndicators(); renderContacts($('search').value); });
    const confirmAndSignOut = async () => { if (!await askConfirmation({ title: 'Sign out of this device?', message: 'This revokes this device’s session and removes its public-key registration. Your other signed-in devices stay connected.' + (state.pendingAttachment ? ' The staged attachment will be discarded.' : ''), confirmLabel: 'Sign out', danger: true })) return; if (state.pendingAttachment) clearComposerAttachment(); const revoked = await disconnect({ requireServerRevocation: true }); if (!revoked) toast('Could not reach the account service; this device is still signed in. Retry sign out when online.'); }; $('logout').addEventListener('click', confirmAndSignOut); $('disconnectDevice').addEventListener('click', confirmAndSignOut); $('revokeOthers').addEventListener('click', terminateOthers); $('historySyncRequest').addEventListener('click', requestHistorySync); $('promoteMainDevice').addEventListener('click', promoteCurrentDevice); $('rotateDeviceKeys').addEventListener('click', () => rotateCurrentDeviceKeys().catch(error => toast(`Key rotation was not completed: ${error.message}`))); $('chatInfo').setAttribute('aria-controls', 'contactProfilePanel'); $('chatInfo').setAttribute('aria-expanded', 'false'); $('chatInfo').addEventListener('click', openContactProfile); $('chatAvatar').addEventListener('click', openContactProfile); $('chatAvatar').setAttribute('role', 'button'); $('chatAvatar').setAttribute('tabindex', '0'); $('chatAvatar').setAttribute('aria-label', 'Open contact profile'); $('chatAvatar').addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openContactProfile(); } }); $('chatName').addEventListener('click', openContactProfile); $('chatMenu').addEventListener('click', toggleSelectedFavorite); $('profileBack').addEventListener('click', () => { if ($('contactProfilePanel').classList.contains('media-library-open')) closeMediaLibrary(); else closeContactProfilePanel(); }); $('profileClose').addEventListener('click', () => closeContactProfilePanel()); $('profileMessage').addEventListener('click', () => { closeContactProfilePanel(); el.messageInput.focus(); }); $('profileAudio').addEventListener('click', () => openCallReadiness(1)); $('profileVideo').addEventListener('click', () => openCallReadiness(2)); $('chatAudioPreview').addEventListener('click', () => openCallReadiness(1)); $('chatVideoPreview').addEventListener('click', () => openCallReadiness(2)); $('callPreviewMinimize').addEventListener('click', minimizeCallReadiness);
    $('callHeaderAddPerson').addEventListener('click', () => { if (!$('callHeaderAddPerson').disabled) openAddPerson(); });
    for (const evt of ['pointermove', 'pointerdown', 'click', 'touchstart', 'keydown', 'focusin']) {
      $('callReadinessDialog').addEventListener(evt, () => wakeCallChrome(true), { passive: true });
    }
    $('callPreviewMore').addEventListener('click', toggleCallMorePanel);
    $('callPreviewMoreDock').addEventListener('click', toggleCallMorePanel);
    $('callPreviewPip').addEventListener('click', () => { void toggleCallPip(); });
    $('callPreviewSpeaker').addEventListener('click', () => { toast('Use your browser or operating system audio output picker. A web call cannot force speakerphone routing.'); });
    $('callPreviewCamera').addEventListener('click', () => { if (!$('callPreviewCamera').disabled) void onCallStageControl('camera'); });
    $('callPreviewModeToggle')?.addEventListener('click', () => { if (!$('callPreviewModeToggle').disabled) void switchAudioCallToVideo(); });
    $('callPreviewMessageDock').addEventListener('click', () => { closeCallReadinessSurface(); closeContactProfilePanel(); el.messageInput.focus(); }); $('callPreviewResume').addEventListener('click', () => resumeCallReadiness().catch(error => toast(`Call could not be reopened: ${error.message}`))); $('callPreviewDismiss').addEventListener('click', dismissMinimizedCall); $('callStartControl').addEventListener('click', () => activeCallState ? endCallControl() : startCallControl()); $('callAudioStart').addEventListener('click', startCallAudio); $('callAnswerIncoming').addEventListener('click', () => { void answerIncomingCall({ allowVideo: false }); }); $('callAnswerIncomingVideo')?.addEventListener('click', () => { void answerIncomingCall({ allowVideo: true }); }); $('callDeclineIncoming').addEventListener('click', declineIncomingCall);
    const cleanupOnUnload = () => {
      try { stopCallVideoPlane(); } catch { }
      try { stopRoomMediaPlane(); } catch { }
      try { void stopCallPip(); } catch { }
      try { callAudioSession?.stop?.(); } catch { }
      try { callRoomSession?.close?.(); } catch { }
      try { callSessionTransport?.dispose?.(); } catch { }
    };
    window.addEventListener('pagehide', cleanupOnUnload);
    window.addEventListener('beforeunload', cleanupOnUnload); $('callReadinessDialog').addEventListener('close', () => { if (closingCallPreviewProgrammatically) { closingCallPreviewProgrammatically = false; return; } if (callPreviewState && !callPreviewState.minimized) { if (activeCallState && callPreviewState.callId === activeCallState.callId) { callPreviewState.minimized = true; renderCallPreviewMinibar(); } else { callPreviewState = null; $('callPreviewMinimized').hidden = true; } } }); $('callReadinessClose').addEventListener('click', closeCallReadinessSurface); $('callReadinessDialog').addEventListener('cancel', event => { if (activeCallState && callPreviewState?.callId === activeCallState.callId) { event.preventDefault(); minimizeCallReadiness(); } }); $('callPreviewEnd').addEventListener('click', () => { if (activeCallState) void endCallControl(); else clearCallPreview(); }); $('callPreviewAudio').addEventListener('click', () => setCallPreviewMode(1)); $('callPreviewVideo').addEventListener('click', () => setCallPreviewMode(2)); $('callTerminalRetry').addEventListener('click', () => { void retryEndedCall(); });
    $('callTerminalCancel').addEventListener('click', () => { hideCallTerminal(); clearCallPreview(); });
    $('callPreviewMute').addEventListener('click', () => { void toggleCallMute(); }); $('callAddPerson').addEventListener('click', openAddPerson); $('addPersonClose').addEventListener('click', closeAddPerson); $('addPersonDialog').addEventListener('close', () => { if (addPersonPicker) { addPersonPicker.destroy(); addPersonPicker = null; } }); $('callPreviewMessage').addEventListener('click', () => { closeCallReadinessSurface(); closeContactProfilePanel(); el.messageInput.focus(); }); $('profileFavorite').addEventListener('click', toggleSelectedFavorite); $('profileBlock').addEventListener('click', () => { closeContactProfilePanel(); blockSelectedAccount(); }); document.addEventListener('keydown', event => { if (event.key === 'Escape' && isContactProfileOpen() && !document.querySelector('dialog[open]')) { event.preventDefault(); if ($('contactProfilePanel').classList.contains('media-library-open')) closeMediaLibrary(); else closeContactProfilePanel(); } }); document.querySelectorAll('#mediaLibraryView [data-library-tab]').forEach(button => { button.addEventListener('click', () => setMediaLibraryTab(button.dataset.libraryTab)); button.addEventListener('keydown', event => { if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return; event.preventDefault(); const tabs = [...document.querySelectorAll('#mediaLibraryView [data-library-tab]')], index = tabs.indexOf(button), next = tabs[(index + (event.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length]; setMediaLibraryTab(next.dataset.libraryTab); next.focus(); }); }); document.querySelectorAll('#mediaLibraryFilters [data-library-filter]').forEach(button => button.addEventListener('click', () => { libraryMediaFilter = button.dataset.libraryFilter; document.querySelectorAll('#mediaLibraryFilters [data-library-filter]').forEach(item => item.setAttribute('aria-selected', String(item === button))); renderMediaLibrary(); })); $('securityOpen').addEventListener('click', () => { if (state.selected) $('securityDialog').showModal(); }); $('securityDialogClose').addEventListener('click', () => $('securityDialog').close()); $('securityDialogDone').addEventListener('click', () => $('securityDialog').close()); const openAttachmentPicker = () => { state.retryAttachmentOf = null; if (!state.selected) { toast('Open a conversation before attaching a file.'); return; } if (!state.deviceKeyPair || !state.localKey) { toast('This device is not ready for encrypted file transfers.'); return; } $('filePicker').removeAttribute('accept'); $('filePicker').click(); }; $('attachBtn').addEventListener('click', openAttachmentPicker); $('filePicker').addEventListener('cancel', () => { state.retryAttachmentOf = null; }); $('filePicker').addEventListener('change', async event => { const file = event.target.files?.[0], retry = state.retryAttachmentOf; event.target.value = ''; event.target.removeAttribute('accept'); state.retryAttachmentOf = null; if (file) { const staged = await stageComposerAttachment(file); if (staged && retry && state.selected?.id === retry.conversationId) await sendMessage(null, null, state.selected, null, { text: retry.text, retryOf: retry.id }); } }); $('mobileBack').addEventListener('click', leaveConversation); $('clearContacts').addEventListener('click', async () => { if (!await askConfirmation({ title: 'Remove all active contacts?', message: 'This removes active contact entries from both accounts but does not delete stored message history. Deleted-user archived chats will remain.', confirmLabel: 'Remove contacts', danger: true })) return; for (const c of state.contacts.filter(contact => !contact.deleted)) { try { await api(`/api/v1/contacts/${c.user_id}`, { method: 'DELETE' }); } catch { } } await refreshContacts().catch(() => { }); toast('Active contact entries removed; deleted-user archives and local message history remain.'); });
    $('restoreSessionRetry').addEventListener('click', () => restoreSession()); $('authNotice').classList.add('visible'); $('appVersionLabel').textContent = `Version ${APP_VERSION}`; $('aboutVersion').textContent = APP_VERSION; renderContacts(); setTimeout(showWhatsNewIfNeeded, 350); restoreSession(); setInterval(() => { if (state.user && document.visibilityState === 'visible') { refreshContactRequests().catch(() => { }); if (!$('settings').classList.contains('hidden') && document.querySelector('.settings-section[data-panel="devices"]')?.classList.contains('active')) refreshDevices().catch(() => { }); if (state.socket?.readyState !== WebSocket.OPEN) syncServerHistory().catch(() => { }); resendPendingMessages().catch(() => { }); } }, 60000); setInterval(() => { if (state.user && document.visibilityState === 'visible') refreshContacts().catch(() => { }); }, 20000); setInterval(() => { if (state.user && document.visibilityState === 'visible') syncExpiredNotices(state.selected?.id).catch(() => { }); }, 60000); setInterval(() => { if (state.user && document.visibilityState === 'visible' && state.selected) refreshOutgoingReceipts(state.selected.id).catch(() => { }); }, 5000);
  }
  init();
})();
