package io.serein.chat;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Volatile client-side staged sender-key room coordinator for Android.
 *
 * Drives the exact shared-core protocol across 2->3->N (up to 8 devices):
 * Candidate -> pairwise room handshakes (`for_room(commitment)`) ->
 * KeyEnvelope -> Ready -> Commit -> `SRGM`/`SRGP` frame seal/open.
 *
 * No call keys, rooms, invitations, or media are persisted.
 */
final class SereinCallRoomSession implements AutoCloseable {
    static final int PHASE_CANDIDATE = 1;
    static final int PHASE_KEY_ENVELOPE = 2;
    static final int PHASE_READY = 3;
    static final int PHASE_COMMIT = 4;

    static final class Member {
        final UUID userId;
        final UUID deviceId;
        final int platform;
        final int videoCapabilities; // -1 = unspecified; bit 1 = VP8, bit 2 = H.264 AVCC
        final byte[] signingPublicSec1;
        final byte[] signingFingerprint;

        Member(UUID userId, UUID deviceId, int platform, byte[] sec1, byte[] fp) {
            this(userId, deviceId, platform, -1, sec1, fp);
        }

        Member(UUID userId, UUID deviceId, int platform, int videoCapabilities, byte[] sec1, byte[] fp) {
            this.userId = userId;
            this.deviceId = deviceId;
            this.platform = platform;
            this.videoCapabilities = videoCapabilities;
            this.signingPublicSec1 = sec1.clone();
            this.signingFingerprint = fp.clone();
        }
    }

    static final class Snapshot {
        final long epoch;
        final byte[] commitment;
        final List<Member> roster;
        final int audioProfile;
        final int videoProfile;

        Snapshot(long epoch, byte[] commitment, List<Member> roster, int audioProfile, int videoProfile) {
            this.epoch = epoch;
            this.commitment = commitment.clone();
            this.roster = Collections.unmodifiableList(new ArrayList<>(roster));
            this.audioProfile = audioProfile;
            this.videoProfile = videoProfile;
        }
    }

    static final class OpenedFrame {
        final UUID senderDeviceId;
        final int mediaKind;
        final int codecProfile;
        final byte[] plaintext;

        OpenedFrame(UUID senderDeviceId, int mediaKind, int codecProfile, byte[] plaintext) {
            this.senderDeviceId = senderDeviceId;
            this.mediaKind = mediaKind;
            this.codecProfile = codecProfile;
            this.plaintext = plaintext;
        }
    }

    interface Callbacks {
        SereinCallControlConsumer.PinnedDevice resolvePinned(UUID userId, UUID deviceId) throws Exception;
        void sendRoomControl(UUID callId, long epoch, UUID recipientDeviceId, byte[] body) throws Exception;
        void sendPairControl(UUID peerDeviceId, byte[] signedWire) throws Exception;
        void onCommitted(Snapshot snapshot);
        void onStatus(String message);
    }

    private static final class Stage {
        final long predecessorEpoch;
        final byte[] predecessorCommitment;
        final long targetEpoch;
        final byte[] commitment;
        final List<Member> roster;
        final List<Member> joinedBefore;
        final int audioProfile;
        final int videoProfile;
        final Map<UUID, SereinCallHandshakeCoordinator> pairs = new HashMap<>();
        final Set<UUID> sentTo = new HashSet<>();
        final Set<UUID> installedFrom = new HashSet<>();
        final Map<UUID, byte[]> readies = new HashMap<>();

        Stage(long predEpoch, byte[] predCommit, long targetEpoch, byte[] commit,
              List<Member> roster, List<Member> joinedBefore, int audioProfile, int videoProfile) {
            this.predecessorEpoch = predEpoch;
            this.predecessorCommitment = predCommit.clone();
            this.targetEpoch = targetEpoch;
            this.commitment = commit.clone();
            this.roster = roster;
            this.joinedBefore = joinedBefore;
            this.audioProfile = audioProfile;
            this.videoProfile = videoProfile;
        }
    }

    private final UUID callId;
    private final UUID localAccountId;
    private final UUID localDeviceId;
    private final byte[] callIdBytes;
    private final byte[] localDeviceBytes;
    private final KeyPair localSigningPair;
    private final byte[] localSigningSec1;
    private final byte[] localSigningFp;
    private final int localPlatform;
    private final Callbacks callbacks;

    private SereinCoreNative.CallRoomRuntime runtime;
    private final int cipherSuite = SereinCoreNative.CALL_SUITE_V2_AES256GCM_CHACHA20POLY1305;
    private long activeEpoch;
    private byte[] activeCommitment;
    private List<Member> activeRoster = Collections.emptyList();
    private int activeAudioProfile = SereinCallAudioProfile.PCM16;
    private int activeVideoProfile;
    private Stage stage;
    private boolean localReadySent;
    private boolean commitSent;
    private boolean closed;
    private final Map<String, SereinCoreNative.RoomPacketReassembler> reassemblers = new HashMap<>();
    private final Map<String, Long> nextObjectIds = new HashMap<>();
    private static final class EarlyEnvelope {
        final long envelopeEpoch;
        final long targetEpoch;
        final byte[] commitment;
        final byte[] sealed;

        EarlyEnvelope(long envelopeEpoch, long targetEpoch, byte[] commitment, byte[] sealed) {
            this.envelopeEpoch = envelopeEpoch;
            this.targetEpoch = targetEpoch;
            this.commitment = commitment;
            this.sealed = sealed;
        }

        void wipe() {
            Arrays.fill(commitment, (byte) 0);
            Arrays.fill(sealed, (byte) 0);
        }
    }

    private final Map<UUID, byte[]> pendingEnvelopes = new HashMap<>();
    private final Map<UUID, EarlyEnvelope> pendingEarlyEnvelopes = new HashMap<>();
    private static final class EarlyReady {
        final long envelopeEpoch;
        final long targetEpoch;
        final byte[] commitment;
        final byte[] signature;

        EarlyReady(long envelopeEpoch, long targetEpoch, byte[] commitment, byte[] signature) {
            this.envelopeEpoch = envelopeEpoch;
            this.targetEpoch = targetEpoch;
            this.commitment = commitment;
            this.signature = signature;
        }

        void wipe() {
            Arrays.fill(commitment, (byte) 0);
            Arrays.fill(signature, (byte) 0);
        }
    }

    private final Map<UUID, byte[]> pendingReadies = new HashMap<>();
    private final Map<UUID, EarlyReady> pendingEarlyReadies = new HashMap<>();
    private final Map<UUID, List<SereinCallControlConsumer.VerifiedControl>> pendingPairs = new HashMap<>();

    SereinCallRoomSession(UUID callId, UUID localAccountId, UUID localDeviceId,
                          KeyPair localSigningPair, int localPlatform, Callbacks callbacks) throws Exception {
        this.callId = callId;
        this.localAccountId = localAccountId;
        this.localDeviceId = localDeviceId;
        this.callIdBytes = uuidBytes(callId);
        this.localDeviceBytes = uuidBytes(localDeviceId);
        this.localSigningPair = localSigningPair;
        this.localSigningSec1 = SereinDeviceCrypto.signingPublicSec1(localSigningPair);
        this.localSigningFp = sha256(localSigningSec1);
        this.localPlatform = localPlatform;
        this.callbacks = callbacks;
    }

    synchronized boolean committed() { return activeEpoch > 0 && activeRoster.size() >= 2; }
    synchronized boolean staging() { return stage != null; }
    synchronized long epoch() { return activeEpoch; }
    synchronized int audioProfile() { return activeAudioProfile; }
    synchronized int videoProfile() { return activeVideoProfile; }
    synchronized List<Member> roster() { return Collections.unmodifiableList(new ArrayList<>(activeRoster)); }

    static UUID leaderDeviceId(List<Member> joined) {
        UUID best = null;
        for (Member member : joined) {
            if (best == null || member.deviceId.toString().toLowerCase(Locale.ROOT)
                    .compareTo(best.toString().toLowerCase(Locale.ROOT)) < 0) {
                best = member.deviceId;
            }
        }
        return best;
    }

    static int chooseAudioProfile(List<Member> roster) {
        // Symmetric rule matching shared core and Web/iOS: any iOS endpoint forces PCM16 (2), else Opus (1).
        for (Member m : roster) if (m.platform == 3) return SereinCallAudioProfile.PCM16;
        return SereinCallAudioProfile.OPUS;
    }

    static int chooseVideoProfile(List<Member> roster, int mediaMode) {
        if (mediaMode != 2) return 0;
        boolean allHaveCaps = true;
        boolean allHaveH264 = true;
        boolean allNative = true;
        for (Member m : roster) {
            if (m.videoCapabilities < 0) allHaveCaps = false;
            else if ((m.videoCapabilities & 2) == 0) allHaveH264 = false;
            if (m.platform != 2 && m.platform != 3) allNative = false;
        }
        if (allHaveCaps && allHaveH264) return SereinCoreNative.VIDEO_PROFILE_H264_AVCC;
        return allNative ? SereinCoreNative.VIDEO_PROFILE_H264_AVCC : 0;
    }

    synchronized boolean proposeCandidate(long currentEpoch, List<Member> joinedBefore,
                                          List<Member> accepted, int mediaMode, byte[] relayNonce) throws Exception {
        requireOpen();
        if (stage != null) return false;
        UUID leader = leaderDeviceId(joinedBefore);
        if (!localDeviceId.equals(leader)) return false;
        List<Member> all = new ArrayList<>(joinedBefore);
        all.addAll(accepted);
        List<Member> resolved = resolveRoster(all);
        byte[] predCommit;
        if (activeEpoch == currentEpoch && activeCommitment != null) {
            predCommit = activeCommitment.clone();
        } else {
            List<Member> joinedResolved = resolveRoster(joinedBefore);
            predCommit = SereinCoreNative.callRoomBootstrapCommitment(callIdBytes, currentEpoch, encodeRosterBlock(joinedResolved));
        }
        int audioProfile = chooseAudioProfile(resolved);
        int videoProfile = chooseVideoProfile(resolved, mediaMode);
        long targetEpoch = currentEpoch + 1;
        byte[] rosterBlock = encodeRosterBlock(resolved);
        byte[] routeBlock = encodeRouteBlock(resolved, audioProfile, videoProfile);
        byte[] body = SereinCoreNative.callRoomCandidateEncode(currentEpoch, predCommit, targetEpoch, rosterBlock, routeBlock);
        try {
            stageLocal(body, currentEpoch, predCommit, targetEpoch, resolved, resolveRoster(joinedBefore), audioProfile, videoProfile);
            callbacks.onStatus("Upgrading room to encrypted epoch " + targetEpoch + " for " + resolved.size() + " participants…");
            for (Member m : resolved) {
                if (localDeviceId.equals(m.deviceId)) continue;
                callbacks.sendRoomControl(callId, currentEpoch, m.deviceId, body);
            }
            startPairHandshakes(relayNonce);
            return true;
        } finally {
            Arrays.fill(predCommit, (byte) 0);
            Arrays.fill(body, (byte) 0);
        }
    }

    synchronized void handleRoomControl(int phase, byte[] body, UUID senderDeviceId,
                                        long envelopeEpoch, byte[] relayNonce, List<Member> joinedBefore) throws Exception {
        requireOpen();
        if (phase == PHASE_CANDIDATE) {
            byte[] meta = SereinCoreNative.callRoomCandidateInspect(body);
            if (meta == null || meta.length != 50) throw new SecurityException("Room candidate metadata is invalid.");
            ByteBuffer buf = ByteBuffer.wrap(meta).order(ByteOrder.BIG_ENDIAN);
            long targetEpoch = buf.getLong();
            long predEpoch = buf.getLong();
            byte[] predCommit = new byte[32];
            buf.get(predCommit);
            int rosterCount = buf.get() & 255;
            int routeCount = buf.get() & 255;
            if (predEpoch != envelopeEpoch) throw new SecurityException("Room candidate envelope epoch mismatch.");
            if (stage != null && stage.targetEpoch == targetEpoch) return;
            List<Member> members = new ArrayList<>();
            Map<UUID, byte[]> wireFingerprints = new HashMap<>();
            for (int i = 0; i < rosterCount; i++) {
                byte[] entry = SereinCoreNative.callRoomCandidateRosterCopy(body, i);
                if (entry == null || entry.length != 64) throw new SecurityException("Room candidate roster entry invalid.");
                UUID account = bytesToUuid(entry, 0);
                UUID device = bytesToUuid(entry, 16);
                byte[] fp = Arrays.copyOfRange(entry, 32, 64);
                int platform = 0;
                for (Member j : joinedBefore) if (j.deviceId.equals(device)) platform = j.platform;
                members.add(new Member(account, device, platform, new byte[65], fp));
                wireFingerprints.put(device, fp);
            }
            List<Member> resolved = resolveRoster(members);
            for (Member m : resolved) {
                byte[] expectedFp = wireFingerprints.get(m.deviceId);
                if (expectedFp == null || !constantEquals(expectedFp, m.signingFingerprint)) {
                    throw new SecurityException("Room candidate signing fingerprint does not match locally pinned identity.");
                }
            }
            int audioProfile = SereinCallAudioProfile.PCM16;
            int videoProfile = 0;
            for (int i = 0; i < routeCount; i++) {
                byte[] rm = SereinCoreNative.callRoomCandidateRouteMeta(body, i);
                if (rm == null || rm.length != 20) continue;
                int kind = rm[16] & 255;
                int profile = ((rm[17] & 255) << 8) | (rm[18] & 255);
                if (kind == 1) audioProfile = profile;
                else if (kind == 2) videoProfile = profile;
            }
            stageLocal(body, predEpoch, predCommit, targetEpoch, resolved, joinedBefore, audioProfile, videoProfile);
            // Retain only early key envelopes matching this exact staged epoch and commitment.
            java.util.Iterator<Map.Entry<UUID, EarlyEnvelope>> earlyIt = pendingEarlyEnvelopes.entrySet().iterator();
            while (earlyIt.hasNext()) {
                Map.Entry<UUID, EarlyEnvelope> e = earlyIt.next();
                EarlyEnvelope early = e.getValue();
                earlyIt.remove();
                if (stage != null && early.envelopeEpoch == stage.predecessorEpoch
                        && early.targetEpoch == stage.targetEpoch
                        && constantEquals(early.commitment, stage.commitment)) {
                    Arrays.fill(early.commitment, (byte) 0);
                    pendingEnvelopes.put(e.getKey(), early.sealed);
                } else {
                    early.wipe();
                }
            }
            startPairHandshakes(relayNonce);
            applyPendingReadies();
            return;
        }
        if (phase == PHASE_KEY_ENVELOPE) {
            if (body == null || body.length != 58 + 177)
                throw new SecurityException("Room key envelope wire length invalid.");
            byte[] meta = SereinCoreNative.callRoomKeyEnvelopeInspect(body);
            if (meta == null || meta.length != 56) throw new SecurityException("Room key envelope invalid.");
            long targetEpoch = readLong(meta, 0);
            byte[] commitment = Arrays.copyOfRange(meta, 8, 40);
            UUID sender = bytesToUuid(meta, 40);
            if (!sender.equals(senderDeviceId)) {
                Arrays.fill(commitment, (byte) 0);
                throw new SecurityException("Room key envelope sender mismatch.");
            }
            byte[] sealed = Arrays.copyOfRange(body, 58, 58 + 177);
            if (stage == null) {
                if (pendingEarlyEnvelopes.size() < 8 || pendingEarlyEnvelopes.containsKey(senderDeviceId)) {
                    EarlyEnvelope prev = pendingEarlyEnvelopes.put(senderDeviceId,
                            new EarlyEnvelope(envelopeEpoch, targetEpoch, commitment, sealed));
                    if (prev != null) prev.wipe();
                } else {
                    Arrays.fill(commitment, (byte) 0);
                    Arrays.fill(sealed, (byte) 0);
                }
                return;
            }
            boolean match = envelopeEpoch == stage.predecessorEpoch
                    && targetEpoch == stage.targetEpoch
                    && constantEquals(commitment, stage.commitment);
            Arrays.fill(commitment, (byte) 0);
            if (!match) {
                Arrays.fill(sealed, (byte) 0);
                throw new SecurityException("Room key envelope does not match staged candidate.");
            }
            byte[] prev = pendingEnvelopes.put(senderDeviceId, sealed);
            if (prev != null) Arrays.fill(prev, (byte) 0);
            maybeInstallEnvelope(senderDeviceId);
            maybeSendReady();
            return;
        }
        if (phase == PHASE_READY) {
            byte[] meta = SereinCoreNative.callRoomReadyInspect(body);
            if (meta == null || meta.length != 104) throw new SecurityException("Room readiness body invalid.");
            long targetEpoch = readLong(meta, 0);
            byte[] commit = Arrays.copyOfRange(meta, 8, 40);
            byte[] sig = Arrays.copyOfRange(meta, 40, 104);
            if (stage == null) {
                if (pendingEarlyReadies.size() < 8 || pendingEarlyReadies.containsKey(senderDeviceId)) {
                    EarlyReady prev = pendingEarlyReadies.put(senderDeviceId,
                            new EarlyReady(envelopeEpoch, targetEpoch, commit, sig));
                    if (prev != null) prev.wipe();
                } else {
                    Arrays.fill(commit, (byte) 0);
                    Arrays.fill(sig, (byte) 0);
                }
                return;
            }
            if (envelopeEpoch != stage.predecessorEpoch || targetEpoch != stage.targetEpoch
                    || !constantEquals(commit, stage.commitment)) {
                throw new SecurityException("Room readiness proof does not match staged candidate.");
            }
            stage.readies.put(senderDeviceId, sig);
            maybeCommit();
            return;
        }
        if (phase == PHASE_COMMIT) {
            byte[] meta = SereinCoreNative.callRoomCommitInspect(body);
            if (meta == null || meta.length != 80) throw new SecurityException("Room commit body invalid.");
            long predEpoch = readLong(meta, 0);
            byte[] predCommit = Arrays.copyOfRange(meta, 8, 40);
            long targetEpoch = readLong(meta, 40);
            byte[] targetCommit = Arrays.copyOfRange(meta, 48, 80);
            if (stage == null) {
                if (activeEpoch == targetEpoch && activeCommitment != null && constantEquals(activeCommitment, targetCommit))
                    return;
                throw new SecurityException("Room commit arrived without a matching staged candidate.");
            }
            if (predEpoch != stage.predecessorEpoch || !constantEquals(predCommit, stage.predecessorCommitment)
                    || targetEpoch != stage.targetEpoch || !constantEquals(targetCommit, stage.commitment)
                    || envelopeEpoch != stage.predecessorEpoch) {
                throw new SecurityException("Room commit does not match staged candidate.");
            }
            commitStage();
        }
    }

    synchronized boolean acceptPairControl(SereinCallControlConsumer.VerifiedControl control) throws Exception {
        requireOpen();
        if (control == null || !callId.equals(control.callId))
            throw new SecurityException("Room pair control does not match this call.");
        if (stage == null) {
            List<SereinCallControlConsumer.VerifiedControl> list = pendingPairs.computeIfAbsent(control.senderDeviceId, k -> new ArrayList<>());
            if (list.size() < 8) list.add(control);
            return false;
        }
        SereinCallHandshakeCoordinator pair = stage.pairs.get(control.senderDeviceId);
        if (pair == null) return false;
        SereinCallHandshakeCoordinator.Result result = pair.accept(control);
        if (result.outboundControl != null) {
            try { callbacks.sendPairControl(control.senderDeviceId, result.outboundControl); }
            finally { Arrays.fill(result.outboundControl, (byte) 0); }
        }
        if (result.mediaReady) {
            maybeSendEnvelope(control.senderDeviceId);
            maybeInstallEnvelope(control.senderDeviceId);
            maybeSendReady();
        }
        return result.mediaReady;
    }

    synchronized int sealAndSendMedia(int mediaKind, int codecProfile, byte[] plaintext, long trackAlias,
                                      SereinCallNativeTransport transport) throws Exception {
        requireOpen();
        if (runtime == null || activeEpoch <= 0) throw new IllegalStateException("Room media runtime is not active.");
        byte[] packed = runtime.sealForSignature(mediaKind, codecProfile, plaintext);
        int sealedLen = ((packed[0] & 255) << 24) | ((packed[1] & 255) << 16) | ((packed[2] & 255) << 8) | (packed[3] & 255);
        byte[] sealed = Arrays.copyOfRange(packed, 4, 4 + sealedLen);
        byte[] signingBytes = Arrays.copyOfRange(packed, 4 + sealedLen, packed.length);
        byte[] sigDer = null, signed = null;
        try {
            sigDer = SereinDeviceCrypto.signCallHandshakeTranscript(localSigningPair.getPrivate(), signingBytes);
            signed = runtime.attachSignature(sealed, sigDer);
            String key = mediaKind + "/" + codecProfile;
            long firstId = nextObjectIds.getOrDefault(key, 1L);
            SereinCoreNative.CallMediaObject[] objects = SereinCoreNative.frameRoomMediaObjects(
                    signed, firstId, mediaKind, codecProfile, callId, activeEpoch, localDeviceId);
            nextObjectIds.put(key, firstId + objects.length);
            int sent = 0;
            for (SereinCoreNative.CallMediaObject obj : objects) {
                transport.sendMediaObject(trackAlias, activeEpoch, obj.objectId, obj.payload);
                Arrays.fill(obj.payload, (byte) 0);
                sent++;
            }
            return sent;
        } finally {
            Arrays.fill(packed, (byte) 0);
            Arrays.fill(sealed, (byte) 0);
            Arrays.fill(signingBytes, (byte) 0);
            if (sigDer != null) Arrays.fill(sigDer, (byte) 0);
            if (signed != null) Arrays.fill(signed, (byte) 0);
        }
    }

    synchronized OpenedFrame receiveMediaObject(long objectId, byte[] wireObject) {
        requireOpen();
        if (runtime == null || activeEpoch <= 0 || wireObject == null || wireObject.length <= 48 || wireObject.length > 948)
            return null;
        if (wireObject[0] != 'S' || wireObject[1] != 'R' || wireObject[2] != 'G' || wireObject[3] != 'M' || wireObject[4] != 1)
            return null;
        int mediaKind = wireObject[5] & 255;
        UUID objCall = bytesToUuid(wireObject, 6);
        long objEpoch = readLong(wireObject, 22);
        UUID sender = bytesToUuid(wireObject, 30);
        int codecProfile = ((wireObject[46] & 255) << 8) | (wireObject[47] & 255);
        if (!callId.equals(objCall) || objEpoch != activeEpoch || localDeviceId.equals(sender)) return null;
        byte[] fragment = SereinCoreNative.extractRoomMediaObject(wireObject, mediaKind, codecProfile, callId, activeEpoch, sender);
        String key = sender + "/" + mediaKind + "/" + codecProfile;
        SereinCoreNative.RoomPacketReassembler reassembler = reassemblers.computeIfAbsent(key, k -> new SereinCoreNative.RoomPacketReassembler());
        byte[] complete = reassembler.push(new SereinCoreNative.CallMediaObject(objectId, fragment));
        Arrays.fill(fragment, (byte) 0);
        if (complete == null) return null;
        try {
            byte[] plaintext = runtime.open(mediaKind, codecProfile, uuidBytes(sender), complete);
            return new OpenedFrame(sender, mediaKind, codecProfile, plaintext);
        } finally {
            Arrays.fill(complete, (byte) 0);
        }
    }

    synchronized void abortStage() {
        if (stage != null && runtime != null) {
            try { runtime.abort(stage.targetEpoch, stage.commitment); } catch (RuntimeException ignored) { }
        }
        clearStage();
    }

    private void stageLocal(byte[] candidateBody, long predEpoch, byte[] predCommit, long targetEpoch,
                            List<Member> roster, List<Member> joinedBefore, int audioProfile, int videoProfile) {
        if (runtime == null) {
            runtime = SereinCoreNative.createCallRoomWithSuite(callIdBytes, localDeviceBytes, predEpoch, predCommit, cipherSuite);
        }
        byte[] l1 = new byte[32], l2 = new byte[32];
        try {
            SereinDeviceCrypto.secureRandomBytes(l1);
            SereinDeviceCrypto.secureRandomBytes(l2);
            byte[] staged = runtime.stage(candidateBody, encodePinsBlock(roster), l1, l2);
            long stagedEpoch = readLong(staged, 0);
            byte[] stagedCommit = Arrays.copyOfRange(staged, 8, 40);
            if (stagedEpoch != targetEpoch) throw new IllegalStateException("Staged room epoch mismatch.");
            stage = new Stage(predEpoch, predCommit, stagedEpoch, stagedCommit, roster, joinedBefore, audioProfile, videoProfile);
        } finally {
            Arrays.fill(l1, (byte) 0);
            Arrays.fill(l2, (byte) 0);
        }
    }

    private void startPairHandshakes(byte[] relayNonce) throws Exception {
        Stage current = stage;
        if (current == null) return;
        for (Member m : current.roster) {
            if (localDeviceId.equals(m.deviceId)) continue;
            boolean initiator = localDeviceId.toString().toLowerCase(Locale.ROOT)
                    .compareTo(m.deviceId.toString().toLowerCase(Locale.ROOT)) < 0;
            int packedProfile = current.audioProfile;
            SereinCallHandshakeCoordinator pair = new SereinCallHandshakeCoordinator(
                    callId, localDeviceId, m.deviceId,
                    current.targetEpoch, current.predecessorEpoch, current.commitment,
                    1, packedProfile, cipherSuite, initiator, relayNonce,
                    localSigningSec1, localSigningPair.getPrivate(), m.signingPublicSec1,
                    localPlatform, m.platform, 0);
            current.pairs.put(m.deviceId, pair);
            byte[] first = pair.start();
            try { callbacks.sendPairControl(m.deviceId, first); }
            finally { Arrays.fill(first, (byte) 0); }
            List<SereinCallControlConsumer.VerifiedControl> buffered = pendingPairs.remove(m.deviceId);
            if (buffered != null) for (SereinCallControlConsumer.VerifiedControl c : buffered) acceptPairControl(c);
        }
    }

    private void maybeSendEnvelope(UUID peerId) throws Exception {
        Stage current = stage;
        if (current == null || runtime == null || current.sentTo.contains(peerId)) return;
        SereinCallHandshakeCoordinator pair = current.pairs.get(peerId);
        SereinCoreNative.EstablishedCallHandshake established = pair == null ? null : pair.establishedHandshake();
        if (established == null) return;
        byte[] n1 = new byte[12], n2 = new byte[12];
        byte[] sealed = null, body = null;
        try {
            SereinDeviceCrypto.secureRandomBytes(n1);
            SereinDeviceCrypto.secureRandomBytes(n2);
            sealed = runtime.wrapFor(uuidBytes(peerId), established, n1, n2);
            body = SereinCoreNative.callRoomKeyEnvelopeEncode(current.targetEpoch, current.commitment, localDeviceBytes, sealed);
            current.sentTo.add(peerId);
            callbacks.sendRoomControl(callId, current.predecessorEpoch, peerId, body);
        } finally {
            Arrays.fill(n1, (byte) 0); Arrays.fill(n2, (byte) 0);
            if (sealed != null) Arrays.fill(sealed, (byte) 0);
            if (body != null) Arrays.fill(body, (byte) 0);
        }
    }

    private void maybeInstallEnvelope(UUID peerId) {
        Stage current = stage;
        if (current == null || runtime == null || current.installedFrom.contains(peerId)) return;
        byte[] pending = pendingEnvelopes.get(peerId);
        SereinCallHandshakeCoordinator pair = current.pairs.get(peerId);
        SereinCoreNative.EstablishedCallHandshake established = pair == null ? null : pair.establishedHandshake();
        if (pending == null || established == null) return;
        pendingEnvelopes.remove(peerId);
        try {
            runtime.installFrom(uuidBytes(peerId), established, pending);
            current.installedFrom.add(peerId);
        } finally {
            Arrays.fill(pending, (byte) 0);
        }
    }

    private void maybeSendReady() throws Exception {
        Stage current = stage;
        if (current == null || runtime == null || localReadySent) return;
        int expected = current.roster.size() - 1;
        if (current.sentTo.size() < expected || current.installedFrom.size() < expected) return;
        localReadySent = true;
        byte[] signingBytes = runtime.readySigningBytes();
        byte[] der = null, fixed = null, body = null;
        try {
            der = SereinDeviceCrypto.signCallHandshakeTranscript(localSigningPair.getPrivate(), signingBytes);
            fixed = SereinCoreNative.callRoomP256FixedSignature(der);
            current.readies.put(localDeviceId, fixed.clone());
            body = SereinCoreNative.callRoomReadyEncode(current.targetEpoch, current.commitment, fixed);
            for (Member m : current.roster) {
                if (localDeviceId.equals(m.deviceId)) continue;
                callbacks.sendRoomControl(callId, current.predecessorEpoch, m.deviceId, body);
            }
            maybeCommit();
        } finally {
            Arrays.fill(signingBytes, (byte) 0);
            if (der != null) Arrays.fill(der, (byte) 0);
            if (fixed != null) Arrays.fill(fixed, (byte) 0);
            if (body != null) Arrays.fill(body, (byte) 0);
        }
    }

    private void applyPendingReadies() throws Exception {
        Stage current = stage;
        if (current == null) return;
        current.readies.putAll(pendingReadies);
        pendingReadies.clear();
        java.util.Iterator<Map.Entry<UUID, EarlyReady>> it = pendingEarlyReadies.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<UUID, EarlyReady> e = it.next();
            EarlyReady early = e.getValue();
            it.remove();
            if (early.envelopeEpoch == current.predecessorEpoch
                    && early.targetEpoch == current.targetEpoch
                    && constantEquals(early.commitment, current.commitment)) {
                Arrays.fill(early.commitment, (byte) 0);
                current.readies.put(e.getKey(), early.signature);
            } else {
                early.wipe();
            }
        }
        maybeCommit();
    }

    private void maybeCommit() throws Exception {
        Stage current = stage;
        if (current == null || commitSent || current.readies.size() != current.roster.size()) return;
        if (!localDeviceId.equals(leaderDeviceId(current.joinedBefore))) return;
        commitSent = true;
        byte[] body = SereinCoreNative.callRoomCommitEncode(
                current.predecessorEpoch, current.predecessorCommitment, current.targetEpoch, current.commitment);
        try {
            for (Member m : current.roster) {
                if (localDeviceId.equals(m.deviceId)) continue;
                callbacks.sendRoomControl(callId, current.predecessorEpoch, m.deviceId, body);
            }
            commitStage();
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    private void commitStage() {
        Stage current = stage;
        if (current == null || runtime == null || current.readies.size() != current.roster.size()) return;
        byte[] proofBlock = new byte[1 + current.roster.size() * 80];
        proofBlock[0] = (byte) current.roster.size();
        int at = 1;
        for (Member m : current.roster) {
            byte[] dev = uuidBytes(m.deviceId);
            byte[] sig = current.readies.get(m.deviceId);
            System.arraycopy(dev, 0, proofBlock, at, 16); at += 16;
            System.arraycopy(sig, 0, proofBlock, at, 64); at += 64;
        }
        runtime.commit(current.targetEpoch, current.commitment, proofBlock);
        activeEpoch = current.targetEpoch;
        activeCommitment = current.commitment.clone();
        activeRoster = new ArrayList<>(current.roster);
        activeAudioProfile = current.audioProfile;
        activeVideoProfile = current.videoProfile;
        for (SereinCoreNative.RoomPacketReassembler r : reassemblers.values()) r.close();
        reassemblers.clear();
        nextObjectIds.clear();
        Snapshot snap = new Snapshot(activeEpoch, activeCommitment, activeRoster, activeAudioProfile, activeVideoProfile);
        clearStage();
        callbacks.onCommitted(snap);
    }

    private List<Member> resolveRoster(List<Member> members) throws Exception {
        List<Member> out = new ArrayList<>();
        for (Member m : members) {
            if (localDeviceId.equals(m.deviceId)) {
                out.add(new Member(localAccountId, localDeviceId, localPlatform, m.videoCapabilities, localSigningSec1, localSigningFp));
            } else {
                SereinCallControlConsumer.PinnedDevice pinned = callbacks.resolvePinned(m.userId, m.deviceId);
                if (pinned == null || !pinned.pinned || pinned.signingPublicSec1 == null || pinned.signingFingerprint == null)
                    throw new SecurityException("Room participant device is not locally pinned.");
                out.add(new Member(m.userId, m.deviceId, m.platform, m.videoCapabilities, pinned.signingPublicSec1, pinned.signingFingerprint));
            }
        }
        return out;
    }

    private void clearStage() {
        if (stage == null) return;
        for (SereinCallHandshakeCoordinator pair : stage.pairs.values()) pair.close();
        stage.pairs.clear();
        Arrays.fill(stage.predecessorCommitment, (byte) 0);
        Arrays.fill(stage.commitment, (byte) 0);
        for (byte[] env : pendingEnvelopes.values()) Arrays.fill(env, (byte) 0);
        pendingEnvelopes.clear();
        for (EarlyEnvelope early : pendingEarlyEnvelopes.values()) early.wipe();
        pendingEarlyEnvelopes.clear();
        for (byte[] sig : pendingReadies.values()) Arrays.fill(sig, (byte) 0);
        pendingReadies.clear();
        for (EarlyReady early : pendingEarlyReadies.values()) early.wipe();
        pendingEarlyReadies.clear();
        pendingPairs.clear();
        localReadySent = false;
        commitSent = false;
        stage = null;
    }

    private void requireOpen() { if (closed) throw new IllegalStateException("Room session is closed."); }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        clearStage();
        for (SereinCoreNative.RoomPacketReassembler r : reassemblers.values()) r.close();
        reassemblers.clear();
        nextObjectIds.clear();
        if (runtime != null) { runtime.close(); runtime = null; }
        if (activeCommitment != null) { Arrays.fill(activeCommitment, (byte) 0); activeCommitment = null; }
        Arrays.fill(localSigningSec1, (byte) 0);
        Arrays.fill(localSigningFp, (byte) 0);
        Arrays.fill(callIdBytes, (byte) 0);
        Arrays.fill(localDeviceBytes, (byte) 0);
        activeRoster = Collections.emptyList();
        activeEpoch = 0;
    }

    private static byte[] encodeRosterBlock(List<Member> roster) {
        byte[] block = new byte[1 + roster.size() * 64];
        block[0] = (byte) roster.size();
        int at = 1;
        for (Member m : roster) {
            System.arraycopy(uuidBytes(m.userId), 0, block, at, 16); at += 16;
            System.arraycopy(uuidBytes(m.deviceId), 0, block, at, 16); at += 16;
            System.arraycopy(m.signingFingerprint, 0, block, at, 32); at += 32;
        }
        return block;
    }

    private static byte[] encodePinsBlock(List<Member> roster) {
        byte[] block = new byte[1 + roster.size() * 81];
        block[0] = (byte) roster.size();
        int at = 1;
        for (Member m : roster) {
            System.arraycopy(uuidBytes(m.deviceId), 0, block, at, 16); at += 16;
            System.arraycopy(m.signingPublicSec1, 0, block, at, 65); at += 65;
        }
        return block;
    }

    private static byte[] encodeRouteBlock(List<Member> roster, int audioProfile, int videoProfile) {
        int count = 0;
        for (Member s : roster) { if (roster.size() > 1) count += videoProfile != 0 ? 2 : 1; }
        int size = 1 + count * (16 + 1 + 2 + 1 + (roster.size() - 1) * 16);
        byte[] block = new byte[size];
        block[0] = (byte) count;
        int at = 1;
        for (Member s : roster) {
            byte[] sender = uuidBytes(s.deviceId);
            int[] kinds = videoProfile != 0 ? new int[] { 1, 2 } : new int[] { 1 };
            for (int kind : kinds) {
                int profile = kind == 1 ? audioProfile : videoProfile;
                System.arraycopy(sender, 0, block, at, 16); at += 16;
                block[at++] = (byte) kind;
                block[at++] = (byte) (profile >> 8);
                block[at++] = (byte) profile;
                block[at++] = (byte) (roster.size() - 1);
                for (Member r : roster) {
                    if (s.deviceId.equals(r.deviceId)) continue;
                    System.arraycopy(uuidBytes(r.deviceId), 0, block, at, 16); at += 16;
                }
            }
        }
        return block;
    }

    private static byte[] uuidBytes(UUID value) {
        ByteBuffer b = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN);
        b.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
        return b.array();
    }
    private static UUID bytesToUuid(byte[] src, int offset) {
        ByteBuffer b = ByteBuffer.wrap(src, offset, 16).order(ByteOrder.BIG_ENDIAN);
        return new UUID(b.getLong(), b.getLong());
    }
    private static long readLong(byte[] src, int offset) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (src[offset + i] & 255L);
        return v;
    }
    private static byte[] sha256(byte[] input) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }
    private static boolean constantEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }
}
