package io.serein.chat;

import android.test.AndroidTestCase;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

/** Confirms the app packages the shared Rust core and exercises the JNI ratchet bridge. */
public final class SereinCoreLinkTest extends AndroidTestCase {
    public void testRustCoreLoadsAndMatchesApplicationVersion() {
        assertTrue("Rust JNI library must load in the packaged app", SereinCoreNative.isLoaded());
        assertEquals(BuildConfig.VERSION_NAME, SereinCoreNative.version());
    }

    public void testCallLifecycleJniRejectsPrematureMediaAndUninvitedAnswer() {
        byte[] call = new byte[16], local = new byte[16], invited = new byte[16], sibling = new byte[16];
        new SecureRandom().nextBytes(call); new SecureRandom().nextBytes(local);
        new SecureRandom().nextBytes(invited); new SecureRandom().nextBytes(sibling);
        try (SereinCoreNative.CallLifecycle lifecycle = SereinCoreNative.createCallLifecycle(call, local)) {
            assertEquals(0, lifecycle.phase());
            assertNull(lifecycle.connectedElapsedMs());
            lifecycle.inviteDelivered(invited);
            assertEquals(1, lifecycle.phase());
            try { lifecycle.answerWon(sibling); fail("An uninvited sibling device cannot win the answer."); }
            catch (SecurityException expected) { }
            lifecycle.answerWon(invited);
            assertEquals(2, lifecycle.phase());
            try { lifecycle.mediaReady(); fail("Media readiness cannot skip identity, epoch, and both confirmations."); }
            catch (IllegalStateException expected) { }
            lifecycle.peerIdentityVerified(); lifecycle.verifyMembershipEpoch(9, 9);
            lifecycle.confirmLayer1(); lifecycle.confirmLayer2(); lifecycle.mediaReady();
            assertEquals(3, lifecycle.phase());
            assertNotNull(lifecycle.connectedElapsedMs());
            lifecycle.beginReconnect();
            assertEquals(4, lifecycle.phase());
            assertNull(lifecycle.connectedElapsedMs());
            lifecycle.end(1);
            assertEquals(5, lifecycle.phase());
        } finally {
            Arrays.fill(call, (byte)0); Arrays.fill(local, (byte)0);
            Arrays.fill(invited, (byte)0); Arrays.fill(sibling, (byte)0);
        }
    }

    public void testCallHandshakeJniGatesMediaWithoutExportingSecrets() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] callId = new byte[16], nonce = new byte[32], initiatorId = new byte[16], responderId = new byte[16];
        random.nextBytes(callId); random.nextBytes(nonce); random.nextBytes(initiatorId); random.nextBytes(responderId);
        java.security.KeyPair initiatorSigning = SereinDeviceCrypto.generateKeyPair();
        java.security.KeyPair responderSigning = SereinDeviceCrypto.generateKeyPair();
        byte[] initiatorSigner = SereinDeviceCrypto.signingPublicSec1(initiatorSigning);
        byte[] responderSigner = SereinDeviceCrypto.signingPublicSec1(responderSigning);
        try (SereinCoreNative.CallEphemeralKeys initiator = SereinCoreNative.createCallEphemeralKeys();
             SereinCoreNative.CallEphemeralKeys responder = SereinCoreNative.createCallEphemeralKeys();
             SereinCoreNative.CallHandshakeTranscript transcript = SereinCoreNative.createCallHandshakeTranscript(
                 callId, 1, nonce, 1, initiatorId, initiator.layer1Public(), initiator.layer2Public(), initiatorSigner,
                 responderId, responder.layer1Public(), responder.layer2Public(), responderSigner)) {
            byte[] initiatorShares = SereinCoreNative.encodeCallPublicShares(initiator);
            byte[] responderShares = SereinCoreNative.encodeCallPublicShares(responder);
            assertEquals(1, SereinCoreNative.decodeCallSetupBody(1, initiatorShares).phase);
            assertEquals(1, SereinCoreNative.decodeCallSetupBody(1, responderShares).phase);
            Arrays.fill(initiatorShares, (byte) 0); Arrays.fill(responderShares, (byte) 0);
            byte[] canonical = transcript.canonicalBytes();
            byte[] initiatorSignature = SereinDeviceCrypto.signCallHandshakeTranscript(initiatorSigning.getPrivate(), canonical);
            byte[] responderSignature = SereinDeviceCrypto.signCallHandshakeTranscript(responderSigning.getPrivate(), canonical);
            byte[] initiatorSignatureBody = SereinCoreNative.encodeCallTranscriptSignature(canonical, initiatorSignature);
            byte[] responderSignatureBody = SereinCoreNative.encodeCallTranscriptSignature(canonical, responderSignature);
            SereinCoreNative.CallSetupBody initiatorSetupSignature = SereinCoreNative.decodeCallSetupBody(1, initiatorSignatureBody);
            SereinCoreNative.CallSetupBody responderSetupSignature = SereinCoreNative.decodeCallSetupBody(1, responderSignatureBody);
            assertEquals(2, initiatorSetupSignature.phase); assertEquals(2, responderSetupSignature.phase);
            byte[] transcriptHash = java.security.MessageDigest.getInstance("SHA-256").digest(canonical);
            assertTrue(Arrays.equals(transcriptHash, Arrays.copyOfRange(initiatorSetupSignature.payload, 0, 32)));
            assertTrue(Arrays.equals(responderSignature, Arrays.copyOfRange(responderSetupSignature.payload, 32, responderSetupSignature.payload.length)));
            Arrays.fill(transcriptHash, (byte) 0); Arrays.fill(initiatorSetupSignature.payload, (byte) 0); Arrays.fill(responderSetupSignature.payload, (byte) 0);
            Arrays.fill(initiatorSignatureBody, (byte) 0); Arrays.fill(responderSignatureBody, (byte) 0);
            try (SereinCoreNative.EstablishedCallHandshake first = initiator.establish(transcript, 0, initiatorId,
                        initiatorSigner, initiatorSignature, responderSigner, responderSignature);
                 SereinCoreNative.EstablishedCallHandshake second = responder.establish(transcript, 1, responderId,
                        initiatorSigner, initiatorSignature, responderSigner, responderSignature)) {
                byte[] firstTag = first.makeKeyConfirmation(), secondTag = second.makeKeyConfirmation();
                byte[] confirmationBody = SereinCoreNative.encodeCallKeyConfirmation(first);
                SereinCoreNative.CallSetupBody decodedConfirmation = SereinCoreNative.decodeCallSetupBody(2, confirmationBody);
                assertEquals(1, decodedConfirmation.phase); assertTrue(Arrays.equals(firstTag, decodedConfirmation.payload));
                Arrays.fill(decodedConfirmation.payload, (byte) 0); Arrays.fill(confirmationBody, (byte) 0);
                try {
                    try { first.createMediaSession(initiatorId, responderId, 0, 1); fail("Media must be gated before confirmation."); }
                    catch (IllegalStateException expected) { }
                    assertTrue(first.verifyPeerKeyConfirmation(secondTag));
                    assertTrue(second.verifyPeerKeyConfirmation(firstTag));
                    try (SereinCoreNative.CallMediaHandle tx = first.createMediaSession(initiatorId, responderId, 0, 1);
                         SereinCoreNative.CallMediaHandle rx = second.createMediaSession(initiatorId, responderId, 0, 1)) {
                        byte[] clear = new byte[320]; random.nextBytes(clear);
                        assertTrue(Arrays.equals(clear, rx.decryptEncodedFrame(tx.encryptEncodedFrame(clear))));
                        Arrays.fill(clear, (byte) 0);
                    }
                } finally { Arrays.fill(firstTag, (byte) 0); Arrays.fill(secondTag, (byte) 0); }
            } finally {
                Arrays.fill(canonical, (byte) 0); Arrays.fill(initiatorSignature, (byte) 0); Arrays.fill(responderSignature, (byte) 0);
            }
        } finally {
            Arrays.fill(callId, (byte) 0); Arrays.fill(nonce, (byte) 0); Arrays.fill(initiatorId, (byte) 0); Arrays.fill(responderId, (byte) 0);
            Arrays.fill(initiatorSigner, (byte) 0); Arrays.fill(responderSigner, (byte) 0);
        }
    }

    public void testCallHandshakeCoordinatorExchangesSignedControlsAndGatesEncryptedMedia() throws Exception {
        UUID call = UUID.randomUUID(), userA = UUID.randomUUID(), userB = UUID.randomUUID();
        UUID deviceA = UUID.randomUUID(), deviceB = UUID.randomUUID();
        byte[] relayNonce = new byte[32]; new SecureRandom().nextBytes(relayNonce);
        java.security.KeyPair signingA = SereinDeviceCrypto.generateKeyPair();
        java.security.KeyPair signingB = SereinDeviceCrypto.generateKeyPair();
        byte[] publicA = SereinDeviceCrypto.signingPublicSec1(signingA);
        byte[] publicB = SereinDeviceCrypto.signingPublicSec1(signingB);
        byte[] fingerprintA = java.security.MessageDigest.getInstance("SHA-256").digest(publicA);
        byte[] fingerprintB = java.security.MessageDigest.getInstance("SHA-256").digest(publicB);
        SereinCallControlConsumer consumerA = new SereinCallControlConsumer(deviceA,
                (user, device) -> user.equals(userB) && device.equals(deviceB)
                        ? new SereinCallControlConsumer.PinnedDevice(userB, deviceB, publicB, fingerprintB, true) : null);
        SereinCallControlConsumer consumerB = new SereinCallControlConsumer(deviceB,
                (user, device) -> user.equals(userA) && device.equals(deviceA)
                        ? new SereinCallControlConsumer.PinnedDevice(userA, deviceA, publicA, fingerprintA, true) : null);
        // Signature: (callId, localDevice, peerDevice, epoch, mediaMode, mediaProfile, initiator, ...)
        try (SereinCallHandshakeCoordinator a = new SereinCallHandshakeCoordinator(call, deviceA, deviceB,
                    1, 1, SereinCallAudioProfile.OPUS, true, relayNonce, publicA, signingA.getPrivate(), publicB);
             SereinCallHandshakeCoordinator b = new SereinCallHandshakeCoordinator(call, deviceB, deviceA,
                    1, 1, SereinCallAudioProfile.OPUS, false, relayNonce, publicB, signingB.getPrivate(), publicA)) {
            byte[] shareA = a.start(), shareB = b.start();
            SereinCallHandshakeCoordinator.Result signatureB = b.accept(consumerB.consume(callEvent(call, 1, userA, deviceA, shareA)));
            SereinCallHandshakeCoordinator.Result signatureA = a.accept(consumerA.consume(callEvent(call, 1, userB, deviceB, shareB)));
            SereinCallHandshakeCoordinator.Result confirmationB = b.accept(consumerB.consume(callEvent(call, 1, userA, deviceA, signatureA.outboundControl)));
            SereinCallHandshakeCoordinator.Result confirmationA = a.accept(consumerA.consume(callEvent(call, 1, userB, deviceB, signatureB.outboundControl)));
            assertFalse(confirmationA.mediaReady); assertFalse(confirmationB.mediaReady);
            SereinCallHandshakeCoordinator.Result readyB = b.accept(consumerB.consume(callEvent(call, 1, userA, deviceA, confirmationA.outboundControl)));
            SereinCallHandshakeCoordinator.Result readyA = a.accept(consumerA.consume(callEvent(call, 1, userB, deviceB, confirmationB.outboundControl)));
            assertTrue(readyA.mediaReady); assertTrue(readyB.mediaReady);
            byte[] clear = new byte[320]; new SecureRandom().nextBytes(clear);
            byte[] ciphertext = a.mediaSession(0, 1).encryptEncodedFrame(clear);
            assertTrue(Arrays.equals(clear, b.mediaSession(0, 1).decryptEncodedFrame(ciphertext)));
            try { b.mediaSession(0, 1).decryptEncodedFrame(ciphertext); fail("Call-media replay must be rejected."); }
            catch (IllegalArgumentException expected) { }
            Arrays.fill(clear, (byte) 0); Arrays.fill(ciphertext, (byte) 0);
            Arrays.fill(shareA, (byte) 0); Arrays.fill(shareB, (byte) 0);
            Arrays.fill(signatureA.outboundControl, (byte) 0); Arrays.fill(signatureB.outboundControl, (byte) 0);
            Arrays.fill(confirmationA.outboundControl, (byte) 0); Arrays.fill(confirmationB.outboundControl, (byte) 0);
        } finally {
            consumerA.close(); consumerB.close();
            Arrays.fill(relayNonce, (byte) 0); Arrays.fill(publicA, (byte) 0); Arrays.fill(publicB, (byte) 0);
            Arrays.fill(fingerprintA, (byte) 0); Arrays.fill(fingerprintB, (byte) 0);
        }
    }

    private static org.json.JSONObject callEvent(UUID call, long epoch, UUID senderUser, UUID senderDevice, byte[] wire) throws Exception {
        org.json.JSONObject event = new org.json.JSONObject();
        event.put("kind", "control"); event.put("call_id", call.toString()); event.put("membership_epoch", epoch);
        event.put("sender_user_id", senderUser.toString()); event.put("sender_device_id", senderDevice.toString());
        event.put("control_payload_b64", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(wire));
        return event;
    }

    public void testCallSetupBodyJniRoundTripsCanonicalSharesAndConfirmation() {
        byte[] shares = new byte[64]; Arrays.fill(shares, 0, 32, (byte) 0x31); Arrays.fill(shares, 32, 64, (byte) 0x72);
        byte[] encoded = SereinCoreNative.encodeCallSetupBody(1, 1, shares);
        assertEquals(66, encoded.length); assertEquals(1, encoded[0] & 255); assertEquals(1, encoded[1] & 255);
        SereinCoreNative.CallSetupBody decoded = SereinCoreNative.decodeCallSetupBody(1, encoded);
        assertEquals(1, decoded.phase); assertTrue(Arrays.equals(shares, decoded.payload));
        try { SereinCoreNative.encodeCallSetupBody(1, 2, shares); fail("A 64-byte share payload is not a transcript signature."); }
        catch (IllegalArgumentException expected) { }
        Arrays.fill(shares, (byte) 0); Arrays.fill(encoded, (byte) 0); Arrays.fill(decoded.payload, (byte) 0);
    }

    public void testSignedCallControlJniVerifiesPinContextAndReplay() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] call = new byte[16], sender = new byte[16], recipient = new byte[16], nonce = new byte[32], body = new byte[80];
        random.nextBytes(call); random.nextBytes(sender); random.nextBytes(recipient); random.nextBytes(nonce); random.nextBytes(body);
        java.security.KeyPair pair = SereinDeviceCrypto.generateKeyPair();
        byte[] publicKey = SereinDeviceCrypto.signingPublicSec1(pair);
        byte[] signingBytes = SereinCoreNative.callControlSigningBytes(1, call, 4, sender, recipient, nonce, body);
        byte[] signature = SereinDeviceCrypto.signCallHandshakeTranscript(pair.getPrivate(), signingBytes);
        byte[] wire = SereinCoreNative.encodeSignedCallControl(1, call, 4, sender, recipient, nonce, body, signature);
        byte[] fingerprint = java.security.MessageDigest.getInstance("SHA-256").digest(publicKey);
        try (SereinCoreNative.CallControlReplayGuard guard = SereinCoreNative.createCallControlReplayGuard(call, 4, recipient, sender)) {
            SereinCoreNative.CallControlEnvelope accepted = guard.verifyAndAccept(wire, publicKey, fingerprint);
            assertEquals(1, accepted.kind); assertEquals(4, accepted.membershipEpoch);
            assertTrue(Arrays.equals(call, accepted.callId)); assertTrue(Arrays.equals(sender, accepted.senderDeviceId));
            assertTrue(Arrays.equals(recipient, accepted.recipientDeviceId)); assertTrue(Arrays.equals(nonce, accepted.nonce));
            assertTrue(Arrays.equals(body, accepted.body));
            try { guard.verifyAndAccept(wire, publicKey, fingerprint); fail("A repeated control nonce must be rejected."); }
            catch (IllegalArgumentException expected) { }
        } finally {
            Arrays.fill(call,(byte)0);Arrays.fill(sender,(byte)0);Arrays.fill(recipient,(byte)0);Arrays.fill(nonce,(byte)0);
            Arrays.fill(body,(byte)0);Arrays.fill(publicKey,(byte)0);Arrays.fill(signingBytes,(byte)0);Arrays.fill(signature,(byte)0);
            Arrays.fill(wire,(byte)0);Arrays.fill(fingerprint,(byte)0);
        }
    }

    public void testRatchetJniRoundTripAndSnapshotRestore() {
        byte[] bootstrap = new byte[32], session = new byte[16];
        new SecureRandom().nextBytes(bootstrap);
        new SecureRandom().nextBytes(session);
        byte[] chains = SereinCoreNative.deriveChains(bootstrap, session, 0);
        byte[] initiatorToResponder = Arrays.copyOfRange(chains, 0, 32);
        byte[] responderToInitiator = Arrays.copyOfRange(chains, 32, 64);
        byte[] nonce = new byte[12]; new SecureRandom().nextBytes(nonce);
        byte[] aad = "sender=a;recipient=b".getBytes(StandardCharsets.UTF_8);
        byte[] clear = "JNI uses the shared Rust ratchet".getBytes(StandardCharsets.UTF_8);
        try (SereinCoreNative.RatchetHandle alice = SereinCoreNative.createRatchet(session, 0, initiatorToResponder, responderToInitiator);
             SereinCoreNative.RatchetHandle bob = SereinCoreNative.createRatchet(session, 1, responderToInitiator, initiatorToResponder)) {
            byte[] envelope = alice.encrypt(nonce, clear, aad);
            byte[] opened = bob.decrypt(Arrays.copyOfRange(envelope, 0, 22), nonce,
                    Arrays.copyOfRange(envelope, 22, envelope.length), aad);
            assertEquals(new String(clear, StandardCharsets.UTF_8), new String(opened, StandardCharsets.UTF_8));
            byte[] snapshot = bob.snapshot();
            try (SereinCoreNative.RatchetHandle restored = SereinCoreNative.restoreRatchet(snapshot)) {
                assertTrue(restored.snapshot().length > 0);
            } finally { Arrays.fill(snapshot, (byte) 0); }
        } finally {
            Arrays.fill(bootstrap, (byte) 0); Arrays.fill(chains, (byte) 0);
            Arrays.fill(initiatorToResponder, (byte) 0); Arrays.fill(responderToInitiator, (byte) 0);
        }
    }
}
