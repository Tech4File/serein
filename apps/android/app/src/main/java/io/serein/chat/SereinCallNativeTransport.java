package io.serein.chat;

import android.content.Context;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Thin Java/JNI owner for the shared Rust QUIC/MOQT call-session client. */
final class SereinCallNativeTransport implements AutoCloseable {
    private static volatile boolean initialized;
    private static final ExecutorService CONNECT_WORKER=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"serein-quic-call-connect");t.setDaemon(true);return t;});
    private long handle;

    static synchronized void initialize(Context context) {
        if (initialized) return;
        if (!SereinCoreNative.isLoaded() || nativeInit(context.getApplicationContext()) != 0)
            throw new IllegalStateException("Android platform TLS verifier could not initialize.");
        initialized = true;
    }

    static CompletableFuture<SereinCallNativeTransport> connect(Context context,SereinApi api,String deviceId) {
        initialize(context);
        return api.quicCallClientConfig(deviceId).thenApplyAsync(SereinCallNativeTransport::connect,CONNECT_WORKER);
    }

    static SereinCallNativeTransport connect(JSONObject config) {
        if (!initialized) throw new IllegalStateException("Native call TLS verifier has not been initialized.");
        byte[] wire = config.toString().getBytes(StandardCharsets.UTF_8);
        try {
            long value = nativeConnect(wire);
            if (value == 0) throw new IllegalStateException(nativeLastError());
            SereinCallNativeTransport transport = new SereinCallNativeTransport();
            transport.handle = value;
            return transport;
        } finally { java.util.Arrays.fill(wire, (byte) 0); }
    }

    synchronized void sendCallControl(byte[] signedWire) {
        requireOpen();
        if (signedWire == null || signedWire.length == 0 || signedWire.length > 45 * 1024
                || nativeSendControl(handle, signedWire) != 0)
            throw new IllegalStateException("Signed call control was rejected by the QUIC/MOQT session.");
    }

    synchronized void requestTrack(int operation,java.util.UUID callId,long epoch,java.util.UUID trackDeviceId,java.util.UUID peerDeviceId,int mediaKind,long alias) {
        requireOpen();
        if(callId==null||trackDeviceId==null||peerDeviceId==null||epoch<1||operation<1||operation>2||(mediaKind!=1&&mediaKind!=2)||alias<0
                ||nativeSendTrackRequest(handle,operation,uuidBytes(callId),epoch,uuidBytes(trackDeviceId),uuidBytes(peerDeviceId),mediaKind,alias)!=0)
            throw new IllegalStateException("Authenticated QUIC/MOQT call-track authorization was rejected.");
    }

    synchronized void requestRoomTrack(int operation,java.util.UUID callId,long epoch,java.util.UUID trackDeviceId,int mediaKind,int codecProfile,long alias) {
        requireOpen();
        if(callId==null||trackDeviceId==null||epoch<1||operation<1||operation>2||(mediaKind!=1&&mediaKind!=2)||(codecProfile!=1&&codecProfile!=2)||alias<0
                ||nativeSendRoomTrackRequest(handle,operation,uuidBytes(callId),epoch,uuidBytes(trackDeviceId),mediaKind,codecProfile,alias)!=0)
            throw new IllegalStateException("Authenticated QUIC/MOQT room-track authorization was rejected.");
    }

    synchronized void sendMediaObject(long alias,long epoch,long objectId,byte[] encryptedFragment) {
        requireOpen();
        if(alias<1||epoch<1||objectId<0||encryptedFragment==null||encryptedFragment.length==0||encryptedFragment.length>948
                ||nativeSendMediaObject(handle,alias,epoch,objectId,encryptedFragment)!=0)
            throw new IllegalStateException("Encrypted media fragment was rejected by the authenticated QUIC/MOQT session.");
    }

    synchronized void clearCallTracks(java.util.UUID callId) {
        if(handle==0||callId==null)return;
        if(nativeClearCallTracks(handle,uuidBytes(callId))!=0)throw new IllegalStateException("Call media routes could not be cleared.");
    }

    private static byte[] uuidBytes(java.util.UUID value){java.nio.ByteBuffer bytes=java.nio.ByteBuffer.allocate(16);bytes.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());return bytes.array();}

    synchronized JSONObject poll(int timeoutMs) {
        requireOpen();
        if (timeoutMs < 0 || timeoutMs > 500) throw new IllegalArgumentException("Poll timeout is outside the bounded range.");
        String value = nativePoll(handle, timeoutMs);
        if (value == null) throw new IllegalStateException("Authenticated QUIC/MOQT event polling failed.");
        try { return new JSONObject(value); }
        catch (Exception error) { throw new IllegalStateException("Native call event payload is malformed.", error); }
    }

    private void requireOpen() { if (handle == 0) throw new IllegalStateException("Native call transport is closed."); }
    @Override public synchronized void close() { if (handle != 0) { nativeClose(handle); handle = 0; } }

    private static native int nativeInit(Context context);
    private static native long nativeConnect(byte[] configJson);
    private static native String nativeLastError();
    private static native int nativeSendControl(long handle, byte[] signedWire);
    private static native int nativeSendTrackRequest(long handle,int operation,byte[] callId,long epoch,byte[] trackDeviceId,byte[] peerDeviceId,int mediaKind,long alias);
    private static native int nativeSendRoomTrackRequest(long handle,int operation,byte[] callId,long epoch,byte[] trackDeviceId,int mediaKind,int codecProfile,long alias);
    private static native int nativeClearCallTracks(long handle,byte[] callId);
    private static native int nativeSendMediaObject(long handle,long alias,long groupId,long objectId,byte[] payload);
    private static native String nativePoll(long handle, long timeoutMs);
    private static native void nativeClose(long handle);
}
