package io.serein.chat;

import android.content.Context;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaCodec;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.media.MediaRecorder;
import android.media.audiofx.AcousticEchoCanceler;
import android.media.audiofx.NoiseSuppressor;
import android.os.SystemClock;
import android.util.Base64;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Foreground Android mono/48 kHz Opus media adapter. Rust owns the confirmed
 * two-layer frame cipher, fragment format and QUIC/MOQT transport. This class
 * only adapts AudioRecord/MediaCodec/AudioTrack and never owns raw media keys.
 */
final class SereinAndroidCallMediaSession implements AutoCloseable {
    interface Listener {
        void onStatus(String message);
        void onFailure(String message);
        default void onBidirectionalMediaReady() { }
    }

    private static final String OPUS_MIME = "audio/opus";
    private static final int SAMPLE_RATE = 48_000;
    private static final int CHANNEL_COUNT = 1;
    private static final int SAMPLES_PER_PACKET = 960; // 20 ms at 48 kHz
    private static final int PCM_PACKET_BYTES = SAMPLES_PER_PACKET * 2;
    private static final int MAX_OPUS_PACKET_BYTES = 1275;
    private static final int PUBLISH_ALIAS = 1;
    private static final int INCOMING_OBJECT_CAPACITY = 32;
    private static final int MAX_MEDIA_OBJECT_BYTES = 946;
    private static final long MAX_MOQT_VARINT = (1L << 62) - 1;
    private static final long TRACK_SETUP_TIMEOUT_MS = 8_000;
    private static final long TRACK_RETRY_INTERVAL_MS = 200;
    private static final int MAX_INCOMING_PER_CAPTURE = 4;

    private final SereinCallNativeTransport transport;
    private final SereinCoreNative.CallMediaHandle outbound;
    private final SereinCoreNative.CallMediaHandle inbound;
    private final UUID callId;
    private final UUID localDeviceId;
    private final UUID peerDeviceId;
    private final long membershipEpoch;
    private final Listener listener;
    private final Context appContext;
    private final int audioProfile;
    private final int sampleRate;
    private final int pcmFrameBytes;
    private final ArrayBlockingQueue<SereinCoreNative.CallMediaObject> incoming =
            new ArrayBlockingQueue<>(INCOMING_OBJECT_CAPACITY);
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicBoolean readyReported = new AtomicBoolean();
    private final AtomicBoolean publishRetryScheduled = new AtomicBoolean();
    private final AtomicBoolean subscribeRetryScheduled = new AtomicBoolean();
    private final ScheduledExecutorService trackScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "serein-call-track-setup");
        thread.setDaemon(true);
        return thread;
    });
    private volatile long trackDeadline;
    private volatile boolean outboundMediaObserved;
    private volatile boolean inboundPlaybackObserved;
    private volatile boolean publishAccepted;
    private volatile boolean subscriptionAccepted;
    private volatile long remoteTrackAlias;
    private volatile long nextObjectId = 1;
    private volatile boolean muted;
    private volatile boolean speakerphoneEnabled;
    private volatile AudioRecord recorder;
    private volatile Thread mediaThread;
    private AcousticEchoCanceler echoCanceler;
    private NoiseSuppressor noiseSuppressor;

    private int savedAudioMode = AudioManager.MODE_NORMAL;
    private boolean savedSpeakerState;
    private boolean audioRouteChanged;

    SereinAndroidCallMediaSession(SereinCallNativeTransport transport,
            SereinCoreNative.CallMediaHandle outbound, SereinCoreNative.CallMediaHandle inbound,
            UUID callId, UUID localDeviceId, UUID peerDeviceId, long membershipEpoch,
            Context context, int audioProfile, Listener listener) {
        this(transport, outbound, inbound, callId, localDeviceId, peerDeviceId, membershipEpoch,
                context, audioProfile, 1L, listener);
    }

    SereinAndroidCallMediaSession(SereinCallNativeTransport transport,
            SereinCoreNative.CallMediaHandle outbound, SereinCoreNative.CallMediaHandle inbound,
            UUID callId, UUID localDeviceId, UUID peerDeviceId, long membershipEpoch,
            Context context, int audioProfile, long initialObjectId, Listener listener) {
        if (audioProfile != SereinCallAudioProfile.OPUS && audioProfile != SereinCallAudioProfile.PCM16)
            throw new IllegalArgumentException("The negotiated call audio profile is unsupported.");
        if (transport == null || outbound == null || inbound == null || callId == null
                || localDeviceId == null || peerDeviceId == null || localDeviceId.equals(peerDeviceId)
                || membershipEpoch < 1 || membershipEpoch > MAX_MOQT_VARINT || context == null || listener == null) {
            throw new IllegalArgumentException("Authenticated call media context is invalid.");
        }
        this.transport = transport;
        this.outbound = outbound;
        this.inbound = inbound;
        this.callId = callId;
        this.localDeviceId = localDeviceId;
        this.peerDeviceId = peerDeviceId;
        this.membershipEpoch = membershipEpoch;
        this.listener = listener;
        this.appContext = context.getApplicationContext();
        this.audioProfile = audioProfile;
        this.nextObjectId = Math.max(1L, initialObjectId);
        this.sampleRate = audioProfile == SereinCallAudioProfile.PCM16
                ? SereinCallAudioProfile.PCM16_SAMPLE_RATE : SAMPLE_RATE;
        this.pcmFrameBytes = audioProfile == SereinCallAudioProfile.PCM16
                ? SereinCallAudioProfile.PCM16_FRAME_BYTES : PCM_PACKET_BYTES;
    }

    long nextObjectId() { return nextObjectId; }

    int audioProfile() { return audioProfile; }

    private String profileLabel() { return SereinCallAudioProfile.describe(audioProfile); }

    /** Called only after an explicit user action and runtime microphone grant. */
    synchronized void start() {
        requireOpen();
        if (appContext.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED)
            throw new SecurityException("Microphone permission must be granted by the user before starting a call.");
        if (started.get()) return;
        started.set(true);
        trackDeadline = SystemClock.elapsedRealtime() + TRACK_SETUP_TIMEOUT_MS;
        try {
            trackScheduler.schedule(() -> {
                if (!closed.get() && started.get() && (!publishAccepted || !subscriptionAccepted))
                    fail("The hub did not authorize both audio tracks before the setup deadline. Try the call again.");
            }, TRACK_SETUP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            transport.requestTrack(1, callId, membershipEpoch, localDeviceId, peerDeviceId, 1, PUBLISH_ALIAS);
            transport.requestTrack(2, callId, membershipEpoch, peerDeviceId, localDeviceId, 1, 0);
            listener.onStatus("Requesting authenticated " + profileLabel() + " media tracks; audio is not connected yet.");
        } catch (RuntimeException failure) {
            started.set(false);
            throw failure;
        }
    }

    /** Returns true only for a response consumed by this single active call. */
    boolean handleTrackEvent(JSONObject event) {
        if (closed.get() || !started.get() || event == null || event.optInt("media_kind", 0) != 1
                || event.optLong("membership_epoch", -1) != membershipEpoch) return false;
        String kind = event.optString("kind", "");
        if ("request_error".equals(kind)) {
            int operation = event.optInt("operation", 0);
            if (operation != 1 && operation != 2) return false;
            // Membership/epoch authorization may race the peer's join event.
            // Retry only the hub's generic authorization refusal, for a bounded
            // window; it never permits media without the normal server checks.
            if (event.optLong("error_code", -1) == 1
                    && SystemClock.elapsedRealtime() + TRACK_RETRY_INTERVAL_MS < trackDeadline) {
                scheduleTrackRetry(operation);
                listener.onStatus("Waiting for authenticated " + profileLabel() + " track authorization; not connected.");
            } else {
                fail("The hub rejected the authenticated " + profileLabel() + " track request. Try the call again.");
            }
            return true;
        }
        if ("publish_ok".equals(kind)) {
            if (event.optLong("track_alias", 0) != PUBLISH_ALIAS || publishAccepted) return false;
            publishAccepted = true;
        } else if ("subscribe_ok".equals(kind)) {
            long alias = event.optLong("track_alias", 0);
            if (alias < 1 || alias > MAX_MOQT_VARINT || subscriptionAccepted) return false;
            remoteTrackAlias = alias;
            subscriptionAccepted = true;
        } else return false;
        if (publishAccepted && subscriptionAccepted) startMediaThread();
        return true;
    }

    private void scheduleTrackRetry(int operation) {
        AtomicBoolean scheduled = operation == 1 ? publishRetryScheduled : subscribeRetryScheduled;
        if (!scheduled.compareAndSet(false, true)) return;
        try {
            trackScheduler.schedule(() -> {
                scheduled.set(false);
                retryTrack(operation);
            }, TRACK_RETRY_INTERVAL_MS, TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.RejectedExecutionException stopped) {
            scheduled.set(false);
            if (!closed.get()) fail("The audio track retry could not be scheduled.");
        }
    }

    private void retryTrack(int operation) {
        if (closed.get() || !started.get() || SystemClock.elapsedRealtime() >= trackDeadline
                || (operation == 1 && publishAccepted) || (operation == 2 && subscriptionAccepted)) return;
        try {
            if (operation == 1)
                transport.requestTrack(1, callId, membershipEpoch, localDeviceId, peerDeviceId, 1, PUBLISH_ALIAS);
            else
                transport.requestTrack(2, callId, membershipEpoch, peerDeviceId, localDeviceId, 1, 0);
        } catch (RuntimeException failure) {
            if (!closed.get()) fail("The authenticated audio track could not be retried: " + message(failure));
        }
    }

    /** Validate epoch and alias before bounded queueing; media may be shed, controls may not. */
    boolean receiveObject(JSONObject event) {
        if (closed.get() || !started.get() || event == null || !subscriptionAccepted) return false;
        if (event.optInt("media_kind", 0) != 1 || event.optLong("track_alias", 0) != remoteTrackAlias
                || event.optLong("group_id", -1) != membershipEpoch) return false;
        long objectId = event.optLong("object_id", -1);
        if (objectId < 0 || objectId > MAX_MOQT_VARINT) return false;
        String encoded = event.optString("payload_b64", "");
        if (encoded.isEmpty() || encoded.length() > 1262 || !isBase64Url(encoded)) return false;
        byte[] payload;
        try { payload = Base64.decode(encoded, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING); }
        catch (IllegalArgumentException malformed) { return false; }
        String canonical = Base64.encodeToString(payload, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        if (payload.length < 90 || payload.length > MAX_MEDIA_OBJECT_BYTES || !canonical.equals(encoded)) {
            Arrays.fill(payload, (byte) 0);
            return false;
        }
        byte[] fragment;
        try { fragment = SereinCoreNative.extractCallMediaObject(payload, callId, membershipEpoch, peerDeviceId); }
        catch (RuntimeException invalidTrack) { return false; }
        finally { Arrays.fill(payload, (byte) 0); }
        payload = fragment;
        SereinCoreNative.CallMediaObject packet = new SereinCoreNative.CallMediaObject(objectId, payload);
        if (!incoming.offer(packet)) {
            SereinCoreNative.CallMediaObject stale = incoming.poll();
            if (stale != null) Arrays.fill(stale.payload, (byte) 0);
            if (!incoming.offer(packet)) {
                Arrays.fill(payload, (byte) 0);
                return false;
            }
        }
        return true;
    }

    synchronized void setMuted(boolean value) {
        requireOpen();
        muted = value;
    }

    synchronized void setSpeakerphoneEnabled(boolean value) {
        requireOpen();
        if (!started.get() || !audioRouteChanged) throw new IllegalStateException("Audio routing is available only after call media starts.");
        AudioManager manager = (AudioManager) appContext.getSystemService(Context.AUDIO_SERVICE);
        if (manager == null) throw new IllegalStateException("Android audio routing is unavailable.");
        manager.setSpeakerphoneOn(value);
        speakerphoneEnabled = value;
    }

    boolean isMuted() { return muted; }
    boolean isSpeakerphoneEnabled() { return speakerphoneEnabled; }

    private void startMediaThread() {
        if (closed.get() || !started.get() || !publishAccepted || !subscriptionAccepted || mediaThread != null) return;
        Thread thread = new Thread(this::runMedia, "serein-call-" + (audioProfile == SereinCallAudioProfile.PCM16 ? "pcm" : "opus") + "-media");
        thread.setDaemon(true);
        mediaThread = thread;
        thread.start();
    }

    private void runMedia() {
        if (audioProfile == SereinCallAudioProfile.PCM16) { runPcmMedia(); return; }
        MediaCodec encoder = null;
        MediaCodec decoder = null;
        AudioTrack speaker = null;
        SereinCoreNative.CallPacketReassembler reassembler = null;
        byte[] pcm = new byte[pcmFrameBytes];
        long txPresentationUs = 0;
        try {
            MediaFormat encoderFormat = MediaFormat.createAudioFormat(OPUS_MIME, SAMPLE_RATE, CHANNEL_COUNT);
            encoderFormat.setInteger(MediaFormat.KEY_BIT_RATE, 32_000);
            encoderFormat.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, PCM_PACKET_BYTES * 4);
            String encoderName = new MediaCodecList(MediaCodecList.REGULAR_CODECS).findEncoderForFormat(encoderFormat);
            String decoderName = new MediaCodecList(MediaCodecList.REGULAR_CODECS).findDecoderForFormat(
                    MediaFormat.createAudioFormat(OPUS_MIME, SAMPLE_RATE, CHANNEL_COUNT));
            if (encoderName == null || decoderName == null)
                throw new IllegalStateException("This Android device does not expose interoperable 48 kHz mono Opus encode and decode.");
            encoder = MediaCodec.createByCodecName(encoderName);
            encoder.configure(encoderFormat, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            encoder.start();
            MediaFormat decoderFormat = MediaFormat.createAudioFormat(OPUS_MIME, SAMPLE_RATE, CHANNEL_COUNT);
            decoderFormat.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 8192);
            decoder = MediaCodec.createByCodecName(decoderName);
            decoder.configure(decoderFormat, null, null, 0);
            decoder.start();
            reassembler = new SereinCoreNative.CallPacketReassembler();
            speaker = createSpeaker();
            AudioRecord input = createMicrophone(SAMPLE_RATE, PCM_PACKET_BYTES);
            recorder = input;
            if (input.getState() != AudioRecord.STATE_INITIALIZED)
                throw new IllegalStateException("Android microphone could not initialize for this call.");
            enterCommunicationAudioMode();
            attachVoiceEffects(input.getAudioSessionId());
            input.startRecording();
            listener.onStatus("Opus tracks are authorized. Microphone capture is active; waiting for bidirectional encrypted audio. NOT CONNECTED.");
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            while (!closed.get()) {
                int filled = 0;
                while (filled < pcm.length && !closed.get()) {
                    int read = input.read(pcm, filled, pcm.length - filled, AudioRecord.READ_BLOCKING);
                    if (read < 0) throw new IllegalStateException("Android microphone capture stopped unexpectedly.");
                    filled += read;
                }
                if (closed.get()) break;
                if (filled != PCM_PACKET_BYTES) throw new IllegalStateException("Microphone returned a malformed Opus input frame.");
                if (muted) Arrays.fill(pcm, (byte) 0);
                int inputIndex = encoder.dequeueInputBuffer(10_000);
                if (inputIndex >= 0) {
                    ByteBuffer buffer = encoder.getInputBuffer(inputIndex);
                    if (buffer == null || buffer.capacity() < PCM_PACKET_BYTES)
                        throw new IllegalStateException("Opus encoder input buffer is too small.");
                    buffer.clear(); buffer.put(pcm, 0, PCM_PACKET_BYTES);
                    encoder.queueInputBuffer(inputIndex, 0, PCM_PACKET_BYTES, txPresentationUs, 0);
                    txPresentationUs += 20_000;
                }
                Arrays.fill(pcm, (byte) 0);
                drainEncoder(encoder, info);
                drainDecoder(decoder, info, speaker);
                processIncoming(decoder, reassembler, info, speaker);
            }
        } catch (Exception failure) {
            if (!closed.get()) fail(message(failure));
        } finally {
            Arrays.fill(pcm, (byte) 0);
            SereinCoreNative.CallPacketReassembler packets = reassembler;
            if (packets != null) packets.close();
            if (recorder != null) {
                try { if (recorder.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) recorder.stop(); } catch (RuntimeException ignored) {}
                try { recorder.release(); } catch (RuntimeException ignored) {}
                recorder = null;
            }
            if (speaker != null) {
                try { speaker.pause(); speaker.flush(); speaker.stop(); } catch (RuntimeException ignored) {}
                try { speaker.release(); } catch (RuntimeException ignored) {}
            }
            stopCodec(encoder);
            stopCodec(decoder);
            releaseVoiceEffects();
            restoreAudioMode();
        }
    }

    /**
     * Profile 2 path: no codec at all. Microphone PCM16 at 16 kHz is framed into
     * 320-sample (640-byte, 20 ms) frames, encrypted per frame by the shared core,
     * packetized into MOQT objects, and the reverse on playback. This is what
     * makes an Android <-> iOS call possible, because Apple cannot encode Opus.
     */
    /**
     * Capture is created only after the caller has verified OS microphone
     * permission; both the explicit check and the SecurityException handled here
     * fail closed instead of recording without consent.
     */
    private AudioRecord createMicrophone(int rate, int frameBytes) {
        if (appContext.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED)
            throw new IllegalStateException("Microphone permission is not granted on this device.");
        int minimum = AudioRecord.getMinBufferSize(rate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
        if (minimum <= 0) throw new IllegalStateException("Android audio input format is unavailable.");
        try {
            return new AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, rate,
                    AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT,
                    Math.max(minimum * 2, frameBytes * 4));
        } catch (SecurityException denied) {
            throw new IllegalStateException("Android denied microphone access for this call.", denied);
        }
    }

    private void runPcmMedia() {
        AudioTrack speaker = null;
        SereinCoreNative.CallPacketReassembler reassembler = null;
        byte[] pcm = new byte[pcmFrameBytes];
        try {
            reassembler = new SereinCoreNative.CallPacketReassembler();
            speaker = createSpeaker(sampleRate, pcmFrameBytes);
            AudioRecord input = createMicrophone(sampleRate, pcmFrameBytes);
            recorder = input;
            if (input.getState() != AudioRecord.STATE_INITIALIZED)
                throw new IllegalStateException("Android microphone could not initialize for this call.");
            enterCommunicationAudioMode();
            attachVoiceEffects(input.getAudioSessionId());
            input.startRecording();
            listener.onStatus("Authenticated " + profileLabel() + " tracks are authorized. Microphone capture is active; waiting for bidirectional encrypted audio. NOT CONNECTED.");
            while (!closed.get()) {
                int filled = 0;
                while (filled < pcm.length && !closed.get()) {
                    int read = input.read(pcm, filled, pcm.length - filled, AudioRecord.READ_BLOCKING);
                    if (read < 0) throw new IllegalStateException("Android microphone capture stopped unexpectedly.");
                    filled += read;
                }
                if (closed.get()) break;
                if (filled != pcmFrameBytes) throw new IllegalStateException("Microphone returned a malformed PCM16 frame.");
                if (muted) Arrays.fill(pcm, (byte) 0);
                sendEncodedFrame(pcm, pcmFrameBytes);
                Arrays.fill(pcm, (byte) 0);
                processIncoming(null, reassembler, null, speaker);
            }
        } catch (Exception failure) {
            if (!closed.get()) fail(message(failure));
        } finally {
            Arrays.fill(pcm, (byte) 0);
            SereinCoreNative.CallPacketReassembler packets = reassembler;
            if (packets != null) packets.close();
            if (recorder != null) {
                try { if (recorder.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) recorder.stop(); } catch (RuntimeException ignored) {}
                try { recorder.release(); } catch (RuntimeException ignored) {}
                recorder = null;
            }
            if (speaker != null) {
                try { speaker.pause(); speaker.flush(); speaker.stop(); } catch (RuntimeException ignored) {}
                try { speaker.release(); } catch (RuntimeException ignored) {}
            }
            releaseVoiceEffects();
            restoreAudioMode();
        }
    }

    private void drainEncoder(MediaCodec encoder, MediaCodec.BufferInfo info) throws Exception {
        while (!closed.get()) {
            int index = encoder.dequeueOutputBuffer(info, 0);
            if (index == MediaCodec.INFO_TRY_AGAIN_LATER) return;
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                validateOpusFormat(encoder.getOutputFormat());
                continue;
            }
            if (index == MediaCodec.INFO_OUTPUT_BUFFERS_CHANGED) continue;
            if (index < 0) return;
            ByteBuffer output = encoder.getOutputBuffer(index);
            try {
                if (info.size > MAX_OPUS_PACKET_BYTES) throw new IllegalStateException("Android Opus encoder produced an oversized packet.");
                if (output != null && info.size > 0 && (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                    output.position(info.offset); output.limit(info.offset + info.size);
                    byte[] encoded = new byte[info.size]; output.get(encoded);
                    sendEncodedFrame(encoded, MAX_OPUS_PACKET_BYTES);
                    Arrays.fill(encoded, (byte) 0);
                }
            } finally { encoder.releaseOutputBuffer(index, false); }
        }
    }

    private void sendEncodedFrame(byte[] opus, int maxBytes) throws Exception {
        if (opus == null || opus.length < 1 || opus.length > maxBytes)
            throw new IllegalStateException("Android " + profileLabel() + " encoder returned an invalid frame size.");
        byte[] encrypted = outbound.encryptEncodedFrame(opus);
        try {
            long firstObject = nextObjectId;
            SereinCoreNative.CallMediaObject[] packets = SereinCoreNative.frameCallMediaObjects(encrypted, firstObject, callId, membershipEpoch, localDeviceId);
            long next = firstObject;
            for (SereinCoreNative.CallMediaObject packet : packets) {
                if (closed.get()) { Arrays.fill(packet.payload, (byte) 0); continue; }
                if (packet.objectId != next || packet.objectId > MAX_MOQT_VARINT)
                    throw new IllegalStateException("Rust packetizer returned a nonsequential MOQT object ID.");
                transport.sendMediaObject(PUBLISH_ALIAS, membershipEpoch, packet.objectId, packet.payload);
                Arrays.fill(packet.payload, (byte) 0);
                next++;
            }
            if (next > MAX_MOQT_VARINT) throw new IllegalStateException("MOQT object ID space is exhausted.");
            nextObjectId = next;
            if (packets.length > 0) {
                outboundMediaObserved = true;
                maybeReportReady();
            }
        } finally { Arrays.fill(encrypted, (byte) 0); }
    }

    private void processIncoming(MediaCodec decoder, SereinCoreNative.CallPacketReassembler reassembler,
            MediaCodec.BufferInfo info, AudioTrack speaker) throws Exception {
        SereinCoreNative.CallMediaObject packet;
        int processed = 0;
        // An incoming burst must not indefinitely starve microphone capture.
        while (!closed.get() && processed++ < MAX_INCOMING_PER_CAPTURE && (packet = incoming.poll()) != null) {
            try {
                byte[] complete = reassembler.push(packet);
                if (complete == null) continue;
                byte[] opus = null;
                try {
                    opus = inbound.decryptEncodedFrame(complete);
                    if (decoder == null) {
                        if (opus.length < 2 || opus.length % 2 != 0
                                || opus.length > SereinCallAudioProfile.PCM16_FRAME_BYTES * 4)
                            throw new IllegalStateException("Authenticated audio frame is not a bounded PCM16 frame.");
                        int played = speaker.write(opus, 0, opus.length, AudioTrack.WRITE_NON_BLOCKING);
                        if (played < 0) throw new IllegalStateException("Android speaker playback failed.");
                        if (played > 0) { inboundPlaybackObserved = true; maybeReportReady(); }
                        continue;
                    }
                    if (opus.length < 1 || opus.length > MAX_OPUS_PACKET_BYTES)
                        throw new IllegalStateException("Authenticated audio frame is not a bounded Opus packet.");
                    int index = decoder.dequeueInputBuffer(0);
                    if (index < 0) continue; // realtime media is shed rather than queued without bound
                    ByteBuffer buffer = decoder.getInputBuffer(index);
                    if (buffer == null || buffer.capacity() < opus.length) throw new IllegalStateException("Opus decoder input buffer is too small.");
                    buffer.clear(); buffer.put(opus);
                    decoder.queueInputBuffer(index, 0, opus.length, SystemClock.elapsedRealtimeNanos() / 1000, 0);
                    drainDecoder(decoder, info, speaker);
                } finally {
                    Arrays.fill(complete, (byte) 0);
                    if (opus != null) Arrays.fill(opus, (byte) 0);
                }
            } finally { Arrays.fill(packet.payload, (byte) 0); }
        }
    }

    private static void validateOpusFormat(MediaFormat format) {
        if (!OPUS_MIME.equals(format.getString(MediaFormat.KEY_MIME))
                || format.getInteger(MediaFormat.KEY_SAMPLE_RATE) != SAMPLE_RATE
                || format.getInteger(MediaFormat.KEY_CHANNEL_COUNT) != CHANNEL_COUNT)
            throw new IllegalStateException("Android Opus codec changed the negotiated 48 kHz mono profile.");
    }

    private static void validatePcmFormat(MediaFormat format) {
        int pcmEncoding = format.containsKey(MediaFormat.KEY_PCM_ENCODING)
                ? format.getInteger(MediaFormat.KEY_PCM_ENCODING) : AudioFormat.ENCODING_PCM_16BIT;
        if (format.getInteger(MediaFormat.KEY_SAMPLE_RATE) != SAMPLE_RATE
                || format.getInteger(MediaFormat.KEY_CHANNEL_COUNT) != CHANNEL_COUNT
                || pcmEncoding != AudioFormat.ENCODING_PCM_16BIT)
            throw new IllegalStateException("Android Opus decoder changed the negotiated PCM playback format.");
    }

    private void drainDecoder(MediaCodec decoder, MediaCodec.BufferInfo info, AudioTrack speaker) throws Exception {
        while (true) {
            int index = decoder.dequeueOutputBuffer(info, 0);
            if (index == MediaCodec.INFO_TRY_AGAIN_LATER) return;
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                validatePcmFormat(decoder.getOutputFormat());
                continue;
            }
            if (index == MediaCodec.INFO_OUTPUT_BUFFERS_CHANGED) continue;
            if (index < 0) return;
            ByteBuffer output = decoder.getOutputBuffer(index);
            try {
                if (output != null && info.size > 0) {
                    output.position(info.offset); output.limit(info.offset + info.size);
                    byte[] pcm = new byte[info.size]; output.get(pcm);
                    try {
                        int played = speaker.write(pcm, 0, pcm.length, AudioTrack.WRITE_NON_BLOCKING);
                        if (played < 0) throw new IllegalStateException("Android speaker playback failed.");
                        if (played > 0) {
                            inboundPlaybackObserved = true;
                            maybeReportReady();
                        }
                    } finally { Arrays.fill(pcm, (byte) 0); }
                }
            } finally { decoder.releaseOutputBuffer(index, false); }
        }
    }

    private void maybeReportReady() {
        if (!closed.get() && outboundMediaObserved && inboundPlaybackObserved
                && readyReported.compareAndSet(false, true)) {
            listener.onBidirectionalMediaReady();
        }
    }

    private static AudioTrack createSpeaker() { return createSpeaker(SAMPLE_RATE, PCM_PACKET_BYTES); }

    private static AudioTrack createSpeaker(int rate, int frameBytes) {
        int minimum = AudioTrack.getMinBufferSize(rate, AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT);
        if (minimum <= 0) throw new IllegalStateException("Android audio output format is unavailable.");
        AudioAttributes attributes = new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build();
        AudioFormat format = new AudioFormat.Builder().setSampleRate(rate)
                .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).setEncoding(AudioFormat.ENCODING_PCM_16BIT).build();
        AudioTrack track = new AudioTrack.Builder().setAudioAttributes(attributes).setAudioFormat(format)
                .setBufferSizeInBytes(Math.max(minimum * 2, frameBytes * 4))
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY).build();
        if (track.getState() != AudioTrack.STATE_INITIALIZED) {
            track.release();
            throw new IllegalStateException("Android audio output could not initialize.");
        }
        track.play();
        return track;
    }

    private void attachVoiceEffects(int sessionId) {
        if (sessionId <= 0) return;
        try {
            if (AcousticEchoCanceler.isAvailable()) {
                echoCanceler = AcousticEchoCanceler.create(sessionId);
                if (echoCanceler != null) echoCanceler.setEnabled(true);
            }
        } catch (RuntimeException ignored) { echoCanceler = null; }
        try {
            if (NoiseSuppressor.isAvailable()) {
                noiseSuppressor = NoiseSuppressor.create(sessionId);
                if (noiseSuppressor != null) noiseSuppressor.setEnabled(true);
            }
        } catch (RuntimeException ignored) { noiseSuppressor = null; }
    }

    private void releaseVoiceEffects() {
        if (echoCanceler != null) {
            try { echoCanceler.release(); } catch (RuntimeException ignored) {}
            echoCanceler = null;
        }
        if (noiseSuppressor != null) {
            try { noiseSuppressor.release(); } catch (RuntimeException ignored) {}
            noiseSuppressor = null;
        }
    }

    private static boolean isBase64Url(String value) {
        for (int i = 0, n = value.length(); i < n; i++) {
            char c = value.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
        }
        return true;
    }

    private void enterCommunicationAudioMode() {
        AudioManager manager = (AudioManager) appContext.getSystemService(Context.AUDIO_SERVICE);
        if (manager == null) return;
        savedAudioMode = manager.getMode();
        savedSpeakerState = manager.isSpeakerphoneOn();
        manager.setMode(AudioManager.MODE_IN_COMMUNICATION);
        manager.setSpeakerphoneOn(false);
        audioRouteChanged = true;
    }

    private void restoreAudioMode() {
        if (!audioRouteChanged) return;
        AudioManager manager = (AudioManager) appContext.getSystemService(Context.AUDIO_SERVICE);
        if (manager != null) {
            manager.setSpeakerphoneOn(savedSpeakerState);
            manager.setMode(savedAudioMode);
        }
        audioRouteChanged = false;
        speakerphoneEnabled = false;
    }

    private static void stopCodec(MediaCodec codec) {
        if (codec == null) return;
        try { codec.stop(); } catch (RuntimeException ignored) {}
        try { codec.release(); } catch (RuntimeException ignored) {}
    }

    private void fail(String reason) {
        if (!closed.compareAndSet(false, true)) return;
        trackScheduler.shutdownNow();
        Thread current = mediaThread;
        if (current != null && current != Thread.currentThread()) current.interrupt();
        AudioRecord input = recorder;
        if (input != null) { try { input.stop(); } catch (RuntimeException ignored) {} }
        while (true) {
            SereinCoreNative.CallMediaObject packet = incoming.poll();
            if (packet == null) break;
            Arrays.fill(packet.payload, (byte) 0);
        }
        if (started.getAndSet(false)) {
            try { transport.clearCallTracks(callId); } catch (RuntimeException ignored) {}
        }
        listener.onFailure(reason);
    }

    private void requireOpen() { if (closed.get()) throw new IllegalStateException("Encrypted Android audio session is closed."); }
    private static String message(Throwable error) {
        String value = error == null ? null : error.getMessage();
        return value == null || value.isEmpty() ? "Encrypted Android audio failed closed." : value;
    }

    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        trackScheduler.shutdownNow();
        AudioRecord input = recorder;
        if (input != null) {
            try { if (input.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) input.stop(); } catch (RuntimeException ignored) {}
        }
        Thread thread = mediaThread;
        if (thread != null && thread != Thread.currentThread()) {
            thread.interrupt();
            try { thread.join(1500); } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
        }
        while (true) {
            SereinCoreNative.CallMediaObject packet = incoming.poll();
            if (packet == null) break;
            Arrays.fill(packet.payload, (byte) 0);
        }
        if (started.getAndSet(false)) {
            try { transport.clearCallTracks(callId); } catch (RuntimeException ignored) {}
        }
    }
}
