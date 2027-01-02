package io.serein.chat;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaFormat;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Bundle;
import android.util.Range;
import android.util.Size;
import android.view.Surface;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;

/** Camera2 → codec surface → canonical AVCC, and authenticated AVCC → decoder surface.
 * The call owner gates capture on track authorization and owns the render surface.
 * Listener callbacks run on the codec thread and must not block or retain frame buffers.
 */
final class SereinAndroidVideoCodec implements AutoCloseable {
    interface Listener {
        void onEncoded(byte[] frame, long timestampUs);
        void onRendered();
        void onDecoderReset();
        void onCameraStopped();
    }

    static final int WIDTH = 640, HEIGHT = 480, FPS = 15;
    static final int MAX_AU = 64 * 1024;
    private static final int PROFILE = SereinCoreNative.VIDEO_PROFILE_H264_AVCC;
    private static final String MIME = MediaFormat.MIMETYPE_VIDEO_AVC;
    private static final byte[] START_CODE = {0, 0, 0, 1};
    private final Context context;
    private final Listener listener;
    private final HandlerThread thread = new HandlerThread("serein-call-video-codec");
    private final Handler worker;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Semaphore decoderSlots = new Semaphore(3);
    private final AtomicBoolean resetQueued = new AtomicBoolean();
    private final AtomicBoolean syncQueued = new AtomicBoolean();
    private final MediaCodec.BufferInfo encInfo = new MediaCodec.BufferInfo(), decInfo = new MediaCodec.BufferInfo();
    private CameraDevice camera;
    private CameraCaptureSession capture;
    private MediaCodec encoder, decoder;
    private Surface inputSurface, renderSurface;
    private byte[] txSps, txPps, rxSps, rxPps;
    private long cameraGeneration, lastInputUs = -1, lastEncodedUs = -1;
    private boolean captureRequested;
    private volatile boolean cameraAllowed;

    SereinAndroidVideoCodec(Context context, Listener listener) {
        this.context = context.getApplicationContext();
        this.listener = listener;
        thread.start();
        worker = new Handler(thread.getLooper());
        worker.post(tick);
    }

    static boolean isSupported(Context context) {
        try {
            return findCamera(context) != null
                    && codecs().findEncoderForFormat(encoderFormat()) != null
                    && codecs().findDecoderForFormat(videoFormat()) != null;
        } catch (Exception unavailable) { return false; }
    }

    private static MediaCodecList codecs() { return new MediaCodecList(MediaCodecList.REGULAR_CODECS); }
    private static MediaFormat videoFormat() {
        return MediaFormat.createVideoFormat(MIME, WIDTH, HEIGHT);
    }
    private static MediaFormat encoderFormat() {
        MediaFormat format = videoFormat();
        format.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        format.setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline);
        format.setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel3);
        format.setInteger(MediaFormat.KEY_BIT_RATE, 220_000);
        format.setInteger(MediaFormat.KEY_FRAME_RATE, FPS);
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 3);
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            format.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0);
            format.setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, FPS);
        }
        return format;
    }

    private static final class CameraChoice {
        final String id;
        final Range<Integer> range;
        CameraChoice(String id, Range<Integer> range) { this.id = id; this.range = range; }
    }
    private static CameraChoice findCamera(Context context) throws android.hardware.camera2.CameraAccessException {
        CameraManager manager = context.getSystemService(CameraManager.class);
        if (manager == null) return null;
        CameraChoice fallback = null;
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics c = manager.getCameraCharacteristics(id);
            StreamConfigurationMap map = c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            Size[] sizes = map == null ? null : map.getOutputSizes(MediaCodec.class);
            if (sizes == null || !Arrays.asList(sizes).contains(new Size(WIDTH, HEIGHT))) continue;
            Range<Integer>[] ranges = c.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES);
            if (ranges == null) continue;
            for (Range<Integer> range : ranges) {
                if (range.getLower() > FPS || range.getUpper() < FPS
                        || (android.os.Build.VERSION.SDK_INT < 29 && range.getUpper() != FPS)) continue;
                CameraChoice choice = new CameraChoice(id, range);
                if (Integer.valueOf(CameraCharacteristics.LENS_FACING_FRONT).equals(c.get(CameraCharacteristics.LENS_FACING))) return choice;
                if (fallback == null) fallback = choice;
            }
        }
        return fallback;
    }

    void setCameraEnabled(boolean enabled) {
        if (closed.get()) return;
        cameraAllowed = enabled;
        worker.post(() -> {
            if (closed.get()) return;
            if (!cameraAllowed) { stopCapture(); return; }
            if (captureRequested) return;
            try { openCamera(); } catch (Exception unsupported) { cameraFailed(); }
        });
    }

    @SuppressLint("MissingPermission")
    private void openCamera() throws Exception {
        if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
            throw new SecurityException("Camera permission is required.");
        CameraChoice choice = findCamera(context);
        MediaFormat format = encoderFormat();
        String name = codecs().findEncoderForFormat(format);
        if (choice == null || name == null) throw new IllegalStateException("H.264 camera profile is unavailable.");
        captureRequested = true;
        long generation = ++cameraGeneration;
        encoder = MediaCodec.createByCodecName(name);
        encoder.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
        inputSurface = encoder.createInputSurface();
        encoder.start();
        CameraManager manager = context.getSystemService(CameraManager.class);
        manager.openCamera(choice.id, new CameraDevice.StateCallback() {
            @Override public void onOpened(CameraDevice device) {
                if (!currentCamera(generation)) { device.close(); return; }
                camera = device;
                try { createCapture(device, choice.range, generation); }
                catch (Exception failed) { cameraFailed(); }
            }
            @Override public void onDisconnected(CameraDevice device) { lost(device); }
            @Override public void onError(CameraDevice device, int error) { lost(device); }
            private void lost(CameraDevice device) {
                device.close();
                if (currentCamera(generation)) cameraFailed();
            }
        }, worker);
    }

    private boolean currentCamera(long generation) {
        return !closed.get() && cameraAllowed && captureRequested && cameraGeneration == generation;
    }
    private void createCapture(CameraDevice device, Range<Integer> fps, long generation) throws Exception {
        CaptureRequest.Builder request = device.createCaptureRequest(CameraDevice.TEMPLATE_RECORD);
        request.addTarget(inputSurface);
        request.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, fps);
        device.createCaptureSession(Collections.singletonList(inputSurface), new CameraCaptureSession.StateCallback() {
            @Override public void onConfigured(CameraCaptureSession session) {
                if (!currentCamera(generation)) { session.close(); return; }
                capture = session;
                try { session.setRepeatingRequest(request.build(), null, worker); }
                catch (Exception failed) { cameraFailed(); }
            }
            @Override public void onConfigureFailed(CameraCaptureSession session) {
                session.close();
                if (currentCamera(generation)) cameraFailed();
            }
        }, worker);
    }

    private final Runnable tick = new Runnable() {
        @Override public void run() {
            if (closed.get()) return;
            try { if (encoder != null && cameraAllowed) drainEncoder(); }
            catch (RuntimeException failed) { cameraFailed(); }
            try { drainDecoder(); } catch (RuntimeException failed) { resetDecoder(); }
            if (!closed.get()) worker.postDelayed(this, 10);
        }
    };

    private void drainEncoder() {
        for (int remaining = 8; remaining > 0 && !closed.get() && cameraAllowed; remaining--) {
            int index = encoder.dequeueOutputBuffer(encInfo, 0);
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                MediaFormat format = encoder.getOutputFormat();
                readConfiguration(format.getByteBuffer("csd-0"));
                readConfiguration(format.getByteBuffer("csd-1"));
                continue;
            }
            if (index < 0) return;
            byte[] encoded = null;
            try {
                if (encInfo.size <= 0) continue;
                if ((encInfo.flags & (MediaCodec.BUFFER_FLAG_PARTIAL_FRAME | MediaCodec.BUFFER_FLAG_END_OF_STREAM)) != 0)
                    throw new IllegalStateException("Unexpected camera encoder buffer flags.");
                ByteBuffer output = encoder.getOutputBuffer(index);
                if (output == null || encInfo.offset < 0 || encInfo.size > output.capacity() - encInfo.offset)
                    throw new IllegalStateException("Invalid camera encoder buffer.");
                if (encInfo.size > MAX_AU) {
                    if ((encInfo.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) == 0) forceSyncFrame();
                    continue;
                }
                output.clear();
                output.limit(encInfo.offset + encInfo.size);
                output.position(encInfo.offset);
                encoded = copy(output);
                if ((encInfo.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) remember(split(encoded, true));
                else emit(encoded, encInfo.presentationTimeUs);
            } finally {
                wipe(encoded);
                encoder.releaseOutputBuffer(index, false);
            }
        }
    }

    private void readConfiguration(ByteBuffer bytes) {
        if (bytes == null) return;
        byte[] config = copy(bytes.duplicate());
        try { remember(split(config, true)); } finally { wipe(config); }
    }
    private void remember(List<byte[]> nals) {
        for (byte[] nal : nals) {
            if (type(nal) == 7) { wipe(txSps); txSps = nal; }
            else if (type(nal) == 8) { wipe(txPps); txPps = nal; }
            else wipe(nal);
        }
    }
    private void emit(byte[] encoded, long timestampUs) {
        List<byte[]> nals = split(encoded, false);
        List<byte[]> vcl = new ArrayList<>();
        boolean idr = false;
        try {
            for (byte[] nal : nals) {
                switch (type(nal)) {
                    case 7: wipe(txSps); txSps = nal.clone(); break;
                    case 8: wipe(txPps); txPps = nal.clone(); break;
                    case 5: idr = true; vcl.add(nal); break;
                    case 1: vcl.add(nal); break;
                    case 6: case 9: case 12: break; // optional metadata is not needed for decoding
                    default: throw new IllegalArgumentException("Unexpected camera encoder NAL type.");
                }
            }
            if (vcl.isEmpty()) return;
            if (timestampUs < 0 || timestampUs <= lastEncodedUs || (idr && (txSps == null || txPps == null))) {
                forceSyncFrame(); return;
            }
            if (idr) { vcl.add(0, txPps); vcl.add(0, txSps); }
            int bytes = 0;
            for (byte[] nal : vcl) bytes += 4 + nal.length;
            if (bytes > MAX_AU || vcl.size() > 256) { if (!idr) forceSyncFrame(); return; }
            byte[] avcc = join(vcl, false);
            try {
                byte[] frame = SereinCoreNative.encodeVideoFrame(PROFILE, idr, avcc);
                try {
                    lastEncodedUs = timestampUs;
                    if (!closed.get() && cameraAllowed) listener.onEncoded(frame, timestampUs);
                } finally { wipe(frame); }
            } finally { wipe(avcc); }
        } finally { nals.forEach(SereinAndroidVideoCodec::wipe); }
    }

    void requestKeyframe() {
        if (closed.get() || !syncQueued.compareAndSet(false, true)) return;
        if (!worker.post(() -> {
            syncQueued.set(false);
            if (!closed.get()) {
                try { forceSyncFrame(); } catch (RuntimeException failed) { cameraFailed(); }
            }
        })) syncQueued.set(false);
    }
    private void forceSyncFrame() {
        if (encoder == null) return;
        Bundle args = new Bundle();
        args.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
        encoder.setParameters(args);
    }

    void setRenderSurface(Surface surface) {
        if (closed.get()) return;
        worker.post(() -> {
            if (closed.get() || renderSurface == surface) return;
            renderSurface = surface;
            resetDecoder();
        });
    }

    /** Only pass an access unit returned by the shared receive gate after authentication. */
    boolean decode(byte[] avcc, boolean idr, long timestampUs) {
        if (closed.get() || avcc.length == 0 || avcc.length > MAX_AU || !decoderSlots.tryAcquire()) return false;
        byte[] owned = avcc.clone();
        if (worker.post(() -> {
            try { if (!closed.get()) decodeOnWorker(owned, idr, timestampUs); }
            catch (Exception failed) { resetDecoder(); }
            finally { wipe(owned); decoderSlots.release(); }
        })) return true;
        wipe(owned); decoderSlots.release();
        return false;
    }

    void discardDecoderState() {
        if (closed.get() || !resetQueued.compareAndSet(false, true)) return;
        if (!worker.post(() -> { resetQueued.set(false); if (!closed.get()) resetDecoder(); })) resetQueued.set(false);
    }

    private void decodeOnWorker(byte[] avcc, boolean idr, long timestampUs) throws Exception {
        if (renderSurface == null || !renderSurface.isValid()) return;
        if (timestampUs <= lastInputUs && !idr) return;
        List<byte[]> nals = splitAvcc(avcc);
        try {
            List<byte[]> picture = new ArrayList<>();
            byte[] sps = null, pps = null;
            for (byte[] nal : nals) {
                if (type(nal) == 7) sps = nal;
                else if (type(nal) == 8) pps = nal;
                else picture.add(nal);
            }
            if (idr && (sps == null || pps == null)) throw new IllegalArgumentException("IDR configuration missing.");
            if (idr && (decoder == null || !Arrays.equals(rxSps, sps) || !Arrays.equals(rxPps, pps))) {
                releaseDecoder();
                MediaFormat format = videoFormat();
                format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, MAX_AU);
                format.setByteBuffer("csd-0", ByteBuffer.wrap(join(Collections.singletonList(sps), true)));
                format.setByteBuffer("csd-1", ByteBuffer.wrap(join(Collections.singletonList(pps), true)));
                decoder = MediaCodec.createDecoderByType(MIME);
                decoder.configure(format, renderSurface, null, 0);
                decoder.setOnFrameRenderedListener((codec, pts, now) -> {
                    if (!closed.get() && codec == decoder && renderSurface != null && renderSurface.isValid()) listener.onRendered();
                }, worker);
                decoder.start();
                rxSps = sps.clone(); rxPps = pps.clone();
            }
            if (decoder == null) return; // wait for the next IDR
            byte[] annexB = join(picture, true);
            try {
                drainDecoder();
                int index = decoder.dequeueInputBuffer(0);
                if (index < 0) { resetDecoder(); return; }
                ByteBuffer buffer = decoder.getInputBuffer(index);
                if (buffer == null || buffer.capacity() < annexB.length) throw new IllegalStateException("Decoder input is too small.");
                buffer.clear(); buffer.put(annexB);
                decoder.queueInputBuffer(index, 0, annexB.length, timestampUs, 0);
                lastInputUs = timestampUs;
                drainDecoder();
            } finally { wipe(annexB); }
        } finally { nals.forEach(SereinAndroidVideoCodec::wipe); }
    }

    private void drainDecoder() {
        for (int count = 0; decoder != null && count < 8 && !closed.get(); count++) {
            int index = decoder.dequeueOutputBuffer(decInfo, 0);
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                MediaFormat output = decoder.getOutputFormat();
                if (output.getInteger(MediaFormat.KEY_WIDTH) != WIDTH || output.getInteger(MediaFormat.KEY_HEIGHT) != HEIGHT)
                    throw new IllegalStateException("Decoder changed video dimensions.");
                continue;
            }
            if (index < 0) return;
            decoder.releaseOutputBuffer(index, decInfo.size > 0 && (decInfo.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0
                    && renderSurface != null && renderSurface.isValid());
        }
    }
    private void resetDecoder() { releaseDecoder(); if (!closed.get()) listener.onDecoderReset(); }
    private void releaseDecoder() {
        stopCodec(decoder); decoder = null; lastInputUs = -1;
        wipe(rxSps); wipe(rxPps); rxSps = null; rxPps = null;
    }
    private void cameraFailed() { cameraAllowed = false; stopCapture(); if (!closed.get()) listener.onCameraStopped(); }
    private void stopCapture() {
        ++cameraGeneration;
        captureRequested = false;
        if (capture != null) { capture.close(); capture = null; }
        if (camera != null) { camera.close(); camera = null; }
        stopCodec(encoder); encoder = null;
        if (inputSurface != null) { inputSurface.release(); inputSurface = null; }
        wipe(txSps); wipe(txPps); txSps = null; txPps = null;
        lastEncodedUs = -1;
    }
    private static void stopCodec(MediaCodec codec) {
        if (codec == null) return;
        try { codec.stop(); } catch (RuntimeException ignored) { }
        try { codec.release(); } catch (RuntimeException ignored) { }
    }

    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        cameraAllowed = false;
        worker.post(() -> {
            worker.removeCallbacks(tick);
            stopCapture(); releaseDecoder(); renderSurface = null;
            // Continue dispatching late camera state callbacks so onOpened can close its device.
            worker.postDelayed(thread::quitSafely, 1000);
        });
    }

    private static byte[] copy(ByteBuffer buffer) {
        if (buffer.remaining() <= 0 || buffer.remaining() > MAX_AU) throw new IllegalArgumentException("Unbounded AVC buffer.");
        byte[] output = new byte[buffer.remaining()]; buffer.get(output); return output;
    }
    private static int type(byte[] nal) { return nal[0] & 31; }
    private static void wipe(byte[] bytes) { if (bytes != null) Arrays.fill(bytes, (byte) 0); }

    private static List<byte[]> split(byte[] bytes, boolean config) {
        // MediaCodec emits Annex B; AVCC is only the fallback for a device that emits lengths.
        // A four-byte length of 1 is byte-identical to a start code, so AVCC cannot be tried first.
        int prefix = startCode(bytes, 0);
        if (prefix == 0) {
            try { return splitAvcc(bytes); }
            catch (IllegalArgumentException notAvcc) {
                if (config && bytes.length > 0 && (type(bytes) == 7 || type(bytes) == 8)) return Collections.singletonList(bytes.clone());
                throw notAvcc;
            }
        }
        List<byte[]> result = new ArrayList<>();
        try {
            for (int start = prefix; start < bytes.length;) {
                int next = start;
                while (next < bytes.length && startCode(bytes, next) == 0) next++;
                int end = next;
                while (end > start && bytes[end - 1] == 0) end--;
                addNal(result, bytes, start, end);
                if (next == bytes.length) return result;
                start = next + startCode(bytes, next);
            }
            throw new IllegalArgumentException("Empty AVC NAL unit.");
        } catch (RuntimeException invalid) { result.forEach(SereinAndroidVideoCodec::wipe); throw invalid; }
    }
    private static List<byte[]> splitAvcc(byte[] bytes) {
        if (bytes.length < 5 || bytes.length > MAX_AU) throw new IllegalArgumentException("Invalid AVC unit size.");
        ByteBuffer input = ByteBuffer.wrap(bytes);
        List<byte[]> result = new ArrayList<>();
        try {
            while (input.remaining() > 0) {
                if (input.remaining() < 4) throw new IllegalArgumentException("Truncated AVC length.");
                int length = input.getInt();
                int start = input.position();
                if (length <= 0 || length > input.remaining()) throw new IllegalArgumentException("Invalid AVC length.");
                addNal(result, bytes, start, start + length);
                input.position(start + length);
            }
            return result;
        } catch (RuntimeException invalid) { result.forEach(SereinAndroidVideoCodec::wipe); throw invalid; }
    }
    private static int startCode(byte[] bytes, int position) {
        if (position + 2 >= bytes.length || bytes[position] != 0 || bytes[position + 1] != 0) return 0;
        if (bytes[position + 2] == 1) return 3;
        return position + 3 < bytes.length && bytes[position + 2] == 0 && bytes[position + 3] == 1 ? 4 : 0;
    }
    private static void addNal(List<byte[]> nals, byte[] bytes, int start, int end) {
        if (start == end || nals.size() == 256 || (bytes[start] & 0x80) != 0)
            throw new IllegalArgumentException("Invalid AVC NAL unit.");
        nals.add(Arrays.copyOfRange(bytes, start, end));
    }
    private static byte[] join(List<byte[]> nals, boolean annexB) {
        int bytes = 0;
        for (byte[] nal : nals) bytes += 4 + nal.length;
        if (bytes == 0 || bytes > MAX_AU) throw new IllegalArgumentException("Invalid AVC access unit length.");
        ByteBuffer output = ByteBuffer.allocate(bytes);
        for (byte[] nal : nals) {
            if (annexB) output.put(START_CODE); else output.putInt(nal.length);
            output.put(nal);
        }
        return output.array();
    }
}
