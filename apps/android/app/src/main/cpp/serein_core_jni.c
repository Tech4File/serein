#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "serein_core.h"

static uint8_t *read_array(JNIEnv *env, jbyteArray input, jsize expected, jsize *length) {
    if (input == NULL) return NULL;
    const jsize size = (*env)->GetArrayLength(env, input);
    if (size < 0 || (expected >= 0 && size != expected)) return NULL;
    uint8_t *bytes = (uint8_t *)calloc((size_t)size + 1u, 1u);
    if (bytes == NULL) return NULL;
    if (size > 0) (*env)->GetByteArrayRegion(env, input, 0, size, (jbyte *)bytes);
    if ((*env)->ExceptionCheck(env)) { memset(bytes, 0, (size_t)size + 1u); free(bytes); return NULL; }
    if (length != NULL) *length = size;
    return bytes;
}

static void wipe_bytes(uint8_t *bytes, size_t length) {
    if (bytes != NULL) { volatile uint8_t *p = bytes; for (size_t i = 0; i < length; ++i) p[i] = 0; }
}

static void wipe_free(uint8_t *bytes, size_t length) {
    if (bytes != NULL) { wipe_bytes(bytes, length); free(bytes); }
}

static jbyteArray copy_to_java(JNIEnv *env, const uint8_t *bytes, size_t length) {
    if (length > (size_t)INT32_MAX) return NULL;
    jbyteArray output = (*env)->NewByteArray(env, (jsize)length);
    if (output != NULL && length > 0) (*env)->SetByteArrayRegion(env, output, 0, (jsize)length, (const jbyte *)bytes);
    return output;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEncodeCallSetupBody(JNIEnv *env, jclass ignored, jint kind, jint phase, jbyteArray payload_array) {
    (void)ignored;
    /* Every setup kind (1,2 key setup; 9 rejoin; 11 readiness; 12 keyframe) is
     * accepted here and validated canonically by the shared core, so a binding can
     * never be narrower than the core it wraps. */
    if (kind < 1 || kind > 12 || phase < 1 || phase > 255) return NULL;
    jsize payload_len = 0;
    uint8_t *payload = read_array(env, payload_array, -1, &payload_len);
    if (payload == NULL || payload_len < 1 || payload_len > 104) { wipe_free(payload, payload_len > 0 ? (size_t)payload_len : 0); return NULL; }
    const size_t capacity = (size_t)payload_len + 2u;
    uint8_t *output = (uint8_t *)calloc(capacity, 1u);
    intptr_t written = output ? serein_core_call_setup_body_encode((uint8_t)kind, (uint8_t)phase, payload,
        (size_t)payload_len, output, capacity) : -1;
    jbyteArray result = written > 0 ? copy_to_java(env, output, (size_t)written) : NULL;
    wipe_free(payload, (size_t)payload_len); wipe_free(output, capacity); return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeDecodeCallSetupBody(JNIEnv *env, jclass ignored, jint kind, jbyteArray body_array) {
    (void)ignored;
    if (kind < 1 || kind > 12) return NULL;
    jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    if (body == NULL || body_len < 3 || body_len > 110) { wipe_free(body, body_len > 0 ? (size_t)body_len : 0); return NULL; }
    uint8_t phase = 0, payload[104] = {0};
    intptr_t written = serein_core_call_setup_body_decode((uint8_t)kind, body, (size_t)body_len, &phase, payload, sizeof(payload));
    jbyteArray result = NULL;
    if (written > 0 && written <= (intptr_t)sizeof(payload)) {
        result = (*env)->NewByteArray(env, (jsize)written + 1);
        if (result != NULL) {
            (*env)->SetByteArrayRegion(env, result, 0, 1, (const jbyte *)&phase);
            (*env)->SetByteArrayRegion(env, result, 1, (jsize)written, (const jbyte *)payload);
            if ((*env)->ExceptionCheck(env)) result = NULL;
        }
    }
    wipe_free(body, (size_t)body_len); wipe_bytes(payload, sizeof(payload)); return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallControlSigningBytes(JNIEnv *env,jclass ignored,jint kind,jbyteArray call_array,jlong epoch,
    jbyteArray sender_array,jbyteArray recipient_array,jbyteArray nonce_array,jbyteArray body_array){
    (void)ignored;if(kind<1||kind>12||epoch<=0)return NULL;jsize body_len=0;
    uint8_t *call=read_array(env,call_array,16,NULL),*sender=read_array(env,sender_array,16,NULL),*recipient=read_array(env,recipient_array,16,NULL);
    uint8_t *nonce=read_array(env,nonce_array,32,NULL),*body=read_array(env,body_array,-1,&body_len);
    if(!call||!sender||!recipient||!nonce||!body||body_len<1||body_len>65536){wipe_free(call,16);wipe_free(sender,16);wipe_free(recipient,16);wipe_free(nonce,32);wipe_free(body,body_len>0?(size_t)body_len:0);return NULL;}
    const size_t capacity=(size_t)body_len+256u;uint8_t *output=(uint8_t *)calloc(capacity,1u);
    intptr_t written=output?serein_core_call_control_signing_bytes((uint8_t)kind,call,(uint64_t)epoch,sender,recipient,nonce,body,(size_t)body_len,output,capacity):-1;
    jbyteArray result=written>0?copy_to_java(env,output,(size_t)written):NULL;
    wipe_free(call,16);wipe_free(sender,16);wipe_free(recipient,16);wipe_free(nonce,32);wipe_free(body,(size_t)body_len);wipe_free(output,capacity);return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEncodeCallControl(JNIEnv *env,jclass ignored,jint kind,jbyteArray call_array,jlong epoch,
    jbyteArray sender_array,jbyteArray recipient_array,jbyteArray nonce_array,jbyteArray body_array,jbyteArray signature_array){
    (void)ignored;if(kind<1||kind>12||epoch<=0)return NULL;jsize body_len=0,signature_len=0;
    uint8_t *call=read_array(env,call_array,16,NULL),*sender=read_array(env,sender_array,16,NULL),*recipient=read_array(env,recipient_array,16,NULL);
    uint8_t *nonce=read_array(env,nonce_array,32,NULL),*body=read_array(env,body_array,-1,&body_len),*signature=read_array(env,signature_array,-1,&signature_len);
    if(!call||!sender||!recipient||!nonce||!body||!signature||body_len<1||body_len>65536||signature_len<8||signature_len>72){
        wipe_free(call,16);wipe_free(sender,16);wipe_free(recipient,16);wipe_free(nonce,32);wipe_free(body,body_len>0?(size_t)body_len:0);wipe_free(signature,signature_len>0?(size_t)signature_len:0);return NULL;}
    const size_t capacity=(size_t)body_len+256u;uint8_t *output=(uint8_t *)calloc(capacity,1u);
    intptr_t written=output?serein_core_call_control_encode((uint8_t)kind,call,(uint64_t)epoch,sender,recipient,nonce,body,(size_t)body_len,signature,(size_t)signature_len,output,capacity):-1;
    jbyteArray result=written>0?copy_to_java(env,output,(size_t)written):NULL;
    wipe_free(call,16);wipe_free(sender,16);wipe_free(recipient,16);wipe_free(nonce,32);wipe_free(body,(size_t)body_len);wipe_free(signature,(size_t)signature_len);wipe_free(output,capacity);return result;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewCallControlGuard(JNIEnv *env,jclass ignored,jbyteArray call_array,jlong epoch,jbyteArray local_array,jbyteArray peer_array){
    (void)ignored;if(epoch<=0)return 0;uint8_t *call=read_array(env,call_array,16,NULL),*local=read_array(env,local_array,16,NULL),*peer=read_array(env,peer_array,16,NULL);
    if(!call||!local||!peer){wipe_free(call,16);wipe_free(local,16);wipe_free(peer,16);return 0;}
    CallControlReplayGuard *guard=serein_core_call_control_replay_guard_new(call,(uint64_t)epoch,local,peer);
    wipe_free(call,16);wipe_free(local,16);wipe_free(peer,16);return (jlong)(uintptr_t)guard;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVerifyCallControl(JNIEnv *env,jclass ignored,jlong raw_guard,jbyteArray wire_array,jbyteArray public_array,jbyteArray fingerprint_array){
    (void)ignored;CallControlReplayGuard *guard=(CallControlReplayGuard *)(uintptr_t)raw_guard;jsize wire_len=0;
    uint8_t *wire=read_array(env,wire_array,-1,&wire_len),*public_key=read_array(env,public_array,65,NULL),*fingerprint=read_array(env,fingerprint_array,32,NULL);
    if(!guard||!wire||!public_key||!fingerprint||wire_len<1||wire_len>65536+256){wipe_free(wire,wire_len>0?(size_t)wire_len:0);wipe_free(public_key,65);wipe_free(fingerprint,32);return NULL;}
    SignedCallControl *envelope=serein_core_call_control_decode(wire,(size_t)wire_len);
    if(!envelope){wipe_free(wire,(size_t)wire_len);wipe_free(public_key,65);wipe_free(fingerprint,32);return NULL;}
    const size_t body_len=serein_core_call_control_body_len(envelope),packed_len=93u+body_len;uint8_t *packed=(uint8_t *)calloc(packed_len,1u);
    jbyteArray result=packed?(*env)->NewByteArray(env,(jsize)packed_len):NULL;
    uint8_t kind=0,call[16]={0},sender[16]={0},recipient[16]={0},nonce[32]={0};uint64_t epoch=0;
    int32_t metadata=packed?serein_core_call_control_metadata(envelope,&kind,call,&epoch,sender,recipient,nonce):0;
    int32_t verified=metadata?serein_core_call_control_replay_guard_verify(guard,envelope,public_key,fingerprint):0;
    if(result&&verified==1){size_t offset=0;packed[offset++]=kind;for(size_t i=0;i<8;i++)packed[offset++]=(uint8_t)(epoch>>(56u-8u*(unsigned)i));
        memcpy(packed+offset,call,16);offset+=16;memcpy(packed+offset,sender,16);offset+=16;memcpy(packed+offset,recipient,16);offset+=16;memcpy(packed+offset,nonce,32);offset+=32;
        packed[offset++]=(uint8_t)(body_len>>24);packed[offset++]=(uint8_t)(body_len>>16);packed[offset++]=(uint8_t)(body_len>>8);packed[offset++]=(uint8_t)body_len;
        if(serein_core_call_control_body_copy(envelope,packed+offset,body_len)!=(intptr_t)body_len)result=NULL;
        else (*env)->SetByteArrayRegion(env,result,0,(jsize)packed_len,(const jbyte *)packed);
        if((*env)->ExceptionCheck(env))result=NULL;
    }else result=NULL;
    serein_core_call_control_free(envelope);wipe_free(wire,(size_t)wire_len);wipe_free(public_key,65);wipe_free(fingerprint,32);wipe_free(packed,packed_len);return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallControlGuard(JNIEnv *env,jclass ignored,jlong raw_guard){
    (void)env;(void)ignored;CallControlReplayGuard *guard=(CallControlReplayGuard *)(uintptr_t)raw_guard;if(guard)serein_core_call_control_replay_guard_free(guard);
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateCallTranscriptForRoom(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jlong epoch, jbyteArray nonce_array, jint profile, jbyteArray commitment_array,
    jbyteArray initiator_device_array, jbyteArray initiator_layer1_array, jbyteArray initiator_layer2_array,
    jbyteArray initiator_signing_array, jbyteArray responder_device_array, jbyteArray responder_layer1_array,
    jbyteArray responder_layer2_array, jbyteArray responder_signing_array) {
    (void)ignored;
    if (epoch <= 0 || profile <= 0 || profile > UINT16_MAX) return 0;
    uint8_t *call_id=read_array(env,call_array,16,NULL), *nonce=read_array(env,nonce_array,32,NULL);
    uint8_t *commitment=read_array(env,commitment_array,32,NULL);
    uint8_t *iid=read_array(env,initiator_device_array,16,NULL), *il1=read_array(env,initiator_layer1_array,32,NULL);
    uint8_t *il2=read_array(env,initiator_layer2_array,32,NULL), *is=read_array(env,initiator_signing_array,65,NULL);
    uint8_t *rid=read_array(env,responder_device_array,16,NULL), *rl1=read_array(env,responder_layer1_array,32,NULL);
    uint8_t *rl2=read_array(env,responder_layer2_array,32,NULL), *rs=read_array(env,responder_signing_array,65,NULL);
    if (!call_id||!nonce||!commitment||!iid||!il1||!il2||!is||!rid||!rl1||!rl2||!rs) {
        wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(commitment,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
        wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);return 0;
    }
    SereinCallHandshakeTranscript *handle=serein_core_call_handshake_transcript_for_room(call_id,(uint64_t)epoch,nonce,
        (uint16_t)profile,commitment,iid,il1,il2,is,rid,rl1,rl2,rs);
    wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(commitment,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
    wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateCallTranscript(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jlong epoch, jbyteArray nonce_array, jint profile,
    jbyteArray initiator_device_array, jbyteArray initiator_layer1_array, jbyteArray initiator_layer2_array,
    jbyteArray initiator_signing_array, jbyteArray responder_device_array, jbyteArray responder_layer1_array,
    jbyteArray responder_layer2_array, jbyteArray responder_signing_array) {
    (void)ignored;
    if (epoch <= 0 || profile <= 0 || profile > UINT16_MAX) return 0;
    uint8_t *call_id=read_array(env,call_array,16,NULL), *nonce=read_array(env,nonce_array,32,NULL);
    uint8_t *iid=read_array(env,initiator_device_array,16,NULL), *il1=read_array(env,initiator_layer1_array,32,NULL);
    uint8_t *il2=read_array(env,initiator_layer2_array,32,NULL), *is=read_array(env,initiator_signing_array,65,NULL);
    uint8_t *rid=read_array(env,responder_device_array,16,NULL), *rl1=read_array(env,responder_layer1_array,32,NULL);
    uint8_t *rl2=read_array(env,responder_layer2_array,32,NULL), *rs=read_array(env,responder_signing_array,65,NULL);
    if (!call_id||!nonce||!iid||!il1||!il2||!is||!rid||!rl1||!rl2||!rs) {
        wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
        wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);return 0;
    }
    SereinCallHandshakeTranscript *handle=serein_core_call_handshake_transcript_new(call_id,(uint64_t)epoch,nonce,
        (uint16_t)profile,iid,il1,il2,is,rid,rl1,rl2,rs);
    wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
    wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCopyCallTranscript(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored; SereinCallHandshakeTranscript *handle=(SereinCallHandshakeTranscript *)(uintptr_t)raw_handle;
    if (handle == NULL) return NULL;
    const size_t length = serein_core_call_handshake_transcript_len(handle);
    if (length < 200 || length > 4096) return NULL;
    uint8_t *bytes = (uint8_t *)calloc(length, 1u);
    if (bytes == NULL) return NULL;
    intptr_t written=serein_core_call_handshake_transcript_copy(handle,bytes,length);
    jbyteArray result=written==(intptr_t)length?copy_to_java(env,bytes,length):NULL; wipe_free(bytes,length); return result;
}
JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallTranscript(JNIEnv *env,jclass ignored,jlong raw_handle){
    (void)env;(void)ignored; SereinCallHandshakeTranscript *handle=(SereinCallHandshakeTranscript *)(uintptr_t)raw_handle;
    if(handle)serein_core_call_handshake_transcript_free(handle);
}
JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateCallEphemeral(JNIEnv *env,jclass ignored,jbyteArray first_array,jbyteArray second_array){
    (void)ignored;uint8_t *first=read_array(env,first_array,32,NULL),*second=read_array(env,second_array,32,NULL);
    if(!first||!second){wipe_free(first,32);wipe_free(second,32);return 0;}
    SereinCallEphemeralKeys *handle=serein_core_call_handshake_ephemeral_new(first,second);
    wipe_free(first,32);wipe_free(second,32);return (jlong)(uintptr_t)handle;
}
JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallEphemeralPublic(JNIEnv *env,jclass ignored,jlong raw_handle){
    (void)ignored;SereinCallEphemeralKeys *handle=(SereinCallEphemeralKeys *)(uintptr_t)raw_handle;if(!handle)return NULL;
    uint8_t output[64]={0};int32_t ok=serein_core_call_handshake_ephemeral_public(handle,output,output+32);
    jbyteArray result=ok==1?copy_to_java(env,output,sizeof(output)):NULL;wipe_bytes(output,sizeof(output));return result;
}
JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallEphemeral(JNIEnv *env,jclass ignored,jlong raw_handle){
    (void)env;(void)ignored;SereinCallEphemeralKeys *handle=(SereinCallEphemeralKeys *)(uintptr_t)raw_handle;
    if(handle)serein_core_call_handshake_ephemeral_free(handle);
}
JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEstablishCallHandshake(JNIEnv *env,jclass ignored,jlong raw_ephemeral,jlong raw_transcript,
    jint role,jbyteArray local_array,jbyteArray initiator_signing_array,jbyteArray initiator_sig_array,
    jbyteArray responder_signing_array,jbyteArray responder_sig_array){
    (void)ignored;if(role<0||role>1)return 0;
    SereinCallEphemeralKeys *ephemeral=(SereinCallEphemeralKeys *)(uintptr_t)raw_ephemeral;
    SereinCallHandshakeTranscript *transcript=(SereinCallHandshakeTranscript *)(uintptr_t)raw_transcript;
    if (ephemeral == NULL || transcript == NULL || local_array == NULL || initiator_signing_array == NULL
        || initiator_sig_array == NULL || responder_signing_array == NULL || responder_sig_array == NULL) return 0;
    const jsize initiator_sig_size = (*env)->GetArrayLength(env, initiator_sig_array);
    const jsize responder_sig_size = (*env)->GetArrayLength(env, responder_sig_array);
    if (initiator_sig_size < 8 || initiator_sig_size > 72 || responder_sig_size < 8 || responder_sig_size > 72) return 0;
    jsize ilen=0,rlen=0;uint8_t *local=read_array(env,local_array,16,NULL),*is=read_array(env,initiator_signing_array,65,NULL);
    uint8_t * isig=read_array(env,initiator_sig_array,-1,&ilen),*rs=read_array(env,responder_signing_array,65,NULL);
    uint8_t *rsig=read_array(env,responder_sig_array,-1,&rlen);
    if(!ephemeral||!transcript||!local||!is||!isig||!rs||!rsig||ilen<8||ilen>72||rlen<8||rlen>72){
        wipe_free(local,16);wipe_free(is,65);wipe_free(isig,ilen>0?(size_t)ilen:0);wipe_free(rs,65);wipe_free(rsig,rlen>0?(size_t)rlen:0);return 0;}
    SereinEstablishedCallHandshake *handle=serein_core_call_handshake_establish(ephemeral,transcript,(uint8_t)role,
        local,is,isig,(size_t)ilen,rs,rsig,(size_t)rlen);
    wipe_free(local,16);wipe_free(is,65);wipe_free(isig,(size_t)ilen);wipe_free(rs,65);wipe_free(rsig,(size_t)rlen);
    return (jlong)(uintptr_t)handle;
}
JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMakeCallConfirmation(JNIEnv *env,jclass ignored,jlong raw_handle){
    (void)ignored;SereinEstablishedCallHandshake *handle=(SereinEstablishedCallHandshake *)(uintptr_t)raw_handle;if(!handle)return NULL;
    uint8_t output[64]={0};int32_t ok=serein_core_call_handshake_make_confirmation(handle,output);
    jbyteArray result=ok==1?copy_to_java(env,output,sizeof(output)):NULL;wipe_bytes(output,sizeof(output));return result;
}
JNIEXPORT jboolean JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVerifyCallConfirmation(JNIEnv *env,jclass ignored,jlong raw_handle,jbyteArray confirmation_array){
    (void)ignored;SereinEstablishedCallHandshake *handle=(SereinEstablishedCallHandshake *)(uintptr_t)raw_handle;
    uint8_t *confirmation=read_array(env,confirmation_array,64,NULL);if(!handle||!confirmation){wipe_free(confirmation,64);return JNI_FALSE;}
    int32_t verified=serein_core_call_handshake_verify_confirmation(handle,confirmation);wipe_free(confirmation,64);return verified==1?JNI_TRUE:JNI_FALSE;
}
JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateConfirmedCallMedia(JNIEnv *env,jclass ignored,jlong raw_handshake,
    jbyteArray sender_array,jbyteArray recipient_array,jint direction,jint kind){
    (void)ignored;if(direction<0||direction>1||(kind!=SEREIN_CALL_MEDIA_KIND_AUDIO&&kind!=SEREIN_CALL_MEDIA_KIND_VIDEO))return 0;
    SereinEstablishedCallHandshake *handshake=(SereinEstablishedCallHandshake *)(uintptr_t)raw_handshake;
    uint8_t *sender=read_array(env,sender_array,16,NULL),*recipient=read_array(env,recipient_array,16,NULL);
    if(!handshake||!sender||!recipient){wipe_free(sender,16);wipe_free(recipient,16);return 0;}
    SereinCallMediaSession *media=serein_core_call_handshake_media_session_new(handshake,sender,recipient,(uint8_t)direction,(uint8_t)kind);
    wipe_free(sender,16);wipe_free(recipient,16);return (jlong)(uintptr_t)media;
}
JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallHandshake(JNIEnv *env,jclass ignored,jlong raw_handle){
    (void)env;(void)ignored;SereinEstablishedCallHandshake *handle=(SereinEstablishedCallHandshake *)(uintptr_t)raw_handle;
    if(handle)serein_core_call_handshake_free(handle);
}

JNIEXPORT jstring JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVersion(JNIEnv *env, jclass ignored) {
    (void)ignored;
    const uint8_t *version = serein_core_version();
    if (version == NULL) return NULL;
    return (*env)->NewStringUTF(env, (const char *)version);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeDeriveChains(JNIEnv *env, jclass ignored, jbyteArray bootstrap, jbyteArray session, jint direction) {
    (void)ignored;
    if (direction < 0 || direction > 1) return NULL;
    uint8_t *secret = read_array(env, bootstrap, 32, NULL), *session_id = read_array(env, session, 16, NULL);
    if (secret == NULL || session_id == NULL) { wipe_free(secret, 32); wipe_free(session_id, 16); return NULL; }
    uint8_t output[64] = {0};
    const int32_t result = serein_core_ratchet_derive_chains(secret, session_id, (uint8_t)direction, output);
    wipe_free(secret, 32); wipe_free(session_id, 16);
    jbyteArray answer = result == 1 ? copy_to_java(env, output, sizeof(output)) : NULL;
    wipe_bytes(output, sizeof(output));
    return answer;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateRatchet(JNIEnv *env, jclass ignored, jbyteArray session, jint direction, jbyteArray send_key, jbyteArray receive_key) {
    (void)ignored;
    if (direction < 0 || direction > 1) return 0;
    uint8_t *sid = read_array(env, session, 16, NULL), *send = read_array(env, send_key, 32, NULL), *receive = read_array(env, receive_key, 32, NULL);
    if (sid == NULL || send == NULL || receive == NULL) { wipe_free(sid, 16); wipe_free(send, 32); wipe_free(receive, 32); return 0; }
    SereinRatchet *handle = serein_core_ratchet_new(sid, (uint8_t)direction, send, receive);
    wipe_free(sid, 16); wipe_free(send, 32); wipe_free(receive, 32);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeRestoreRatchet(JNIEnv *env, jclass ignored, jbyteArray snapshot) {
    (void)ignored;
    if (snapshot == NULL || (*env)->GetArrayLength(env, snapshot) > 1024 * 1024) return 0;
    jsize length = 0; uint8_t *bytes = read_array(env, snapshot, -1, &length);
    if (bytes == NULL || length <= 0) { wipe_free(bytes, length > 0 ? (size_t)length : 0u); return 0; }
    SereinRatchet *handle = serein_core_ratchet_restore(bytes, (size_t)length);
    wipe_free(bytes, (size_t)length);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeSnapshotRatchet(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored;
    SereinRatchet *handle = (SereinRatchet *)(uintptr_t)raw_handle;
    if (handle == NULL) return NULL;
    const size_t length = serein_core_ratchet_snapshot_len(handle);
    if (length == 0 || length > 1u * 1024u * 1024u) return NULL;
    uint8_t *bytes = (uint8_t *)calloc(length, 1u);
    if (bytes == NULL) return NULL;
    const intptr_t written = serein_core_ratchet_snapshot(handle, bytes, length);
    jbyteArray result = written == (intptr_t)length ? copy_to_java(env, bytes, length) : NULL;
    wipe_free(bytes, length);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEncryptRatchet(JNIEnv *env, jclass ignored, jlong raw_handle, jbyteArray nonce_array, jbyteArray plaintext_array, jbyteArray aad_array) {
    (void)ignored;
    SereinRatchet *handle = (SereinRatchet *)(uintptr_t)raw_handle;
    if (plaintext_array == NULL || aad_array == NULL || (*env)->GetArrayLength(env, plaintext_array) > SEREIN_RATCHET_MAX_PLAINTEXT_BYTES || (*env)->GetArrayLength(env, aad_array) > SEREIN_RATCHET_MAX_AAD_BYTES) return NULL;
    jsize plaintext_len = 0, aad_len = 0;
    uint8_t *nonce = read_array(env, nonce_array, 12, NULL), *plaintext = read_array(env, plaintext_array, -1, &plaintext_len), *aad = read_array(env, aad_array, -1, &aad_len);
    if (handle == NULL || nonce == NULL || plaintext == NULL || aad == NULL || plaintext_len > SEREIN_RATCHET_MAX_PLAINTEXT_BYTES || aad_len > SEREIN_RATCHET_MAX_AAD_BYTES) {
        wipe_free(nonce, 12); wipe_free(plaintext, plaintext_len > 0 ? (size_t)plaintext_len : 0u); wipe_free(aad, aad_len > 0 ? (size_t)aad_len : 0u); return NULL;
    }
    uint8_t header[SEREIN_RATCHET_HEADER_LEN] = {0};
    const size_t cipher_capacity = (size_t)plaintext_len + 16u;
    uint8_t *ciphertext = (uint8_t *)calloc(cipher_capacity, 1u);
    if (ciphertext == NULL) { wipe_free(nonce, 12); wipe_free(plaintext, (size_t)plaintext_len); wipe_free(aad, (size_t)aad_len); return NULL; }
    const intptr_t written = serein_core_ratchet_encrypt(handle, nonce, plaintext, (size_t)plaintext_len, aad, (size_t)aad_len, header, sizeof(header), ciphertext, cipher_capacity);
    jbyteArray result = NULL;
    if (written >= 16 && (size_t)written <= cipher_capacity) {
        const size_t total = sizeof(header) + (size_t)written;
        uint8_t *envelope = (uint8_t *)calloc(total, 1u);
        if (envelope != NULL) { memcpy(envelope, header, sizeof(header)); memcpy(envelope + sizeof(header), ciphertext, (size_t)written); result = copy_to_java(env, envelope, total); wipe_free(envelope, total); }
    }
    wipe_free(nonce, 12); wipe_free(plaintext, (size_t)plaintext_len); wipe_free(aad, (size_t)aad_len); wipe_free(ciphertext, cipher_capacity); wipe_bytes(header, sizeof(header));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeDecryptRatchet(JNIEnv *env, jclass ignored, jlong raw_handle, jbyteArray header_array, jbyteArray nonce_array, jbyteArray ciphertext_array, jbyteArray aad_array) {
    (void)ignored;
    SereinRatchet *handle = (SereinRatchet *)(uintptr_t)raw_handle;
    if (ciphertext_array == NULL || aad_array == NULL || (*env)->GetArrayLength(env, ciphertext_array) > SEREIN_RATCHET_MAX_PLAINTEXT_BYTES + 16 || (*env)->GetArrayLength(env, aad_array) > SEREIN_RATCHET_MAX_AAD_BYTES) return NULL;
    jsize cipher_len = 0, aad_len = 0;
    uint8_t *header = read_array(env, header_array, SEREIN_RATCHET_HEADER_LEN, NULL), *nonce = read_array(env, nonce_array, 12, NULL), *ciphertext = read_array(env, ciphertext_array, -1, &cipher_len), *aad = read_array(env, aad_array, -1, &aad_len);
    if (handle == NULL || header == NULL || nonce == NULL || ciphertext == NULL || aad == NULL || cipher_len < 16 || cipher_len > SEREIN_RATCHET_MAX_PLAINTEXT_BYTES + 16 || aad_len > SEREIN_RATCHET_MAX_AAD_BYTES) {
        wipe_free(header, SEREIN_RATCHET_HEADER_LEN); wipe_free(nonce, 12); wipe_free(ciphertext, cipher_len > 0 ? (size_t)cipher_len : 0u); wipe_free(aad, aad_len > 0 ? (size_t)aad_len : 0u); return NULL;
    }
    const size_t capacity = (size_t)cipher_len - 16u;
    uint8_t *plaintext = (uint8_t *)calloc(capacity + 1u, 1u);
    if (plaintext == NULL) { wipe_free(header, SEREIN_RATCHET_HEADER_LEN); wipe_free(nonce, 12); wipe_free(ciphertext, (size_t)cipher_len); wipe_free(aad, (size_t)aad_len); return NULL; }
    const intptr_t written = serein_core_ratchet_decrypt(handle, header, nonce, ciphertext, (size_t)cipher_len, aad, (size_t)aad_len, plaintext, capacity);
    jbyteArray result = written >= 0 && (size_t)written <= capacity ? copy_to_java(env, plaintext, (size_t)written) : NULL;
    wipe_free(header, SEREIN_RATCHET_HEADER_LEN); wipe_free(nonce, 12); wipe_free(ciphertext, (size_t)cipher_len); wipe_free(aad, (size_t)aad_len); wipe_free(plaintext, capacity + 1u);
    return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeRatchet(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    SereinRatchet *handle = (SereinRatchet *)(uintptr_t)raw_handle;
    if (handle != NULL) serein_core_ratchet_free(handle);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEncryptCallMedia(JNIEnv *env, jclass ignored, jlong raw_handle, jbyteArray plaintext_array) {
    (void)ignored;
    SereinCallMediaSession *handle = (SereinCallMediaSession *)(uintptr_t)raw_handle;
    if (handle == NULL || plaintext_array == NULL) return NULL;
    const jsize plaintext_len = (*env)->GetArrayLength(env, plaintext_array);
    if (plaintext_len < 0 || (size_t)plaintext_len > SEREIN_CALL_MEDIA_MAX_VIDEO_FRAME_BYTES) return NULL;
    uint8_t *plaintext = read_array(env, plaintext_array, -1, NULL);
    if (plaintext == NULL) return NULL;
    const size_t capacity = SEREIN_CALL_MEDIA_HEADER_LEN + (size_t)plaintext_len + 32u;
    uint8_t *wire = (uint8_t *)calloc(capacity, 1u);
    if (wire == NULL) { wipe_free(plaintext, (size_t)plaintext_len); return NULL; }
    const intptr_t written = serein_core_call_media_encrypt(handle, plaintext, (size_t)plaintext_len, wire, capacity);
    jbyteArray result = written > 0 && (size_t)written <= capacity ? copy_to_java(env, wire, (size_t)written) : NULL;
    wipe_free(plaintext, (size_t)plaintext_len); wipe_free(wire, capacity);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeDecryptCallMedia(JNIEnv *env, jclass ignored, jlong raw_handle, jbyteArray wire_array) {
    (void)ignored;
    SereinCallMediaSession *handle = (SereinCallMediaSession *)(uintptr_t)raw_handle;
    if (handle == NULL || wire_array == NULL) return NULL;
    const jsize wire_len = (*env)->GetArrayLength(env, wire_array);
    if (wire_len < SEREIN_CALL_MEDIA_HEADER_LEN + 32 || (size_t)wire_len > 2u * 1024u * 1024u) return NULL;
    uint8_t *wire = read_array(env, wire_array, -1, NULL);
    if (wire == NULL) return NULL;
    const uint32_t declared_len = ((uint32_t)wire[65] << 24) | ((uint32_t)wire[66] << 16) | ((uint32_t)wire[67] << 8) | (uint32_t)wire[68];
    if (declared_len > SEREIN_CALL_MEDIA_MAX_VIDEO_FRAME_BYTES) { wipe_free(wire, (size_t)wire_len); return NULL; }
    const size_t capacity = (size_t)declared_len;
    uint8_t *plaintext = (uint8_t *)calloc(capacity + 1u, 1u);
    if (plaintext == NULL) { wipe_free(wire, (size_t)wire_len); return NULL; }
    const intptr_t written = serein_core_call_media_decrypt(handle, wire, (size_t)wire_len, plaintext, capacity);
    jbyteArray result = written >= 0 && (size_t)written <= capacity ? copy_to_java(env, plaintext, (size_t)written) : NULL;
    wipe_free(wire, (size_t)wire_len); wipe_free(plaintext, capacity + 1u);
    return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallMedia(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    SereinCallMediaSession *handle = (SereinCallMediaSession *)(uintptr_t)raw_handle;
    if (handle != NULL) serein_core_call_media_free(handle);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativePacketizeCallFrame(JNIEnv *env, jclass ignored, jbyteArray frame_array, jlong first_object_id) {
    (void)ignored;
    jsize frame_len = 0;
    uint8_t *frame = read_array(env, frame_array, -1, &frame_len);
    if (frame == NULL || frame_len < 101 || frame_len > 2 * 1024 * 1024) {
        wipe_free(frame, frame_len > 0 ? (size_t)frame_len : 0u); return NULL;
    }
    const size_t body_len = (size_t)frame_len - 69u;
    const size_t count = (body_len + 810u) / 811u;
    const size_t capacity = body_len + count * 99u;
    uint8_t *records = (uint8_t *)calloc(capacity, 1u);
    if (records == NULL) { wipe_free(frame, (size_t)frame_len); return NULL; }
    const intptr_t written = serein_core_call_packetize(frame, (size_t)frame_len, (uint64_t)first_object_id, records, capacity);
    jbyteArray result = written >= 0 && (size_t)written <= capacity ? copy_to_java(env, records, (size_t)written) : NULL;
    wipe_free(frame, (size_t)frame_len); wipe_free(records, capacity);
    return result;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewCallPacketReassembler(JNIEnv *env, jclass ignored) {
    (void)env; (void)ignored;
    return (jlong)(uintptr_t)serein_core_call_packet_reassembler_new();
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativePushCallPacket(JNIEnv *env, jclass ignored, jlong raw_handle,
        jbyteArray packet_array, jlong object_id, jlong monotonic_ms) {
    (void)ignored;
    SereinCallPacketReassembler *handle = (SereinCallPacketReassembler *)(uintptr_t)raw_handle;
    jsize packet_len = 0;
    uint8_t *packet = read_array(env, packet_array, -1, &packet_len);
    if (handle == NULL || packet == NULL || packet_len < 90 || packet_len > SEREIN_CALL_PACKET_OBJECT_MAX_BYTES) {
        wipe_free(packet, packet_len > 0 ? (size_t)packet_len : 0u); return NULL;
    }
    const int is_fragment = packet[0] == 'S' && packet[1] == 'C' && packet[2] == 'M' && packet[3] == 'P';
    const uint32_t declared = is_fragment
        ? (((uint32_t)packet[16] << 24) | ((uint32_t)packet[17] << 16) | ((uint32_t)packet[18] << 8) | (uint32_t)packet[19])
        : 0;
    if (!is_fragment || declared < 101 || declared > SEREIN_CALL_PACKET_MAX_FRAME_BYTES || monotonic_ms < 0) {
        wipe_free(packet, (size_t)packet_len); return NULL;
    }
    const size_t capacity = (size_t)declared;
    uint8_t *frame = (uint8_t *)calloc(capacity, 1u);
    if (frame == NULL) { wipe_free(packet, (size_t)packet_len); return NULL; }
    const intptr_t written = serein_core_call_packet_reassembler_push(handle, packet, (size_t)packet_len,
        (uint64_t)object_id, (uint64_t)monotonic_ms, frame, capacity);
    jbyteArray result = written >= 0 && (size_t)written <= capacity ? copy_to_java(env, frame, (size_t)written) : NULL;
    wipe_free(packet, (size_t)packet_len); wipe_free(frame, capacity);
    return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallPacketReassembler(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    SereinCallPacketReassembler *handle = (SereinCallPacketReassembler *)(uintptr_t)raw_handle;
    if (handle != NULL) serein_core_call_packet_reassembler_free(handle);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeBootstrapServerIdentity(JNIEnv *env, jclass ignored, jbyteArray certificate_array) {
    (void)ignored;
    jsize certificate_len = 0;
    uint8_t *certificate = read_array(env, certificate_array, -1, &certificate_len);
    uint8_t pin[SEREIN_SERVER_IDENTITY_PIN_LEN] = {0};
    const uint8_t valid = certificate != NULL && certificate_len >= 160 &&
        (size_t)certificate_len <= SEREIN_SERVER_IDENTITY_CERTIFICATE_MAX_LEN &&
        serein_server_identity_bootstrap(certificate, (size_t)certificate_len, pin, sizeof(pin));
    jbyteArray result = valid ? copy_to_java(env, pin, sizeof(pin)) : NULL;
    wipe_bytes(pin, sizeof(pin));
    wipe_free(certificate, certificate_len > 0 ? (size_t)certificate_len : 0);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeUpdateServerIdentity(JNIEnv *env, jclass ignored,
    jbyteArray certificate_array, jbyteArray pin_array) {
    (void)ignored;
    jsize certificate_len = 0;
    uint8_t *certificate = read_array(env, certificate_array, -1, &certificate_len);
    uint8_t *pin = read_array(env, pin_array, SEREIN_SERVER_IDENTITY_PIN_LEN, NULL);
    const uint8_t valid = certificate != NULL && pin != NULL && certificate_len >= 160 &&
        (size_t)certificate_len <= SEREIN_SERVER_IDENTITY_CERTIFICATE_MAX_LEN &&
        serein_server_identity_update(certificate, (size_t)certificate_len, pin, SEREIN_SERVER_IDENTITY_PIN_LEN);
    jbyteArray result = valid ? copy_to_java(env, pin, SEREIN_SERVER_IDENTITY_PIN_LEN) : NULL;
    wipe_free(certificate, certificate_len > 0 ? (size_t)certificate_len : 0);
    wipe_free(pin, SEREIN_SERVER_IDENTITY_PIN_LEN);
    return result;
}

JNIEXPORT jboolean JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVerifyServerIdentityProof(JNIEnv *env, jclass ignored,
    jbyteArray certificate_array, jbyteArray challenge_array, jbyteArray signature_array) {
    (void)ignored;
    jsize certificate_len = 0, challenge_len = 0, signature_len = 0;
    uint8_t *certificate = read_array(env, certificate_array, -1, &certificate_len);
    uint8_t *challenge = read_array(env, challenge_array, -1, &challenge_len);
    uint8_t *signature = read_array(env, signature_array, -1, &signature_len);
    const uint8_t valid = certificate != NULL && challenge != NULL && signature != NULL &&
        certificate_len >= 160 && (size_t)certificate_len <= SEREIN_SERVER_IDENTITY_CERTIFICATE_MAX_LEN &&
        challenge_len >= 16 && challenge_len <= 64 && signature_len >= 8 && signature_len <= 72 &&
        serein_server_identity_verify_proof(certificate, (size_t)certificate_len,
            challenge, (size_t)challenge_len, signature, (size_t)signature_len);
    wipe_free(certificate, certificate_len > 0 ? (size_t)certificate_len : 0);
    wipe_free(challenge, challenge_len > 0 ? (size_t)challenge_len : 0);
    wipe_free(signature, signature_len > 0 ? (size_t)signature_len : 0);
    return valid ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewCallLifecycle(JNIEnv *env, jclass ignored, jbyteArray call_array, jbyteArray local_array) {
    (void)ignored;
    uint8_t *call = read_array(env, call_array, 16, NULL), *local = read_array(env, local_array, 16, NULL);
    if (!call || !local) { wipe_free(call, 16); wipe_free(local, 16); return 0; }
    SereinCallLifecycle *handle = serein_core_call_lifecycle_new(call, local);
    wipe_free(call, 16); wipe_free(local, 16);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallLifecyclePhase(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return serein_core_call_lifecycle_phase((SereinCallLifecycle *)(uintptr_t)raw_handle);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallLifecycleDevice(JNIEnv *env, jclass ignored, jlong raw_handle, jint operation, jbyteArray device_array) {
    (void)ignored;
    SereinCallLifecycle *handle = (SereinCallLifecycle *)(uintptr_t)raw_handle;
    uint8_t *device = read_array(env, device_array, 16, NULL);
    if (!handle || !device) { wipe_free(device, 16); return -1; }
    const int32_t result = operation == 1
        ? serein_core_call_lifecycle_invite_delivered(handle, device)
        : operation == 2 ? serein_core_call_lifecycle_answer_won(handle, device) : -1;
    wipe_free(device, 16);
    return result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaRejoinTag(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray nonce_array, jbyteArray output_array) {
    (void)ignored;
    SereinCallMediaSession *handle = (SereinCallMediaSession *)(uintptr_t)raw_handle;
    uint8_t *nonce = read_array(env, nonce_array, 32, NULL);
    if (!handle || !nonce || !output_array || (*env)->GetArrayLength(env, output_array) != 32) {
        wipe_free(nonce, 32);
        return -1;
    }
    uint8_t tag[32] = {0};
    int32_t status = serein_core_call_media_rejoin_tag(handle, nonce, tag);
    wipe_free(nonce, 32);
    if (status == 1) {
        (*env)->SetByteArrayRegion(env, output_array, 0, 32, (const jbyte *)tag);
    }
    memset(tag, 0, sizeof(tag));
    return status;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaVerifyRejoin(JNIEnv *env, jclass ignored,
    jlong raw_handle, jbyteArray nonce_array, jbyteArray peer_tag_array) {
    (void)ignored;
    SereinCallMediaSession *handle = (SereinCallMediaSession *)(uintptr_t)raw_handle;
    uint8_t *nonce = read_array(env, nonce_array, 32, NULL);
    uint8_t *peer_tag = read_array(env, peer_tag_array, 32, NULL);
    if (!handle || !nonce || !peer_tag) {
        wipe_free(nonce, 32);
        wipe_free(peer_tag, 32);
        return -1;
    }
    int32_t status = serein_core_call_media_verify_rejoin(handle, nonce, peer_tag);
    wipe_free(nonce, 32);
    wipe_free(peer_tag, 32);
    return status;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallAudioProfile(JNIEnv *env, jclass ignored,
    jint local_platform, jint peer_platform) {
    (void)env; (void)ignored;
    if (local_platform < 0 || local_platform > 255 || peer_platform < 0 || peer_platform > 255) return -1;
    return serein_core_call_audio_profile((uint8_t)local_platform, (uint8_t)peer_platform);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallAudioFrameBytes(JNIEnv *env, jclass ignored, jint profile) {
    (void)env; (void)ignored;
    if (profile < 0 || profile > 0xffff) return -1;
    return (jint)serein_core_call_audio_frame_bytes((uint16_t)profile);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaProfiles(JNIEnv *env, jclass ignored,
    jint local_platform, jint peer_platform, jint local_video_caps, jint peer_video_caps) {
    (void)env; (void)ignored;
    if (local_platform < 0 || local_platform > UINT8_MAX || peer_platform < 0 || peer_platform > UINT8_MAX
        || local_video_caps < 0 || local_video_caps > UINT8_MAX || peer_video_caps < 0 || peer_video_caps > UINT8_MAX) return 0;
    return serein_core_call_media_profiles((uint8_t)local_platform, (uint8_t)peer_platform,
        (uint8_t)local_video_caps, (uint8_t)peer_video_caps);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaAudioProfile(JNIEnv *env, jclass ignored, jint packed) {
    (void)env; (void)ignored;
    return (packed < 0 || packed > UINT16_MAX) ? 0 : serein_core_call_media_audio_profile((uint16_t)packed);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaVideoProfile(JNIEnv *env, jclass ignored, jint packed) {
    (void)env; (void)ignored;
    return (packed < 0 || packed > UINT16_MAX) ? 0 : serein_core_call_media_video_profile((uint16_t)packed);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeEncodeVideoFrame(JNIEnv *env, jclass ignored,
    jint profile, jboolean keyframe, jbyteArray payload_array) {
    (void)ignored;
    if (profile < 1 || profile > UINT8_MAX || payload_array == NULL) return NULL;
    const jsize length = (*env)->GetArrayLength(env, payload_array);
    const size_t limit = profile == SEREIN_VIDEO_PROFILE_H264_BASELINE_AVCC_640X480_15
        ? SEREIN_VIDEO_MAX_H264_ACCESS_UNIT_BYTES : SEREIN_VIDEO_MAX_FRAME_BYTES;
    if (length <= 0 || (size_t)length > limit) return NULL;
    const size_t capacity = (size_t)length + SEREIN_VIDEO_FRAME_HEADER_BYTES;
    uint8_t *payload = read_array(env, payload_array, length, NULL);
    uint8_t *output = payload ? (uint8_t *)malloc(capacity) : NULL;
    intptr_t written = output ? serein_core_video_frame_encode((uint8_t)profile, keyframe != JNI_FALSE,
        payload, (size_t)length, output, capacity) : -1;
    jbyteArray result = written == (intptr_t)capacity ? copy_to_java(env, output, capacity) : NULL;
    wipe_free(payload, (size_t)length);
    wipe_free(output, capacity);
    return result;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewVideoReceiver(JNIEnv *env, jclass ignored, jint profile) {
    (void)env; (void)ignored;
    if (profile < 1 || profile > UINT8_MAX) return 0;
    return (jlong)(uintptr_t)serein_core_video_receive_new((uint8_t)profile);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeAcceptVideoFrame(JNIEnv *env, jclass ignored,
    jlong raw_handle, jbyteArray frame_array) {
    (void)ignored;
    SereinVideoReceive *handle = (SereinVideoReceive *)(uintptr_t)raw_handle;
    if (handle == NULL || frame_array == NULL) return NULL;
    const jsize length = (*env)->GetArrayLength(env, frame_array);
    if (length <= SEREIN_VIDEO_FRAME_HEADER_BYTES
        || (size_t)length > SEREIN_VIDEO_FRAME_HEADER_BYTES + SEREIN_VIDEO_MAX_FRAME_BYTES) return NULL;
    const size_t capacity = (size_t)length - SEREIN_VIDEO_FRAME_HEADER_BYTES;
    uint8_t *frame = read_array(env, frame_array, length, NULL);
    uint8_t *output = frame ? (uint8_t *)malloc(capacity + 1) : NULL;
    size_t payload_len = 0;
    uint8_t keyframe = 0;
    const int32_t status = output ? serein_core_video_receive_accept(handle, frame, (size_t)length,
        &payload_len, &keyframe, output + 1, capacity) : -1;
    jbyteArray result = NULL;
    if (status == 1 && payload_len > 0 && payload_len <= capacity) {
        output[0] = keyframe;
        result = copy_to_java(env, output, payload_len + 1);
    } else if (status == 0) {
        result = (*env)->NewByteArray(env, 0);
    }
    wipe_free(frame, (size_t)length);
    wipe_free(output, capacity + 1);
    return result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVideoDemand(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return serein_core_video_receive_demand((SereinVideoReceive *)(uintptr_t)raw_handle);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeVideoNoteDecodeFailure(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return serein_core_video_receive_note_failure((SereinVideoReceive *)(uintptr_t)raw_handle);
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeVideoReceiver(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_core_video_receive_free((SereinVideoReceive *)(uintptr_t)raw_handle);
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallLifecycleTransition(JNIEnv *env, jclass ignored, jlong raw_handle,
    jint operation, jlong expected_epoch, jlong peer_epoch, jint end_reason, jlong monotonic_ms) {
    (void)env; (void)ignored;
    SereinCallLifecycle *handle = (SereinCallLifecycle *)(uintptr_t)raw_handle;
    if (!handle || monotonic_ms < 0) return -1;
    const uint64_t now = (uint64_t)monotonic_ms;
    if (operation == 0) return serein_core_call_lifecycle_connected_elapsed_ms(handle, now);
    int32_t status = -1;
    switch (operation) {
        case 1: status = serein_core_call_lifecycle_peer_identity_verified(handle); break;
        case 2:
            if (expected_epoch > 0 && peer_epoch > 0)
                status = serein_core_call_lifecycle_epoch_verified(handle, (uint64_t)expected_epoch, (uint64_t)peer_epoch);
            break;
        case 3: status = serein_core_call_lifecycle_layer1_confirmed(handle); break;
        case 4: status = serein_core_call_lifecycle_layer2_confirmed(handle); break;
        case 5: status = serein_core_call_lifecycle_media_ready(handle, now); break;
        case 9: status = serein_core_call_lifecycle_mutual_media_confirmed(handle); break;
        case 6: status = serein_core_call_lifecycle_begin_reconnect(handle, now); break;
        case 8: status = serein_core_call_lifecycle_resume_connected(handle, now); break;
        case 7:
            if (end_reason >= 1 && end_reason <= 8)
                status = serein_core_call_lifecycle_end(handle, (uint8_t)end_reason, now);
            break;
        default: break;
    }
    return status;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallLifecycleMutualMediaReady(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return serein_core_call_lifecycle_mutual_media_ready((const SereinCallLifecycle *)(uintptr_t)raw_handle);
}

/* Mutual media readiness: declare/profile exchange plus the decoded-frame proof.
 * Media keys never cross this boundary; only the public profile and nonces do. */
JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessNew(JNIEnv *env, jclass ignored,
    jint profile, jint sample_rate, jint frame_bytes, jbyteArray nonce_array) {
    (void)ignored;
    if (profile < 1 || profile > 2 || sample_rate <= 0 || sample_rate > 192000
        || frame_bytes <= 0 || frame_bytes > 4096) return 0;
    uint8_t *nonce = read_array(env, nonce_array, 32, NULL);
    if (!nonce) return 0;
    SereinMediaReadiness *handle = serein_core_media_readiness_new(
        (uint8_t)profile, (uint32_t)sample_rate, (uint16_t)frame_bytes, nonce);
    wipe_free(nonce, 32);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessFree(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_core_media_readiness_free((SereinMediaReadiness *)(uintptr_t)raw_handle);
}

static jbyteArray media_readiness_body(JNIEnv *env, SereinMediaReadiness *handle, jint decoded_frames, int declare) {
    uint8_t body[128] = {0};
    const intptr_t written = declare
        ? serein_core_media_readiness_declare_body(handle, body, sizeof(body))
        : serein_core_media_readiness_proof_body(handle, (uint32_t)decoded_frames, body, sizeof(body));
    jbyteArray result = (written > 0 && (size_t)written <= sizeof(body))
        ? copy_to_java(env, body, (size_t)written) : NULL;
    wipe_bytes(body, sizeof(body));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessDeclareBody(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored;
    return media_readiness_body(env, (SereinMediaReadiness *)(uintptr_t)raw_handle, 0, 1);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessProofBody(JNIEnv *env, jclass ignored,
    jlong raw_handle, jint decoded_frames) {
    (void)ignored;
    if (decoded_frames < 1) return NULL;
    return media_readiness_body(env, (SereinMediaReadiness *)(uintptr_t)raw_handle, decoded_frames, 0);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessLocalReady(JNIEnv *env, jclass ignored,
    jlong raw_handle, jboolean encoder_started, jboolean decoder_ready) {
    (void)env; (void)ignored;
    return serein_core_media_readiness_local_ready((SereinMediaReadiness *)(uintptr_t)raw_handle,
        encoder_started == JNI_TRUE ? 1 : 0, decoder_ready == JNI_TRUE ? 1 : 0);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessAccept(JNIEnv *env, jclass ignored,
    jlong raw_handle, jint phase, jbyteArray payload_array) {
    (void)ignored;
    if (phase < 1 || phase > 2) return -1;
    jsize payload_len = 0;
    uint8_t *payload = read_array(env, payload_array, -1, &payload_len);
    if (!payload || payload_len < 1 || payload_len > 200) {
        wipe_free(payload, payload_len > 0 ? (size_t)payload_len : 0);
        return -1;
    }
    const int32_t status = serein_core_media_readiness_accept((SereinMediaReadiness *)(uintptr_t)raw_handle,
        (uint8_t)phase, payload, (size_t)payload_len);
    wipe_free(payload, (size_t)payload_len);
    return status;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessStatus(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return serein_core_media_readiness_status((const SereinMediaReadiness *)(uintptr_t)raw_handle);
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeMediaReadinessNonce(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored;
    uint8_t nonce[32] = {0};
    const intptr_t written = serein_core_media_readiness_nonce(
        (const SereinMediaReadiness *)(uintptr_t)raw_handle, nonce, sizeof(nonce));
    jbyteArray result = written == 32 ? copy_to_java(env, nonce, sizeof(nonce)) : NULL;
    wipe_bytes(nonce, sizeof(nonce));
    return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallLifecycle(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_core_call_lifecycle_free((SereinCallLifecycle *)(uintptr_t)raw_handle);
}

/* Shared Rust native QUIC/MOQT session bridge. Call networking is performed on
 * the app's worker executor; native methods never use HTTP/WebSocket fallback. */
JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeInit(JNIEnv *env, jclass ignored, jobject context) {
    (void)ignored;
    return context == NULL ? -1 : serein_call_client_android_init(env, context);
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeConnect(JNIEnv *env, jclass ignored, jbyteArray config_array) {
    (void)ignored;
    jsize length = 0;
    uint8_t *config = read_array(env, config_array, -1, &length);
    if (config == NULL || length <= 0 || length > 12288) { wipe_free(config, length > 0 ? (size_t)length : 0); return 0; }
    SereinCallClientHandle *handle = serein_call_client_connect(config, (size_t)length);
    wipe_free(config, (size_t)length);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jstring JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeLastError(JNIEnv *env, jclass ignored) {
    (void)ignored;
    const char *error = serein_call_client_last_error();
    return error == NULL ? NULL : (*env)->NewStringUTF(env, error);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeSendControl(JNIEnv *env, jclass ignored, jlong raw_handle, jbyteArray wire_array) {
    (void)ignored;
    jsize length = 0;
    uint8_t *wire = read_array(env, wire_array, -1, &length);
    if (raw_handle == 0 || wire == NULL || length <= 0 || length > 45 * 1024) { wipe_free(wire, length > 0 ? (size_t)length : 0); return -1; }
    const int32_t result = serein_call_client_send_control((SereinCallClientHandle *)(uintptr_t)raw_handle, wire, (size_t)length);
    wipe_free(wire, (size_t)length);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeSendTrackRequest(JNIEnv *env, jclass ignored, jlong raw_handle,
        jint operation, jbyteArray call_id_array, jlong membership_epoch, jbyteArray track_device_array,
        jbyteArray peer_device_array, jint media_kind, jlong track_alias) {
    (void)ignored;
    jsize call_len=0, track_len=0, peer_len=0;
    uint8_t *call_id=read_array(env,call_id_array,16,&call_len);
    uint8_t *track_device=read_array(env,track_device_array,16,&track_len);
    uint8_t *peer_device=read_array(env,peer_device_array,16,&peer_len);
    if(raw_handle==0||call_id==NULL||track_device==NULL||peer_device==NULL||membership_epoch<=0||track_alias<0||operation<1||operation>2||media_kind<1||media_kind>2){
        wipe_free(call_id,call_len>0?(size_t)call_len:0);wipe_free(track_device,track_len>0?(size_t)track_len:0);wipe_free(peer_device,peer_len>0?(size_t)peer_len:0);return -1;
    }
    int32_t result=serein_call_client_send_track_request((SereinCallClientHandle *)(uintptr_t)raw_handle,
        (uint8_t)operation,call_id,(size_t)call_len,(uint64_t)membership_epoch,track_device,(size_t)track_len,
        peer_device,(size_t)peer_len,(uint8_t)media_kind,(uint64_t)track_alias);
    wipe_free(call_id,(size_t)call_len);wipe_free(track_device,(size_t)track_len);wipe_free(peer_device,(size_t)peer_len);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeClearCallTracks(JNIEnv *env,jclass ignored,jlong raw_handle,jbyteArray call_id_array){
    (void)ignored;jsize length=0;uint8_t *call_id=read_array(env,call_id_array,16,&length);
    if(raw_handle==0||call_id==NULL){wipe_free(call_id,length>0?(size_t)length:0);return -1;}
    int32_t result=serein_call_client_clear_call_tracks((SereinCallClientHandle *)(uintptr_t)raw_handle,call_id,(size_t)length);
    wipe_free(call_id,(size_t)length);return (jint)result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeSendRoomTrackRequest(JNIEnv *env, jclass ignored, jlong raw_handle,
        jint operation, jbyteArray call_id_array, jlong membership_epoch, jbyteArray track_device_array,
        jint media_kind, jint codec_profile, jlong track_alias) {
    (void)ignored;
    jsize call_len=0, track_len=0;
    uint8_t *call_id=read_array(env,call_id_array,16,&call_len);
    uint8_t *track_device=read_array(env,track_device_array,16,&track_len);
    if(raw_handle==0||call_id==NULL||track_device==NULL||membership_epoch<=0||track_alias<0||operation<1||operation>2||media_kind<1||media_kind>2||codec_profile<1||codec_profile>2){
        wipe_free(call_id,call_len>0?(size_t)call_len:0);wipe_free(track_device,track_len>0?(size_t)track_len:0);return -1;
    }
    int32_t result=serein_call_client_send_room_track_request((SereinCallClientHandle *)(uintptr_t)raw_handle,
        (uint8_t)operation,call_id,(size_t)call_len,(uint64_t)membership_epoch,track_device,(size_t)track_len,
        (uint8_t)media_kind,(uint16_t)codec_profile,(uint64_t)track_alias);
    wipe_free(call_id,(size_t)call_len);wipe_free(track_device,(size_t)track_len);
    return (jint)result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeSendMediaObject(JNIEnv *env,jclass ignored,jlong raw_handle,
        jlong track_alias,jlong group_id,jlong object_id,jbyteArray payload_array){
    (void)ignored;
    if(raw_handle==0||payload_array==NULL||track_alias<=0||group_id<=0||object_id<0)return -1;
    jsize requested=(*env)->GetArrayLength(env,payload_array);
    if(requested<=0||requested>948)return -1;
    jsize length=0;uint8_t *payload=read_array(env,payload_array,requested,&length);
    if(payload==NULL||length<=0||length>948){wipe_free(payload,length>0?(size_t)length:0);return -1;}
    int32_t result=serein_call_client_send_media_object((SereinCallClientHandle *)(uintptr_t)raw_handle,
        (uint64_t)track_alias,(uint64_t)group_id,(uint64_t)object_id,payload,(size_t)length);
    wipe_free(payload,(size_t)length);return (jint)result;
}

JNIEXPORT jstring JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativePoll(JNIEnv *env, jclass ignored, jlong raw_handle, jlong timeout_ms) {
    (void)ignored;
    if (raw_handle == 0 || timeout_ms < 0 || timeout_ms > 500) return NULL;
    char *json = serein_call_client_poll_json((SereinCallClientHandle *)(uintptr_t)raw_handle, (uint64_t)timeout_ms);
    if (json == NULL) return NULL;
    jstring result = (*env)->NewStringUTF(env, json);
    serein_call_client_string_free(json);
    return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCallNativeTransport_nativeClose(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_call_client_close((SereinCallClientHandle *)(uintptr_t)raw_handle);
}

/* Public media-object track framing and validation are shared Rust operations. */
JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFrameMediaObjects(JNIEnv *env, jclass ignored,
    jbyteArray frame_array, jlong first_id, jint media_kind, jbyteArray call_array, jlong epoch, jbyteArray sender_array) {
    (void)ignored; jsize frame_len = 0;
    uint8_t *frame = read_array(env, frame_array, -1, &frame_len);
    uint8_t *call = read_array(env, call_array, 16, NULL), *sender = read_array(env, sender_array, 16, NULL);
    jbyteArray result = NULL; uint8_t *records = NULL, *objects = NULL; size_t cap = 0, object_cap = 0;
    if (!frame || !call || !sender || frame_len < 101 || frame_len > 2 * 1024 * 1024 || first_id < 0
        || epoch <= 0 || media_kind < 1 || media_kind > 2) goto done;
    size_t body = (size_t)frame_len - 69u, count = (body + 810u) / 811u;
    cap = body + count * 99u; object_cap = cap + count * 46u;
    records = (uint8_t *)calloc(cap, 1); objects = (uint8_t *)calloc(object_cap, 1);
    if (!records || !objects) goto done;
    intptr_t n = serein_core_call_packetize(frame, (size_t)frame_len, (uint64_t)first_id, records, cap);
    if (n <= 0) goto done;
    intptr_t written = serein_core_call_media_objects_encode(records, (size_t)n, (uint8_t)media_kind, call, (uint64_t)epoch, sender, objects, object_cap);
    if (written > 0 && (size_t)written <= object_cap) result = copy_to_java(env, objects, (size_t)written);
done:
    wipe_free(frame, frame_len > 0 ? (size_t)frame_len : 0); wipe_free(call, 16); wipe_free(sender, 16);
    wipe_free(records, cap); wipe_free(objects, object_cap); return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeExtractMediaObject(JNIEnv *env, jclass ignored,
    jbyteArray object_array, jint media_kind, jbyteArray call_array, jlong epoch, jbyteArray sender_array) {
    (void)ignored; jsize size = 0;
    uint8_t *object = read_array(env, object_array, -1, &size);
    uint8_t *call = read_array(env, call_array, 16, NULL), *sender = read_array(env, sender_array, 16, NULL);
    uint8_t output[900] = {0}; jbyteArray result = NULL;
    if (object && call && sender && size > 0 && size <= 946 && epoch > 0 && media_kind >= 1 && media_kind <= 2) {
        intptr_t n = serein_core_call_media_object_extract(object, (size_t)size, (uint8_t)media_kind, call, (uint64_t)epoch, sender, output, sizeof(output));
        if (n > 0 && n <= 900) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(object, size > 0 ? (size_t)size : 0); wipe_free(call, 16); wipe_free(sender, 16);
    wipe_bytes(output, sizeof(output)); return result;
}

/* Staged endpoint sender-key room runtime. See serein_core.h for the contract. */
JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewCallRoom(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jbyteArray local_array, jlong epoch, jbyteArray commitment_array) {
    (void)ignored;
    if (epoch <= 0) return 0;
    uint8_t *call = read_array(env, call_array, 16, NULL);
    uint8_t *local = read_array(env, local_array, 16, NULL);
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    SereinRoomMediaRuntime *room = call && local && commitment
        ? serein_core_call_room_new(call, local, (uint64_t)epoch, commitment) : NULL;
    wipe_free(call, 16); wipe_free(local, 16); wipe_free(commitment, 32);
    return (jlong)(uintptr_t)room;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomTip(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    if (room == NULL) return NULL;
    uint64_t epoch = 0; uint8_t commitment[32] = {0};
    if (serein_core_call_room_tip(room, &epoch, commitment) != 1) return NULL;
    uint8_t packed[40];
    for (size_t i = 0; i < 8; ++i) packed[i] = (uint8_t)(epoch >> (56u - 8u * (unsigned)i));
    memcpy(packed + 8, commitment, 32);
    return copy_to_java(env, packed, sizeof(packed));
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomStage(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray candidate_array, jbyteArray pin_block_array, jbyteArray layer1_array, jbyteArray layer2_array) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    jsize candidate_len = 0, pin_len = 0;
    uint8_t *candidate = read_array(env, candidate_array, -1, &candidate_len);
    uint8_t *pins = read_array(env, pin_block_array, -1, &pin_len);
    uint8_t *layer1 = read_array(env, layer1_array, 32, NULL);
    uint8_t *layer2 = read_array(env, layer2_array, 32, NULL);
    uint8_t packed[40] = {0}; uint64_t epoch = 0; jbyteArray result = NULL;
    if (room && candidate && pins && layer1 && layer2 && candidate_len > 0 && candidate_len <= 8192
        && pin_len > 0 && pin_len <= (jsize)(1 + 8 * 81)) {
        if (serein_core_call_room_stage(room, candidate, (size_t)candidate_len, pins, (size_t)pin_len,
            layer1, layer2, &epoch, packed + 8) == 1) {
            for (size_t i = 0; i < 8; ++i) packed[i] = (uint8_t)(epoch >> (56u - 8u * (unsigned)i));
            result = copy_to_java(env, packed, sizeof(packed));
        }
    }
    wipe_free(candidate, candidate_len > 0 ? (size_t)candidate_len : 0);
    wipe_free(pins, pin_len > 0 ? (size_t)pin_len : 0);
    wipe_free(layer1, 32); wipe_free(layer2, 32); wipe_bytes(packed, sizeof(packed));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomWrapFor(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray peer_array, jlong handshake_handle, jbyteArray nonce1_array, jbyteArray nonce2_array) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    SereinEstablishedCallHandshake *pair = (SereinEstablishedCallHandshake *)(uintptr_t)handshake_handle;
    uint8_t *peer = read_array(env, peer_array, 16, NULL);
    uint8_t *nonce1 = read_array(env, nonce1_array, 12, NULL);
    uint8_t *nonce2 = read_array(env, nonce2_array, 12, NULL);
    uint8_t envelope[SEREIN_CALL_ROOM_SEALED_KEYS_BYTES] = {0};
    jbyteArray result = NULL;
    if (room && pair && peer && nonce1 && nonce2
        && serein_core_call_room_wrap_for(room, peer, pair, nonce1, nonce2, envelope, sizeof(envelope)) == (intptr_t)sizeof(envelope)) {
        result = copy_to_java(env, envelope, sizeof(envelope));
    }
    wipe_free(peer, 16); wipe_free(nonce1, 12); wipe_free(nonce2, 12);
    wipe_bytes(envelope, sizeof(envelope));
    return result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomInstallFrom(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray peer_array, jlong handshake_handle, jbyteArray envelope_array) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    SereinEstablishedCallHandshake *pair = (SereinEstablishedCallHandshake *)(uintptr_t)handshake_handle;
    uint8_t *peer = read_array(env, peer_array, 16, NULL);
    uint8_t *envelope = read_array(env, envelope_array, SEREIN_CALL_ROOM_SEALED_KEYS_BYTES, NULL);
    int32_t status = room && pair && peer && envelope
        ? serein_core_call_room_install_from(room, peer, pair, envelope, SEREIN_CALL_ROOM_SEALED_KEYS_BYTES) : -1;
    wipe_free(peer, 16); wipe_free(envelope, SEREIN_CALL_ROOM_SEALED_KEYS_BYTES);
    return (jint)status;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomReadySigningBytes(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    uint8_t output[SEREIN_CALL_ROOM_SIGNING_BYTES] = {0};
    jbyteArray result = NULL;
    if (room) {
        intptr_t n = serein_core_call_room_ready_signing_bytes(room, output, sizeof(output));
        if (n > 0 && n <= (intptr_t)sizeof(output)) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_bytes(output, sizeof(output)); return result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomAbort(JNIEnv *env, jclass ignored, jlong raw_handle,
    jlong epoch, jbyteArray commitment_array) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    int32_t status = room && commitment
        ? serein_core_call_room_abort(room, (uint64_t)epoch, commitment) : -1;
    wipe_free(commitment, 32); return (jint)status;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCommit(JNIEnv *env, jclass ignored, jlong raw_handle,
    jlong epoch, jbyteArray commitment_array, jbyteArray proof_block_array) {
    (void)ignored;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    jsize proof_len = 0;
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    uint8_t *proofs = read_array(env, proof_block_array, -1, &proof_len);
    int32_t status = room && commitment && proofs && proof_len > 0 && proof_len <= (jsize)(1 + 8 * 80)
        ? serein_core_call_room_commit(room, (uint64_t)epoch, commitment, proofs, (size_t)proof_len) : -1;
    wipe_free(commitment, 32); wipe_free(proofs, proof_len > 0 ? (size_t)proof_len : 0);
    return (jint)status;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomP256FixedSignature(JNIEnv *env, jclass ignored,
    jbyteArray der_array) {
    (void)ignored; jsize der_len = 0;
    uint8_t *der = read_array(env, der_array, -1, &der_len);
    uint8_t fixed[64] = {0}; jbyteArray result = NULL;
    if (der && der_len >= 8 && der_len <= 72
        && serein_core_call_room_p256_fixed_signature(der, (size_t)der_len, fixed) == 1) {
        result = copy_to_java(env, fixed, sizeof(fixed));
    }
    wipe_free(der, der_len > 0 ? (size_t)der_len : 0);
    wipe_bytes(fixed, sizeof(fixed));
    return result;
}

/* Room-control wire helpers. Bodies are canonical version/phase-prefixed bytes;
 * roster/route/proof blocks follow the packed layouts documented in serein_core.h. */
JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCandidateEncode(JNIEnv *env, jclass ignored,
    jlong predecessor_epoch, jbyteArray predecessor_commitment_array, jlong target_epoch,
    jbyteArray roster_block_array, jbyteArray route_block_array) {
    (void)ignored; jsize roster_len = 0, route_len = 0;
    if (predecessor_epoch <= 0 || target_epoch <= predecessor_epoch) return NULL;
    uint8_t *predecessor = read_array(env, predecessor_commitment_array, 32, NULL);
    uint8_t *roster = read_array(env, roster_block_array, -1, &roster_len);
    uint8_t *routes = read_array(env, route_block_array, -1, &route_len);
    uint8_t *output = (uint8_t *)calloc(8192, 1u);
    jbyteArray result = NULL;
    if (predecessor && roster && routes && output && roster_len > 0 && route_len > 0) {
        intptr_t n = serein_core_call_room_candidate_encode((uint64_t)predecessor_epoch, predecessor,
            (uint64_t)target_epoch, roster, (size_t)roster_len, routes, (size_t)route_len, output, 8192);
        if (n > 0 && n <= 8192) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(predecessor, 32); wipe_free(roster, roster_len > 0 ? (size_t)roster_len : 0);
    wipe_free(routes, route_len > 0 ? (size_t)route_len : 0); wipe_free(output, 8192);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomBootstrapCommitment(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jlong epoch, jbyteArray roster_block_array) {
    (void)ignored; jsize roster_len = 0;
    if (epoch <= 0) return NULL;
    uint8_t *call = read_array(env, call_array, 16, NULL);
    uint8_t *roster = read_array(env, roster_block_array, -1, &roster_len);
    uint8_t commitment[32] = {0}; jbyteArray result = NULL;
    if (call && roster && roster_len > 0
        && serein_core_call_room_bootstrap_commitment(call, (uint64_t)epoch, roster, (size_t)roster_len, commitment) == 1) {
        result = copy_to_java(env, commitment, sizeof(commitment));
    }
    wipe_free(call, 16); wipe_free(roster, roster_len > 0 ? (size_t)roster_len : 0);
    wipe_bytes(commitment, sizeof(commitment));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomKeyEnvelopeEncode(JNIEnv *env, jclass ignored,
    jlong target_epoch, jbyteArray commitment_array, jbyteArray sender_array, jbyteArray envelope_array) {
    (void)ignored;
    if (target_epoch <= 0) return NULL;
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    uint8_t *sender = read_array(env, sender_array, 16, NULL);
    uint8_t *envelope = read_array(env, envelope_array, SEREIN_CALL_ROOM_SEALED_KEYS_BYTES, NULL);
    uint8_t output[256] = {0}; jbyteArray result = NULL;
    if (commitment && sender && envelope) {
        intptr_t n = serein_core_call_room_key_envelope_encode((uint64_t)target_epoch, commitment, sender, envelope, output, sizeof(output));
        if (n > 0 && n <= (intptr_t)sizeof(output)) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(commitment, 32); wipe_free(sender, 16); wipe_free(envelope, SEREIN_CALL_ROOM_SEALED_KEYS_BYTES);
    wipe_bytes(output, sizeof(output));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomReadyEncode(JNIEnv *env, jclass ignored,
    jlong target_epoch, jbyteArray commitment_array, jbyteArray signature_array) {
    (void)ignored;
    if (target_epoch <= 0) return NULL;
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    uint8_t *signature = read_array(env, signature_array, 64, NULL);
    uint8_t output[128] = {0}; jbyteArray result = NULL;
    if (commitment && signature) {
        intptr_t n = serein_core_call_room_ready_encode((uint64_t)target_epoch, commitment, signature, output, sizeof(output));
        if (n > 0 && n <= (intptr_t)sizeof(output)) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(commitment, 32); wipe_free(signature, 64); wipe_bytes(output, sizeof(output));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCommitEncode(JNIEnv *env, jclass ignored,
    jlong predecessor_epoch, jbyteArray predecessor_commitment_array, jlong target_epoch, jbyteArray target_commitment_array) {
    (void)ignored;
    if (predecessor_epoch <= 0 || target_epoch <= predecessor_epoch) return NULL;
    uint8_t *predecessor = read_array(env, predecessor_commitment_array, 32, NULL);
    uint8_t *target = read_array(env, target_commitment_array, 32, NULL);
    uint8_t output[128] = {0}; jbyteArray result = NULL;
    if (predecessor && target) {
        intptr_t n = serein_core_call_room_commit_encode((uint64_t)predecessor_epoch, predecessor,
            (uint64_t)target_epoch, target, output, sizeof(output));
        if (n > 0 && n <= (intptr_t)sizeof(output)) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(predecessor, 32); wipe_free(target, 32); wipe_bytes(output, sizeof(output));
    return result;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomControlPhase(JNIEnv *env, jclass ignored, jbyteArray body_array) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    int32_t phase = body && body_len > 0 && body_len <= 8192
        ? serein_core_call_room_control_phase(body, (size_t)body_len) : -1;
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0);
    return (jint)phase;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCandidateInspect(JNIEnv *env, jclass ignored, jbyteArray body_array) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint64_t target_epoch = 0, predecessor_epoch = 0;
    uint8_t predecessor_commitment[32] = {0}, roster_count = 0, route_count = 0;
    /* target epoch (8) | predecessor epoch (8) | predecessor commitment (32) |
     * roster count (1) | route count (1) = 50 bytes. */
    uint8_t packed[50] = {0}; jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192
        && serein_core_call_room_candidate_inspect(body, (size_t)body_len, &target_epoch,
            &predecessor_epoch, predecessor_commitment, &roster_count, &route_count) == 1) {
        for (size_t i = 0; i < 8; ++i) {
            packed[i] = (uint8_t)(target_epoch >> (56u - 8u * (unsigned)i));
            packed[8 + i] = (uint8_t)(predecessor_epoch >> (56u - 8u * (unsigned)i));
        }
        memcpy(packed + 16, predecessor_commitment, 32);
        packed[48] = roster_count; packed[49] = route_count;
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0);
    wipe_bytes(predecessor_commitment, sizeof(predecessor_commitment));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCandidateRosterCopy(JNIEnv *env, jclass ignored,
    jbyteArray body_array, jint index) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint8_t account[16] = {0}, device[16] = {0}, fingerprint[32] = {0}, packed[64]; jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192 && index >= 0 && index <= 255
        && serein_core_call_room_candidate_roster_copy(body, (size_t)body_len, (uint8_t)index, account, device, fingerprint) == 1) {
        memcpy(packed, account, 16); memcpy(packed + 16, device, 16); memcpy(packed + 32, fingerprint, 32);
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0); wipe_bytes(packed, sizeof(packed));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCandidateRouteMeta(JNIEnv *env, jclass ignored,
    jbyteArray body_array, jint index) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint8_t sender[16] = {0}, kind = 0, recipients = 0; uint16_t profile = 0; uint8_t packed[20] = {0};
    jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192 && index >= 0 && index <= 255
        && serein_core_call_room_candidate_route_meta(body, (size_t)body_len, (uint8_t)index, sender, &kind, &profile, &recipients) == 1) {
        memcpy(packed, sender, 16); packed[16] = kind; packed[17] = (uint8_t)(profile >> 8); packed[18] = (uint8_t)profile; packed[19] = recipients;
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0); return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCandidateRouteRecipientCopy(JNIEnv *env, jclass ignored,
    jbyteArray body_array, jint route_index, jint recipient_index) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint8_t device[16] = {0}; jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192 && route_index >= 0 && route_index <= 255
        && recipient_index >= 0 && recipient_index <= 255
        && serein_core_call_room_candidate_route_recipient_copy(body, (size_t)body_len,
            (uint8_t)route_index, (uint8_t)recipient_index, device) == 1) {
        result = copy_to_java(env, device, sizeof(device));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0); wipe_bytes(device, sizeof(device));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomKeyEnvelopeInspect(JNIEnv *env, jclass ignored, jbyteArray body_array) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint64_t epoch = 0; uint8_t commitment[32] = {0}, sender[16] = {0}, packed[56] = {0}; jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192
        && serein_core_call_room_key_envelope_inspect(body, (size_t)body_len, &epoch, commitment, sender) == 1) {
        for (size_t i = 0; i < 8; ++i) packed[i] = (uint8_t)(epoch >> (56u - 8u * (unsigned)i));
        memcpy(packed + 8, commitment, 32); memcpy(packed + 40, sender, 16);
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0);
    wipe_bytes(commitment, sizeof(commitment)); wipe_bytes(sender, sizeof(sender));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomReadyInspect(JNIEnv *env, jclass ignored, jbyteArray body_array) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint64_t epoch = 0; uint8_t commitment[32] = {0}, signature[64] = {0}, packed[104] = {0}; jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192
        && serein_core_call_room_ready_inspect(body, (size_t)body_len, &epoch, commitment, signature) == 1) {
        for (size_t i = 0; i < 8; ++i) packed[i] = (uint8_t)(epoch >> (56u - 8u * (unsigned)i));
        memcpy(packed + 8, commitment, 32); memcpy(packed + 40, signature, 64);
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0);
    wipe_bytes(commitment, sizeof(commitment)); wipe_bytes(signature, sizeof(signature));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomCommitInspect(JNIEnv *env, jclass ignored, jbyteArray body_array) {
    (void)ignored; jsize body_len = 0;
    uint8_t *body = read_array(env, body_array, -1, &body_len);
    uint64_t predecessor_epoch = 0, target_epoch = 0;
    uint8_t predecessor_commitment[32] = {0}, target_commitment[32] = {0}, packed[80] = {0};
    jbyteArray result = NULL;
    if (body && body_len > 0 && body_len <= 8192
        && serein_core_call_room_commit_inspect(body, (size_t)body_len, &predecessor_epoch,
            predecessor_commitment, &target_epoch, target_commitment) == 1) {
        for (size_t i = 0; i < 8; ++i) {
            packed[i] = (uint8_t)(predecessor_epoch >> (56u - 8u * (unsigned)i));
            packed[40 + i] = (uint8_t)(target_epoch >> (56u - 8u * (unsigned)i));
        }
        memcpy(packed + 8, predecessor_commitment, 32); memcpy(packed + 48, target_commitment, 32);
        result = copy_to_java(env, packed, sizeof(packed));
    }
    wipe_free(body, body_len > 0 ? (size_t)body_len : 0);
    wipe_bytes(predecessor_commitment, sizeof(predecessor_commitment));
    wipe_bytes(target_commitment, sizeof(target_commitment));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomSealForSignature(JNIEnv *env, jclass ignored, jlong raw_handle,
    jint media_kind, jint codec_profile, jbyteArray plaintext_array) {
    (void)ignored; jsize plain_len = 0;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    uint8_t *plain = read_array(env, plaintext_array, -1, &plain_len);
    if (!room || !plain || plain_len <= 0 || plain_len > 2 * 1024 * 1024) {
        wipe_free(plain, plain_len > 0 ? (size_t)plain_len : 0); return NULL;
    }
    const size_t sealed_cap = (size_t)plain_len + 88u + 32u;
    const size_t signing_cap = SEREIN_CALL_ROOM_SIGNING_BYTES;
    uint8_t *sealed = (uint8_t *)calloc(sealed_cap, 1u);
    uint8_t *signing = (uint8_t *)calloc(signing_cap, 1u);
    jbyteArray result = NULL;
    if (sealed && signing) {
        intptr_t written = serein_core_call_room_seal_for_signature(room, (uint8_t)media_kind, (uint16_t)codec_profile,
            plain, (size_t)plain_len, sealed, sealed_cap, signing, signing_cap);
        if (written > 0 && (size_t)written <= sealed_cap) {
            const size_t total = (size_t)written + signing_cap + 4u;
            uint8_t *packed = (uint8_t *)calloc(total, 1u);
            if (packed) {
                packed[0] = (uint8_t)((size_t)written >> 24); packed[1] = (uint8_t)((size_t)written >> 16);
                packed[2] = (uint8_t)((size_t)written >> 8); packed[3] = (uint8_t)(size_t)written;
                memcpy(packed + 4, sealed, (size_t)written);
                memcpy(packed + 4 + (size_t)written, signing, signing_cap);
                result = copy_to_java(env, packed, total);
                wipe_free(packed, total);
            }
        }
    }
    wipe_free(plain, (size_t)plain_len); wipe_free(sealed, sealed_cap); wipe_free(signing, signing_cap);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomAttachSignature(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray sealed_array, jbyteArray signature_array) {
    (void)ignored; jsize sealed_len = 0, signature_len = 0;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    uint8_t *sealed = read_array(env, sealed_array, -1, &sealed_len);
    uint8_t *signature = read_array(env, signature_array, -1, &signature_len);
    if (!room || !sealed || !signature || sealed_len <= 120 || sealed_len > 2 * 1024 * 1024
        || signature_len < 8 || signature_len > 72) {
        wipe_free(sealed, sealed_len > 0 ? (size_t)sealed_len : 0);
        wipe_free(signature, signature_len > 0 ? (size_t)signature_len : 0); return NULL;
    }
    const size_t capacity = (size_t)sealed_len + (size_t)signature_len + 2u;
    uint8_t *output = (uint8_t *)calloc(capacity, 1u);
    jbyteArray result = NULL;
    if (output) {
        intptr_t written = serein_core_call_room_attach_signature(room, sealed, (size_t)sealed_len,
            signature, (size_t)signature_len, output, capacity);
        if (written > 0 && (size_t)written <= capacity) result = copy_to_java(env, output, (size_t)written);
    }
    wipe_free(sealed, (size_t)sealed_len); wipe_free(signature, (size_t)signature_len); wipe_free(output, capacity);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomOpen(JNIEnv *env, jclass ignored, jlong raw_handle,
    jint media_kind, jint codec_profile, jbyteArray sender_array, jbyteArray frame_array) {
    (void)ignored; jsize frame_len = 0;
    SereinRoomMediaRuntime *room = (SereinRoomMediaRuntime *)(uintptr_t)raw_handle;
    uint8_t *sender = read_array(env, sender_array, 16, NULL);
    uint8_t *frame = read_array(env, frame_array, -1, &frame_len);
    if (!room || !sender || !frame || frame_len < 90 || frame_len > 2 * 1024 * 1024) {
        wipe_free(sender, 16); wipe_free(frame, frame_len > 0 ? (size_t)frame_len : 0); return NULL;
    }
    const size_t signature_len = (size_t)frame[1];
    if (frame_len < 2 + signature_len + 88) {
        wipe_free(sender, 16); wipe_free(frame, (size_t)frame_len); return NULL;
    }
    const uint8_t *header = frame + 2 + signature_len;
    const size_t declared = ((size_t)header[84] << 24) | ((size_t)header[85] << 16)
        | ((size_t)header[86] << 8) | (size_t)header[87];
    if (declared == 0 || declared > 2 * 1024 * 1024) {
        wipe_free(sender, 16); wipe_free(frame, (size_t)frame_len); return NULL;
    }
    uint8_t *output = (uint8_t *)calloc(declared, 1u);
    jbyteArray result = NULL;
    if (output) {
        intptr_t written = serein_core_call_room_open(room, (uint8_t)media_kind, (uint16_t)codec_profile,
            sender, frame, (size_t)frame_len, output, declared);
        if (written >= 0 && (size_t)written <= declared) result = copy_to_java(env, output, (size_t)written);
    }
    wipe_free(sender, 16); wipe_free(frame, (size_t)frame_len); wipe_free(output, declared);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFrameRoomMediaObjects(JNIEnv *env, jclass ignored,
    jbyteArray frame_array, jlong first_id, jint media_kind, jint codec_profile,
    jbyteArray call_array, jlong epoch, jbyteArray sender_array) {
    (void)ignored; jsize frame_len = 0;
    uint8_t *frame = read_array(env, frame_array, -1, &frame_len);
    uint8_t *call = read_array(env, call_array, 16, NULL), *sender = read_array(env, sender_array, 16, NULL);
    jbyteArray result = NULL; uint8_t *records = NULL, *objects = NULL; size_t cap = 0, object_cap = 0;
    if (!frame || !call || !sender || frame_len <= 120 || frame_len > 2 * 1024 * 1024 || first_id < 0
        || epoch <= 0 || media_kind < 1 || media_kind > 2 || codec_profile < 1 || codec_profile > 2) goto done;
    size_t sig_len = (size_t)frame[1];
    if (sig_len < 8u || sig_len > 72u || (size_t)frame_len <= 90u + sig_len) goto done;
    size_t body = (size_t)frame_len - 2u - sig_len - 88u;
    size_t count = (body + 718u) / 719u;
    if (count == 0u || count > 65535u) goto done;
    cap = body + count * (119u + sig_len); object_cap = cap + count * 48u;
    records = (uint8_t *)calloc(cap, 1); objects = (uint8_t *)calloc(object_cap, 1);
    if (!records || !objects) goto done;
    intptr_t n = serein_core_call_room_packetize(frame, (size_t)frame_len, (uint64_t)first_id, records, cap);
    if (n <= 0) goto done;
    intptr_t written = serein_core_call_room_media_objects_encode(records, (size_t)n, (uint8_t)media_kind,
        (uint16_t)codec_profile, call, (uint64_t)epoch, sender, objects, object_cap);
    if (written > 0 && (size_t)written <= object_cap) result = copy_to_java(env, objects, (size_t)written);
done:
    wipe_free(frame, frame_len > 0 ? (size_t)frame_len : 0); wipe_free(call, 16); wipe_free(sender, 16);
    wipe_free(records, cap); wipe_free(objects, object_cap); return result;
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativeExtractRoomMediaObject(JNIEnv *env, jclass ignored,
    jbyteArray object_array, jint media_kind, jint codec_profile,
    jbyteArray call_array, jlong epoch, jbyteArray sender_array) {
    (void)ignored; jsize size = 0;
    uint8_t *object = read_array(env, object_array, -1, &size);
    uint8_t *call = read_array(env, call_array, 16, NULL), *sender = read_array(env, sender_array, 16, NULL);
    uint8_t output[900] = {0}; jbyteArray result = NULL;
    if (object && call && sender && size > 48 && size <= 948 && epoch > 0
        && media_kind >= 1 && media_kind <= 2 && codec_profile >= 1 && codec_profile <= 2) {
        intptr_t n = serein_core_call_room_media_object_extract(object, (size_t)size, (uint8_t)media_kind,
            (uint16_t)codec_profile, call, (uint64_t)epoch, sender, output, sizeof(output));
        if (n > 0 && n <= 900) result = copy_to_java(env, output, (size_t)n);
    }
    wipe_free(object, size > 0 ? (size_t)size : 0); wipe_free(call, 16); wipe_free(sender, 16);
    wipe_bytes(output, sizeof(output)); return result;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewRoomPacketReassembler(JNIEnv *env, jclass ignored) {
    (void)env; (void)ignored;
    return (jlong)(uintptr_t)serein_core_call_room_packet_reassembler_new();
}

JNIEXPORT jbyteArray JNICALL
Java_io_serein_chat_SereinCoreNative_nativePushRoomPacket(JNIEnv *env, jclass ignored, jlong raw_handle,
    jbyteArray packet_array, jlong object_id, jlong monotonic_ms) {
    (void)ignored;
    SereinRoomPacketReassembler *handle = (SereinRoomPacketReassembler *)(uintptr_t)raw_handle;
    jsize packet_len = 0;
    uint8_t *packet = read_array(env, packet_array, -1, &packet_len);
    if (!handle || !packet || packet_len < 21 || packet_len > 900 || object_id < 0 || monotonic_ms < 0
        || packet[0] != 'S' || packet[1] != 'R' || packet[2] != 'G' || packet[3] != 'P') {
        wipe_free(packet, packet_len > 0 ? (size_t)packet_len : 0u); return NULL;
    }
    uint32_t declared = ((uint32_t)packet[16] << 24) | ((uint32_t)packet[17] << 16)
        | ((uint32_t)packet[18] << 8) | (uint32_t)packet[19];
    if (declared == 0u || declared > 2u * 1024u * 1024u) {
        wipe_free(packet, (size_t)packet_len); return NULL;
    }
    const size_t capacity = (size_t)declared;
    uint8_t *frame = (uint8_t *)calloc(capacity, 1u);
    if (!frame) { wipe_free(packet, (size_t)packet_len); return NULL; }
    intptr_t written = serein_core_call_room_packet_reassembler_push(handle, packet, (size_t)packet_len,
        (uint64_t)object_id, (uint64_t)monotonic_ms, frame, capacity);
    jbyteArray result = written >= 0 && (size_t)written <= capacity ? copy_to_java(env, frame, (size_t)written) : NULL;
    wipe_free(packet, (size_t)packet_len); wipe_free(frame, capacity); return result;
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeRoomPacketReassembler(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_core_call_room_packet_reassembler_free((SereinRoomPacketReassembler *)(uintptr_t)raw_handle);
}

JNIEXPORT void JNICALL
Java_io_serein_chat_SereinCoreNative_nativeFreeCallRoom(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    serein_core_call_room_free((SereinRoomMediaRuntime *)(uintptr_t)raw_handle);
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallSuiteSupportedMask(JNIEnv *env, jclass ignored) {
    (void)env; (void)ignored;
    return (jint)serein_core_call_suite_supported_mask();
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallSuiteKnownMask(JNIEnv *env, jclass ignored) {
    (void)env; (void)ignored;
    return (jint)serein_core_call_suite_known_mask();
}

JNIEXPORT jboolean JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallSuiteIsImplemented(JNIEnv *env, jclass ignored, jint suite_id) {
    (void)env; (void)ignored;
    if (suite_id < 0 || suite_id > UINT16_MAX) return JNI_FALSE;
    return serein_core_call_suite_is_implemented((uint16_t)suite_id) == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallSuiteDistinctAlgorithms(JNIEnv *env, jclass ignored, jint suite_id) {
    (void)env; (void)ignored;
    if (suite_id < 0 || suite_id > UINT16_MAX) return JNI_FALSE;
    return serein_core_call_suite_distinct_algorithms((uint16_t)suite_id) == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallSuiteNegotiate(JNIEnv *env, jclass ignored, jint local_mask, jint peer_mask) {
    (void)env; (void)ignored;
    if (local_mask < 0 || local_mask > UINT16_MAX || peer_mask < 0 || peer_mask > UINT16_MAX) return -1;
    return (jint)serein_core_call_suite_negotiate((uint16_t)local_mask, (uint16_t)peer_mask);
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateCallTranscriptWithSuite(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jlong epoch, jbyteArray nonce_array, jint profile, jint cipher_suite,
    jbyteArray initiator_device_array, jbyteArray initiator_layer1_array, jbyteArray initiator_layer2_array,
    jbyteArray initiator_signing_array, jbyteArray responder_device_array, jbyteArray responder_layer1_array,
    jbyteArray responder_layer2_array, jbyteArray responder_signing_array) {
    (void)ignored;
    if (epoch <= 0 || profile <= 0 || profile > UINT16_MAX || cipher_suite <= 0 || cipher_suite > UINT16_MAX) return 0;
    uint8_t *call_id=read_array(env,call_array,16,NULL), *nonce=read_array(env,nonce_array,32,NULL);
    uint8_t *iid=read_array(env,initiator_device_array,16,NULL), *il1=read_array(env,initiator_layer1_array,32,NULL);
    uint8_t *il2=read_array(env,initiator_layer2_array,32,NULL), *is=read_array(env,initiator_signing_array,65,NULL);
    uint8_t *rid=read_array(env,responder_device_array,16,NULL), *rl1=read_array(env,responder_layer1_array,32,NULL);
    uint8_t *rl2=read_array(env,responder_layer2_array,32,NULL), *rs=read_array(env,responder_signing_array,65,NULL);
    if (!call_id||!nonce||!iid||!il1||!il2||!is||!rid||!rl1||!rl2||!rs) {
        wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
        wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);return 0;
    }
    SereinCallHandshakeTranscript *handle=serein_core_call_handshake_transcript_new_with_suite(call_id,(uint64_t)epoch,nonce,
        (uint16_t)profile,(uint16_t)cipher_suite,iid,il1,il2,is,rid,rl1,rl2,rs);
    wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
    wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCreateCallTranscriptForRoomWithSuite(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jlong epoch, jbyteArray nonce_array, jint profile, jint cipher_suite, jbyteArray commitment_array,
    jbyteArray initiator_device_array, jbyteArray initiator_layer1_array, jbyteArray initiator_layer2_array,
    jbyteArray initiator_signing_array, jbyteArray responder_device_array, jbyteArray responder_layer1_array,
    jbyteArray responder_layer2_array, jbyteArray responder_signing_array) {
    (void)ignored;
    if (epoch <= 0 || profile <= 0 || profile > UINT16_MAX || cipher_suite <= 0 || cipher_suite > UINT16_MAX) return 0;
    uint8_t *call_id=read_array(env,call_array,16,NULL), *nonce=read_array(env,nonce_array,32,NULL);
    uint8_t *commitment=read_array(env,commitment_array,32,NULL);
    uint8_t *iid=read_array(env,initiator_device_array,16,NULL), *il1=read_array(env,initiator_layer1_array,32,NULL);
    uint8_t *il2=read_array(env,initiator_layer2_array,32,NULL), *is=read_array(env,initiator_signing_array,65,NULL);
    uint8_t *rid=read_array(env,responder_device_array,16,NULL), *rl1=read_array(env,responder_layer1_array,32,NULL);
    uint8_t *rl2=read_array(env,responder_layer2_array,32,NULL), *rs=read_array(env,responder_signing_array,65,NULL);
    if (!call_id||!nonce||!commitment||!iid||!il1||!il2||!is||!rid||!rl1||!rl2||!rs) {
        wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(commitment,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
        wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);return 0;
    }
    SereinCallHandshakeTranscript *handle=serein_core_call_handshake_transcript_for_room_with_suite(call_id,(uint64_t)epoch,nonce,
        (uint16_t)profile,(uint16_t)cipher_suite,commitment,iid,il1,il2,is,rid,rl1,rl2,rs);
    wipe_free(call_id,16);wipe_free(nonce,32);wipe_free(commitment,32);wipe_free(iid,16);wipe_free(il1,32);wipe_free(il2,32);wipe_free(is,65);
    wipe_free(rid,16);wipe_free(rl1,32);wipe_free(rl2,32);wipe_free(rs,65);
    return (jlong)(uintptr_t)handle;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallTranscriptSuite(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return raw_handle ? (jint)serein_core_call_handshake_transcript_suite((SereinCallHandshakeTranscript *)(uintptr_t)raw_handle) : 0;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallHandshakeSuite(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return raw_handle ? (jint)serein_core_call_handshake_suite((SereinEstablishedCallHandshake *)(uintptr_t)raw_handle) : 0;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallMediaSuite(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return raw_handle ? (jint)serein_core_call_media_suite((SereinCallMediaSession *)(uintptr_t)raw_handle) : 0;
}

JNIEXPORT jint JNICALL
Java_io_serein_chat_SereinCoreNative_nativeCallRoomSuite(JNIEnv *env, jclass ignored, jlong raw_handle) {
    (void)env; (void)ignored;
    return raw_handle ? (jint)serein_core_call_room_suite((SereinRoomMediaRuntime *)(uintptr_t)raw_handle) : 0;
}

JNIEXPORT jlong JNICALL
Java_io_serein_chat_SereinCoreNative_nativeNewCallRoomWithSuite(JNIEnv *env, jclass ignored,
    jbyteArray call_array, jbyteArray local_array, jlong epoch, jbyteArray commitment_array, jint cipher_suite) {
    (void)ignored;
    if (epoch <= 0 || cipher_suite <= 0 || cipher_suite > UINT16_MAX) return 0;
    uint8_t *call = read_array(env, call_array, 16, NULL);
    uint8_t *local = read_array(env, local_array, 16, NULL);
    uint8_t *commitment = read_array(env, commitment_array, 32, NULL);
    SereinRoomMediaRuntime *handle = NULL;
    if (call && local && commitment) {
        handle = serein_core_call_room_new_with_suite(call, local, (uint64_t)epoch, commitment, (uint16_t)cipher_suite);
    }
    wipe_free(call, 16); wipe_free(local, 16); wipe_free(commitment, 32);
    return (jlong)(uintptr_t)handle;
}
