package io.serein.chat;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.Arrays;
import java.security.SecureRandom;
import java.nio.ByteBuffer;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** First-party REST client using Android/JDK networking only. No third-party runtime packages. */
final class SereinApi {
    interface Callback { void complete(Object result, String error); }
    private final Context context;
    private final ExecutorService worker = Executors.newFixedThreadPool(2);
    private final Handler main = new Handler(Looper.getMainLooper());
    private final SessionVault sessionVault;
    private final SereinServerIdentityStore serverIdentityStore;
    private volatile String verifiedIdentityOrigin;
    private volatile long verifiedIdentityAt;
    private volatile String baseUrl;

    SereinApi(Context context) {
        this.context = context.getApplicationContext();
        this.sessionVault = new SessionVault(this.context);
        this.serverIdentityStore = new SereinServerIdentityStore(this.context);
        this.baseUrl = this.context.getSharedPreferences("serein", Context.MODE_PRIVATE)
                .getString("api_base", "https://api.example.invalid");
    }
    String baseUrl() { return baseUrl; }
    private static String encodeQueryValue(String value) {
        try { return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8.name()); }
        catch (java.io.UnsupportedEncodingException impossible) { throw new AssertionError(impossible); }
    }
    String normalizeBaseUrl(String value) {
        String clean = value == null ? "" : value.trim().replaceAll("/+$", "");
        try { URL parsed = new URL(clean); if (!"https".equalsIgnoreCase(parsed.getProtocol()) || parsed.getHost().isEmpty() || parsed.getUserInfo()!=null || (parsed.getPath()!=null&&!parsed.getPath().isEmpty()&&!parsed.getPath().equals("/")) || parsed.getQuery()!=null || parsed.getRef()!=null) throw new IllegalArgumentException("Use an HTTPS server origin without a path, credentials, or query values."); }
        catch (java.net.MalformedURLException invalid) { throw new IllegalArgumentException("Enter a valid HTTPS server origin."); }
        return clean;
    }
    void setBaseUrl(String value) {
        String clean=normalizeBaseUrl(value);baseUrl=clean;verifiedIdentityOrigin=null;verifiedIdentityAt=0;
        context.getSharedPreferences("serein", Context.MODE_PRIVATE).edit().putString("api_base", clean).apply();
    }
    CompletableFuture<JSONObject> quicCallClientConfig(String deviceId) {
        return CompletableFuture.supplyAsync(() -> {
            byte[] certificate=null,pin=null,challenge=null,signature=null,cid=null,localCid=null;
            try {
                if(deviceId==null||!deviceId.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"))throw new SecurityException("Signed-in device ID is invalid.");
                URL base=new URL(baseUrl);String origin=origin(base);verifyServerIdentity(origin);
                JSONObject ticket=(JSONObject)future("POST","/api/v1/quic/session-ticket",new JSONObject()).get(15,java.util.concurrent.TimeUnit.SECONDS);
                if(ticket==null||!deviceId.equalsIgnoreCase(ticket.optString("device_id"))||ticket.optInt("expires_in_seconds",0)<1||ticket.optInt("expires_in_seconds",0)>30
                        ||!ticket.optString("ticket").matches("[A-Za-z0-9_-]{43}")||ticket.optInt("quic_port",0)<1||ticket.optInt("quic_port",0)>65535)
                    throw new SecurityException("QUIC session ticket is invalid or not bound to this device.");
                // The server may publish the relay behind a UDP tunnel, on a host of its own
                // choosing. It is a destination only: `origin` stays the TLS server name and the
                // identity pin is still verified against the origin's HTTPS document, so a
                // hostile tunnel cannot impersonate the relay. A malformed value is refused
                // rather than repaired, because a silently "fixed" host is a wrong destination.
                String quicHost=null;
                if(ticket.has("quic_host")){
                    Object raw=ticket.opt("quic_host");
                    if(!(raw instanceof String))throw new SecurityException("QUIC relay host is malformed.");
                    String candidate=((String)raw).trim();
                    if(!candidate.isEmpty()){
                        if(candidate.length()>253||!candidate.matches("[A-Za-z0-9._:\\-]+"))
                            throw new SecurityException("QUIC relay host is malformed.");
                        quicHost=candidate;
                    }
                }
                JSONObject identity=identityRequest(new URL(origin+"/.well-known/serein/server-identity"),"GET",null);
                String certText=identity.optString("certificate","");
                certificate=android.util.Base64.decode(certText,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
                if(certificate.length<160||certificate.length>232||!android.util.Base64.encodeToString(certificate,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING).equals(certText))throw new SecurityException("QUIC server identity certificate is malformed.");
                pin=serverIdentityStore.load(origin);if(pin==null||pin.length!=94)throw new SecurityException("No locally trusted server identity pin exists for QUIC.");
                challenge=new byte[32];new SecureRandom().nextBytes(challenge);String challengeText=android.util.Base64.encodeToString(challenge,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
                JSONObject proof=identityRequest(new URL(origin+"/.well-known/serein/server-identity"),"POST",json("challenge",challengeText));
                String signatureText=proof.optString("signature","");signature=android.util.Base64.decode(signatureText,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
                if(!challengeText.equals(proof.optString("challenge",""))||!identity.optString("server_id","").equals(proof.optString("server_id",""))
                        ||!SereinCoreNative.verifyServerIdentityProof(certificate,challenge,signature))throw new SecurityException("Fresh QUIC server-identity proof is invalid.");
                cid=new byte[12];localCid=new byte[12];SecureRandom random=new SecureRandom();random.nextBytes(cid);random.nextBytes(localCid);
                JSONObject config=new JSONObject().put("version",1).put("origin",origin).put("quic_port",ticket.getInt("quic_port")).put("device_id",deviceId.toLowerCase(java.util.Locale.ROOT))
                        .put("session_token",ticket.getString("ticket")).put("identity_certificate_b64",certText).put("identity_pin_b64",android.util.Base64.encodeToString(pin,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING))
                        .put("identity_proof_challenge_b64",challengeText).put("identity_proof_signature_b64",signatureText)
                        .put("initial_destination_cid_b64",android.util.Base64.encodeToString(cid,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING))
                        .put("local_cid_b64",android.util.Base64.encodeToString(localCid,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING)).put("timeout_ms",10000);
                if(quicHost!=null)config.put("quic_host",quicHost);
                return config;
            } catch(Exception error) { throw new java.util.concurrent.CompletionException(error); }
            finally { for(byte[] value:new byte[][]{certificate,pin,challenge,signature,cid,localCid})if(value!=null)Arrays.fill(value,(byte)0); }
        },worker);
    }

    void testConnection(String candidate, Callback cb) {
        final String origin;
        try { origin=normalizeBaseUrl(candidate); } catch (Exception e) { cb.complete(null,e.getMessage());return; }
        worker.execute(() -> {
            Object result=null;String error=null;HttpURLConnection connection=null;
            try {
                connection=(HttpURLConnection)new URL(origin+"/healthz").openConnection();connection.setRequestMethod("GET");connection.setConnectTimeout(8000);connection.setReadTimeout(10000);connection.setInstanceFollowRedirects(false);connection.setRequestProperty("Accept","application/json");
                int code=connection.getResponseCode();InputStream stream=code>=200&&code<400?connection.getInputStream():connection.getErrorStream();String body=stream==null?"{}":readFully(stream);result=body.isEmpty()?new JSONObject():new org.json.JSONTokener(body).nextValue();
                if(result instanceof JSONObject)((JSONObject)result).put("_http_status",code);
                if((code<200||code>=300)&&code!=503)error="Server returned HTTP "+code+".";
                connection.disconnect();connection=null;
                verifyServerIdentity(origin(new URL(origin)));
            } catch(Exception e) { error="Could not verify the server identity over HTTPS: "+(e.getMessage()==null?"identity proof failed":e.getMessage()); }
            finally { if(connection!=null)connection.disconnect(); }
            Object finalResult=result;String finalError=error;main.post(()->cb.complete(finalResult,finalError));
        });
    }
    private synchronized void verifyServerIdentity(String canonicalOrigin) throws Exception {
        if (canonicalOrigin.equals(verifiedIdentityOrigin) && System.currentTimeMillis()-verifiedIdentityAt<30_000) return;
        URL originUrl=new URL(canonicalOrigin);
        if(!"https".equalsIgnoreCase(originUrl.getProtocol()))throw new SecurityException("First-contact server identity requires platform-validated HTTPS.");
        URL identityUrl=new URL(canonicalOrigin+"/.well-known/serein/server-identity");
        JSONObject document=identityRequest(identityUrl,"GET",null);
        String certText=document.optString("certificate","");
        byte[] certificate=android.util.Base64.decode(certText,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
        if(certificate.length<160||certificate.length>232||!android.util.Base64.encodeToString(certificate,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING).equals(certText)
                ||certificate[0]!=0x53||certificate[1]!=0x52||certificate[2]!=0x49||certificate[3]!=0x44||certificate[4]!=1)throw new SecurityException("Server identity certificate encoding is invalid.");
        byte[] serverId=Arrays.copyOfRange(certificate,5,21);
        ByteBuffer idBuffer=ByteBuffer.wrap(serverId);String serverIdText=new UUID(idBuffer.getLong(),idBuffer.getLong()).toString();
        if(!serverIdText.equals(document.optString("server_id","")))throw new SecurityException("Server identity ID does not match its certificate.");
        byte[] pin=serverIdentityStore.load(canonicalOrigin);
        if(pin==null){
            long highest=0;boolean found=false;
            for(SereinServerIdentityStore.PinRecord record:serverIdentityStore.loadAll()){
                byte[] existing=record.pin;
                if(existing.length==94&&existing[0]==0x53&&existing[1]==0x52&&existing[2]==0x49&&existing[3]==0x50&&existing[4]==1&&Arrays.equals(serverId,Arrays.copyOfRange(existing,5,21))){
                    long generation=ByteBuffer.wrap(existing,21,8).getLong();
                    if(!found||Long.compareUnsigned(generation,highest)>0){if(pin!=null)Arrays.fill(pin,(byte)0);pin=existing.clone();highest=generation;found=true;}
                }
                Arrays.fill(existing,(byte)0);
            }
        }
        byte[] nextPin=pin==null?SereinCoreNative.bootstrapServerIdentity(certificate):SereinCoreNative.updateServerIdentity(certificate,pin);
        byte[] challenge=new byte[32];new SecureRandom().nextBytes(challenge);
        String challengeText=android.util.Base64.encodeToString(challenge,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
        JSONObject proof=identityRequest(identityUrl,"POST",json("challenge",challengeText));
        String signatureText=proof.optString("signature","");
        byte[] signature=android.util.Base64.decode(signatureText,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
        boolean proofValid=serverIdText.equals(proof.optString("server_id",""))&&challengeText.equals(proof.optString("challenge",""))
                &&android.util.Base64.encodeToString(signature,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING).equals(signatureText)
                &&SereinCoreNative.verifyServerIdentityProof(certificate,challenge,signature);
        Arrays.fill(challenge,(byte)0);Arrays.fill(signature,(byte)0);Arrays.fill(certificate,(byte)0);if(pin!=null)Arrays.fill(pin,(byte)0);
        if(!proofValid){Arrays.fill(nextPin,(byte)0);throw new SecurityException("Server identity challenge proof is invalid.");}
        serverIdentityStore.save(canonicalOrigin,nextPin);Arrays.fill(nextPin,(byte)0);
        verifiedIdentityOrigin=canonicalOrigin;verifiedIdentityAt=System.currentTimeMillis();
    }

    private static JSONObject identityRequest(URL url,String method,JSONObject body) throws Exception {
        HttpURLConnection connection=(HttpURLConnection)url.openConnection();connection.setInstanceFollowRedirects(false);connection.setRequestMethod(method);connection.setConnectTimeout(8000);connection.setReadTimeout(10000);connection.setRequestProperty("Accept","application/json");connection.setRequestProperty("Cache-Control","no-store");
        try{
            if(body!=null){connection.setDoOutput(true);connection.setRequestProperty("Content-Type","application/json; charset=utf-8");try(OutputStream output=connection.getOutputStream()){output.write(body.toString().getBytes(StandardCharsets.UTF_8));}}
            int code=connection.getResponseCode();if(code!=200)throw new SecurityException("Server identity endpoint returned HTTP "+code+".");
            if(connection.getContentLengthLong()>4096)throw new SecurityException("Server identity response exceeds its size limit.");
            String text=readBounded(connection.getInputStream(),4096);Object parsed=new org.json.JSONTokener(text).nextValue();if(!(parsed instanceof JSONObject))throw new SecurityException("Server identity endpoint returned invalid JSON.");return(JSONObject)parsed;
        }finally{connection.disconnect();}
    }

    String stableDeviceId() {
        android.content.SharedPreferences p = context.getSharedPreferences("serein", Context.MODE_PRIVATE);
        String id = p.getString("device_id", null);
        if (id == null) { id = UUID.randomUUID().toString(); p.edit().putString("device_id", id).apply(); }
        return id;
    }
    void register(String username, String email, String displayName, String password, Callback cb) {
        JSONObject body = json("username", username, "email", email, "display_name", displayName,
                "password", password);
        request("POST", "/api/v1/auth/register", body, cb);
    }
    void login(String identity, String password, Callback cb) {
        request("POST", "/api/v1/auth/login", json("identity", identity, "password", password), cb);
    }
    void verifyEmail(String email, String code, Callback cb) {
        request("POST", "/api/v1/auth/verify-email", json("email", email, "code", code,
                "device_name", "Serein Android", "device_platform", "android", "device_id", stableDeviceId()), cb);
    }
    void verifyLogin(String identity, String password, String code, Callback cb) {
        request("POST", "/api/v1/auth/verify-login", json("identity", identity, "password", password,
                "code", code, "device_name", "Serein Android", "device_platform", "android", "device_id", stableDeviceId()), cb);
    }
    void resendVerification(String identity, Callback cb) {
        request("POST", "/api/v1/auth/resend-verification", json("identity", identity), cb);
    }
    boolean hasSavedSession() {
        try { URL origin = new URL(baseUrl); String token = sessionVault.load(origin(origin)); return token != null && !token.isEmpty(); }
        catch (Exception ignored) { return false; }
    }
    /**
     * The session cookie for the configured origin, for the one caller that cannot go through
     * {@link #request}: a woken phone claiming a ring nonce from a background thread with no
     * Activity. Null when this device holds no session, which is a legitimate state — the claim
     * then answers 401 and the nonce is held until after sign-in.
     */
    String sessionCookieForClaims() {
        try { return sessionVault.load(origin(new URL(baseUrl))); }
        catch (Exception unavailable) { return null; }
    }
    void me(Callback cb) { request("GET", "/api/v1/me", null, cb); }
    void contacts(Callback cb) { request("GET", "/api/v1/contacts", null, cb); }
    void devices(Callback cb) { request("GET", "/api/v1/devices", null, cb); }
    void settings(Callback cb) { request("GET", "/api/v1/settings", null, cb); }
    void messageHistory(String afterCreatedAt, String afterId, Callback cb) {
        String path="/api/v1/messages?limit=100";
        if(afterCreatedAt!=null&&afterId!=null)path+="&after_created_at="+encodeQueryValue(afterCreatedAt)+"&after_id="+encodeQueryValue(afterId);
        request("GET", path, null, cb);
    }
    void acknowledgeMessage(String id, Callback cb) { request("POST", "/api/v1/messages/" + id + "/ack", new JSONObject(), cb); }
    void sendEncryptedEnvelope(String id, String deviceId, String iv, String ciphertext, Callback cb) {
        request("POST", "/api/v1/messages", json("id", id, "to", deviceId, "iv", iv, "ciphertext", ciphertext), cb);
    }

    /** Upload a distributor endpoint. The body is built by SereinRingReceiver.subscriptionJson. */
    CompletableFuture<Object> registerPushSubscription(String body) {
        CompletableFuture<Object> result = new CompletableFuture<>();
        JSONObject parsed;
        try { parsed = body == null ? null : new JSONObject(body); }
        catch (Exception malformed) { result.completeExceptionally(new java.io.IOException("The push subscription body is malformed.")); return result; }
        if (parsed == null) { result.completeExceptionally(new java.io.IOException("No push subscription has been issued yet.")); return result; }
        request("POST", "/api/v1/devices/push", parsed, (value, error) -> {
            if (error != null) result.completeExceptionally(new java.io.IOException(error));
            else result.complete(value);
        });
        return result;
    }
    CompletableFuture<Object> future(String method, String path, JSONObject body) {
        CompletableFuture<Object> result = new CompletableFuture<>();
        request(method, path, body, (value, error) -> {
            if (error != null) result.completeExceptionally(new java.io.IOException(error));
            else result.complete(value);
        });
        return result;
    }
    CompletableFuture<Object> contactsFuture() { return future("GET", "/api/v1/contacts", null); }
    CompletableFuture<JSONObject> deviceKeyDirectory(String contactId) {
        return future("GET", "/api/v1/contacts/" + contactId + "/device-keys", null).thenApply(value -> (JSONObject) value);
    }
    /** Volatile active-call-scoped public signing-key lookup for cross-contact group peers. */
    CompletableFuture<JSONObject> callMemberKeys(String callId, String userId) {
        return future("GET", "/api/v1/call-member-keys/" + callId + "/" + userId, null).thenApply(value -> (JSONObject) value);
    }
    CompletableFuture<JSONObject> enrollDeviceKey(JSONObject publicKey, JSONObject layer2PublicKey, JSONObject signingPublicKey, String rotationProof, long rotationTimestamp, long keyEpoch, int ratchetVersion) {
        if (ratchetVersion != 2 && ratchetVersion != 3) throw new IllegalArgumentException("Unsupported ratchet capability.");
        JSONObject body = json("algorithm", "ECDH-P256");
        try { body.put("public_key", publicKey); body.put("layer2_public_key", layer2PublicKey); body.put("ratchet_version", ratchetVersion); body.put("signing_public_key", signingPublicKey); body.put("key_epoch",keyEpoch); body.put("rotation_proof",rotationProof); body.put("rotation_timestamp",rotationTimestamp); } catch (Exception ignored) { }
        return future("PUT", "/api/v1/device-key", body).thenApply(value -> (JSONObject) value);
    }
    CompletableFuture<JSONObject> ownDeviceKeyDirectory(){return future("GET","/api/v1/device-keys",null).thenApply(value->(JSONObject)value);}
    CompletableFuture<JSONObject> requestHistorySync(){return future("POST","/api/v1/history-sync/requests",new JSONObject()).thenApply(value->(JSONObject)value);}
    CompletableFuture<JSONArray> historySyncRequests(){return future("GET","/api/v1/history-sync/requests",null).thenApply(value->(JSONArray)value);}
    CompletableFuture<JSONObject> historySyncBatch(String requestId,JSONObject batch){return future("POST","/api/v1/history-sync/requests/"+requestId+"/batches",batch).thenApply(value->(JSONObject)value);}
    CompletableFuture<JSONObject> historySyncBatches(String requestId){return future("GET","/api/v1/history-sync/requests/"+requestId+"/batches",null).thenApply(value->(JSONObject)value);}
    CompletableFuture<Object> acknowledgeHistorySync(String requestId){return future("POST","/api/v1/history-sync/requests/"+requestId+"/ack",new JSONObject());}
    CompletableFuture<Object> cancelHistorySync(String requestId){return future("DELETE","/api/v1/history-sync/requests/"+requestId,null);}
    CompletableFuture<JSONObject> promoteMainDevice(){return future("POST","/api/v1/devices/main",new JSONObject()).thenApply(value->(JSONObject)value);}
    CompletableFuture<Object> historyPage(String afterCreatedAt, String afterId) {
        String path="/api/v1/messages?limit=100";
        if(afterCreatedAt!=null&&afterId!=null)path+="&after_created_at="+encodeQueryValue(afterCreatedAt)+"&after_id="+encodeQueryValue(afterId);
        return future("GET", path, null);
    }
    CompletableFuture<JSONObject> messageDeletionsPage(String afterCreatedAt,String afterId) {
        String path="/api/v1/messages/deletions?limit=100";
        if(afterCreatedAt!=null&&afterId!=null)path+="&after_created_at="+encodeQueryValue(afterCreatedAt)+"&after_id="+encodeQueryValue(afterId);
        return future("GET",path,null).thenApply(value->(JSONObject)value);
    }
    CompletableFuture<Object> deleteMessages(String scope,JSONArray messages){try{return future("POST","/api/v1/messages/deletions",new JSONObject().put("scope",scope).put("messages",messages));}catch(Exception error){CompletableFuture<Object> failed=new CompletableFuture<>();failed.completeExceptionally(error);return failed;}}
    CompletableFuture<Object> expiredMessagesPage(String contactId,String afterCreatedAt,String afterId) {
        String path="/api/v1/messages/expiries?limit=100&contact_id="+encodeQueryValue(contactId);
        if(afterCreatedAt!=null&&afterId!=null)path+="&after_created_at="+encodeQueryValue(afterCreatedAt)+"&after_id="+encodeQueryValue(afterId);
        return future("GET",path,null);
    }
    CompletableFuture<Object> sendEnvelopeFuture(String id, String deviceId, String iv, String ciphertext, int cryptoVersion) {
        JSONObject body = json("id", id, "to", deviceId, "iv", iv, "ciphertext", ciphertext);
        try { body.put("crypto_version", cryptoVersion); } catch (Exception ignored) { }
        return future("POST", "/api/v1/messages", body);
    }
    CompletableFuture<Object> acknowledgeFuture(String id) { return future("POST", "/api/v1/messages/" + id + "/ack", new JSONObject()); }
    CompletableFuture<Object> markMessageReadFuture(String id) { return future("POST", "/api/v1/messages/" + id + "/read", new JSONObject()); }
    CompletableFuture<Object> markMessagesReadFuture(JSONArray ids) { try { return future("POST", "/api/v1/messages/read", new JSONObject().put("ids", ids)); } catch (Exception error) { CompletableFuture<Object> result=new CompletableFuture<>(); result.completeExceptionally(error); return result; } }
    CompletableFuture<Object> messageReceiptsFuture(JSONArray ids) { try { return future("POST", "/api/v1/messages/receipts", new JSONObject().put("ids", ids)); } catch (Exception error) { CompletableFuture<Object> result=new CompletableFuture<>(); result.completeExceptionally(error); return result; } }
    CompletableFuture<JSONObject> backupKeyEnvelope(JSONObject clientPublicKey) throws org.json.JSONException {
        JSONObject body=new JSONObject().put("client_public_key",clientPublicKey).put("envelope_version",2);
        return future("POST","/api/v1/backups/key-envelope",body).thenApply(value -> (JSONObject)value);
    }
    CompletableFuture<Object> transfers() { return future("GET", "/api/v1/transfers", null); }
    CompletableFuture<Object> createTransfer(JSONObject body) { return future("POST", "/api/v1/transfers", body); }
    CompletableFuture<Object> acknowledgeTransfer(String id) { return future("POST", "/api/v1/transfers/" + id + "/ack", new JSONObject()); }
    CompletableFuture<Object> abortTransfer(String id) { return future("DELETE", "/api/v1/transfers/" + id, null); }

    static final class BinaryReply {
        final byte[] bytes; final String sha256;
        BinaryReply(byte[] bytes, String sha256) { this.bytes = bytes; this.sha256 = sha256; }
    }
    CompletableFuture<BinaryReply> transferChunk(String method, String transferId, int index, byte[] body, String digest) {
        CompletableFuture<BinaryReply> result = new CompletableFuture<>();
        worker.execute(() -> {
            HttpURLConnection connection = null;
            try {
                URL url = new URL(baseUrl + "/api/v1/transfers/" + transferId + "/chunks/" + index);
                if (!"https".equalsIgnoreCase(url.getProtocol())) throw new SecurityException("Refusing a non-HTTPS transfer request.");
                connection = (HttpURLConnection) url.openConnection(); connection.setInstanceFollowRedirects(false);
                connection.setRequestMethod(method); connection.setConnectTimeout(15000); connection.setReadTimeout(30000);
                connection.setRequestProperty("Accept", "application/octet-stream");
                String sessionToken = sessionVault.load(origin(url));
                if (sessionToken != null && !sessionToken.isEmpty()) connection.setRequestProperty("Cookie", "serein_session=" + sessionToken);
                if ("PUT".equals(method)) {
                    connection.setDoOutput(true); connection.setRequestProperty("Content-Type", "application/octet-stream");
                    connection.setRequestProperty("X-Chunk-SHA256", digest == null ? "" : digest);
                    try (OutputStream out = connection.getOutputStream()) { out.write(body); }
                }
                int code = connection.getResponseCode();
                if (code == 401) sessionVault.clear(); saveSessionCookie(connection.getHeaderField("Set-Cookie"), origin(url));
                InputStream stream = code >= 200 && code < 300 ? connection.getInputStream() : connection.getErrorStream();
                byte[] bytes = stream == null ? new byte[0] : readBytes(stream, 512 * 1024);
                if (code < 200 || code >= 300) {
                    String message = "Transfer request failed (" + code + ").";
                    try { message = new JSONObject(new String(bytes, StandardCharsets.UTF_8)).optString("error", message); } catch (Exception ignored) { }
                    throw new java.io.IOException(message);
                }
                result.complete(new BinaryReply(bytes, connection.getHeaderField("X-Chunk-SHA256")));
            } catch (Exception error) {
                result.completeExceptionally(new java.io.IOException(error.getMessage() == null ? "Could not complete the encrypted transfer." : error.getMessage()));
            } finally { if (connection != null) connection.disconnect(); }
        });
        return result;
    }
    private static byte[] readBytes(InputStream stream, int maximum) throws Exception {
        try (InputStream in = stream; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024]; int read;
            while ((read = in.read(buffer)) != -1) { if (out.size() + read > maximum) throw new java.io.IOException("Transfer response exceeds the chunk size limit."); out.write(buffer, 0, read); }
            return out.toByteArray();
        }
    }
    void saveSettings(JSONObject patch, Callback cb) { request("PUT", "/api/v1/settings", patch, cb); }
    void addContact(String identity, Callback cb) { request("POST", "/api/v1/contact-requests", json("identity", identity), cb); }
    void lookupContact(String identity, Callback cb) { try { request("GET", "/api/v1/contact-lookup?identity=" + java.net.URLEncoder.encode(identity, "UTF-8"), null, cb); } catch (Exception error) { main.post(() -> cb.complete(null, "Could not look up this profile.")); } }
    void contactRequests(Callback cb) { request("GET", "/api/v1/contact-requests", null, cb); }
    void acceptContactRequest(String id, Callback cb) { request("POST", "/api/v1/contact-requests/" + id + "/accept", new JSONObject(), cb); }
    void dismissContactRequest(String id, Callback cb) { request("DELETE", "/api/v1/contact-requests/" + id, null, cb); }
    void blocks(Callback cb) { request("GET", "/api/v1/blocks", null, cb); }
    void blockUser(String id, Callback cb) { request("PUT", "/api/v1/blocks/" + id, new JSONObject(), cb); }
    void unblockUser(String id, Callback cb) { request("DELETE", "/api/v1/blocks/" + id, null, cb); }
    void removeContact(String id, Callback cb) { request("DELETE", "/api/v1/contacts/" + id, null, cb); }
    void revokeDevice(String id, Callback cb) { request("DELETE", "/api/v1/devices/" + id, null, cb); }
    void revokeOthers(Callback cb) { request("POST", "/api/v1/devices/revoke-others", new JSONObject(), cb); }
    void deleteAccount(String password, Callback cb) { request("DELETE", "/api/v1/me", json("password", password), (result,error)->{if(error==null)sessionVault.clear();cb.complete(result,error);}); }
    void logout(Callback cb) { request("POST", "/api/v1/auth/logout", new JSONObject(), (result,error)->{if(error==null)sessionVault.clear();cb.complete(result,error);}); }

    private static JSONObject json(String... pairs) {
        JSONObject value = new JSONObject();
        try { for (int i=0; i+1<pairs.length; i+=2) value.put(pairs[i], pairs[i+1]); }
        catch (Exception ignored) { }
        return value;
    }
    private void request(String method, String path, JSONObject body, Callback callback) {
        worker.execute(() -> {
            Object result = null; String error = null; HttpURLConnection connection = null;
            try {
                URL url = new URL(baseUrl + path); if (!"https".equalsIgnoreCase(url.getProtocol())) throw new SecurityException("Refusing a non-HTTPS API request.");
                verifyServerIdentity(origin(url));
                connection = (HttpURLConnection) url.openConnection(); connection.setInstanceFollowRedirects(false);
                connection.setRequestMethod(method); connection.setConnectTimeout(12000); connection.setReadTimeout(15000);
                connection.setRequestProperty("Accept", "application/json");
                if ("POST".equals(method) && "/api/v1/quic/session-ticket".equals(path))
                    connection.setRequestProperty("X-Serein-Native-Client", "android-v1");
                String sessionToken = sessionVault.load(origin(url));
                if (sessionToken != null && !sessionToken.isEmpty()) connection.setRequestProperty("Cookie", "serein_session=" + sessionToken);
                if (body != null) {
                    connection.setDoOutput(true); connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                    byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
                    try (OutputStream out = connection.getOutputStream()) { out.write(bytes); }
                }
                int code = connection.getResponseCode();
                if (code == 401) sessionVault.clear();
                saveSessionCookie(connection.getHeaderField("Set-Cookie"), origin(url));
                InputStream stream = code >= 200 && code < 400 ? connection.getInputStream() : connection.getErrorStream();
                String text = stream == null ? "{}" : readFully(stream);
                Object parsed = text.isEmpty() ? new JSONObject() : new org.json.JSONTokener(text).nextValue();
                result = parsed;
                if (code < 200 || code >= 300) error = parsed instanceof JSONObject ? ((JSONObject) parsed).optString("error", "API request failed (" + code + ")") : "API request failed (" + code + ")";
            } catch (Exception e) { error = e.getMessage() == null ? "Could not reach the Serein API." : e.getMessage(); }
            finally { if (connection != null) connection.disconnect(); }
            Object finalResult = result; String finalError = error;
            main.post(() -> callback.complete(finalResult, finalError));
        });
    }
    private static String origin(URL url) { int port=url.getPort()>=0?url.getPort():url.getDefaultPort();return url.getProtocol().toLowerCase(java.util.Locale.ROOT)+"://"+url.getHost().toLowerCase(java.util.Locale.ROOT)+":"+port; }
    private void saveSessionCookie(String setCookie, String requestOrigin) throws Exception {
        if (setCookie == null || !setCookie.startsWith("serein_session=")) return;
        String first = setCookie.split(";", 2)[0];
        String value = first.substring("serein_session=".length());
        if (value.isEmpty()) sessionVault.clear(); else sessionVault.save(value, requestOrigin);
    }
    private static String readBounded(InputStream stream,int maximum) throws Exception {
        try(InputStream in=stream;ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] buffer=new byte[1024];int read;while((read=in.read(buffer))!=-1){if(out.size()+read>maximum)throw new java.io.IOException("Server identity response exceeds its size limit.");out.write(buffer,0,read);}return out.toString(StandardCharsets.UTF_8.name());
        }
    }
    private static String readFully(InputStream stream) throws Exception {
        try (InputStream in = stream; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096]; int read; while ((read = in.read(buffer)) != -1) { if(out.size()+read>12*1024*1024)throw new java.io.IOException("API response exceeds the client size limit."); out.write(buffer, 0, read); }
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }
}
