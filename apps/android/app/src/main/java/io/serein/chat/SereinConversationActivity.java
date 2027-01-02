package io.serein.chat;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.view.inputmethod.InputContentInfo;
import android.text.Editable;
import android.text.Selection;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.ImageButton;
import android.widget.HorizontalScrollView;
import android.graphics.BitmapFactory;
import android.graphics.drawable.ColorDrawable;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import org.json.JSONArray;
import org.json.JSONObject;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.net.URL;
import java.net.URLEncoder;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.Locale;
import java.security.SecureRandom;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/** Foreground encrypted conversation with authenticated per-device keys and file transfers. */
public final class SereinConversationActivity extends Activity {
    private static final class TimelineItem { final String id,createdAt,eventText; final JSONObject message; TimelineItem(String id,String createdAt,JSONObject message,String eventText){this.id=id;this.createdAt=createdAt;this.message=message;this.eventText=eventText;} }
    private static final int PICK_FILE = 7412;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private SereinApi api;
    private SereinChatEngine engine;
    private JSONObject contact;
    private String accountId="";
    private LinearLayout messages, root, selectionBar;
    private final Set<String> selectedMessageIds=new LinkedHashSet<>();
    private ScrollView messageScroll;
    private TextView status;
    private TextView presence;
    private EditText composer;
    private ImageButton send, attach, emojiToggle;
    private ImageButton audioCallButton, videoCallButton;
    private LinearLayout callActionRow;
    private Button muteCallButton, speakerCallButton, addPersonCallButton, endCallButton;
    private LinearLayout callLiveBanner, callEndedBanner;
    private TextView callLiveTitle, callLiveTimer, callStageBadge, callAudioPipLabel, callEndedText;
    private Button callAgainButton, callEndedDismissButton, callBannerPipButton;
    private int lastRequestedCallMode = 1;
    private SereinAndroidCallController callController;
    private SereinCallRinger callRinger;
    private long callConnectedAtMs;
    /** Elapsed connected time carried across a reconnect; the timer never restarts. */
    private long callPausedElapsedMs;
    /** True while the call is in its bounded reconnect window (not Connected). */
    private boolean callReconnecting;
    private Runnable callDurationRunnable;
    private boolean callTransportReady;
    private int callTransportReconnectAttempt;
    private Runnable callTransportReconnectRunnable;
    private boolean pendingToggleCamera;
    private boolean callMediaConnected, callMuted, callSpeakerphoneEnabled;
    private String callStatusText;
    private UUID activeControlCallId;
    private String activeControlPeerDeviceId;
    private long activeControlMembershipEpoch = 1;
    private boolean activeControlCallIsCaller;
    private static final int REQUEST_CALL_AUDIO_PERMISSION = 8140;
    /** Camera grant for a video call; never requested for an audio call. */
    private static final int REQUEST_CALL_CAMERA_PERMISSION = 8141;
    private int pendingStartCallMode;
    private JSONObject pendingAnswerInvite;
    private boolean pendingAnswerWithVideo;
    private int activeCallMediaMode = 1;
    private android.view.TextureView callVideoView;
    private android.view.Surface callVideoSurface;
    private Button callCameraButton;
    private boolean callCameraEnabled;
    private boolean callRemoteVideoVisible;
    private FrameLayout callPipContainer;
    private Button callPipButton;
    private final java.util.Map<View,Integer> pipChildVisibility = new java.util.IdentityHashMap<>();
    private boolean creatingControlCall;
    private JSONObject pendingIncomingCall;
    /**
     * The invitation that arrived with the launch intent, from a redeemed wake-up nonce.
     *
     * A woken device never received the hub's `invite` event, so this is the only copy it will
     * get. It is offered once the call controller is up, because answering needs the signed
     * transport — and it is dropped if the controller never comes up, rather than left to look
     * like a call that cannot be answered.
     */
    private JSONObject wokenInvitation;
    private final ArrayDeque<JSONObject> deferredCallEvents=new ArrayDeque<>();
    private UUID callDeadlineId;
    private int callDeadlinePhase;
    private Runnable callDeadlineRunnable;
    private SereinAlertDialog incomingCallDialog;
    private boolean sending;
    private LinearLayout emojiPanel;
    private boolean emojiPanelVisible;

    // This observes a gesture without consuming it or pretending that scrolling is a click.
    private final class EmojiAwareScrollView extends ScrollView {
        EmojiAwareScrollView() { super(SereinConversationActivity.this); }
        @Override public boolean dispatchTouchEvent(android.view.MotionEvent event) {
            if (event.getActionMasked() == android.view.MotionEvent.ACTION_DOWN && emojiPanelVisible) toggleEmojiPanel();
            return super.dispatchTouchEvent(event);
        }
    }
    private boolean started;
    private final ExecutorService gifExecutor=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"serein-gif-picker");t.setDaemon(true);return t;});
    private Dialog gifDialog;
    private EditText gifSearch;
    private LinearLayout gifCategoryRow,gifResults;
    private ScrollView gifResultsScroll;
    private TextView gifStatus;
    private final ArrayList<String> gifCategories=new ArrayList<>();
    private final ArrayList<JSONObject> gifRows=new ArrayList<>();
    private final Set<String> gifSeen=new LinkedHashSet<>(),gifPreviewRequested=new HashSet<>(),inlineGifDownloads=new HashSet<>(),inlineGifAutoplayed=new HashSet<>();
    private final LinkedHashMap<String,android.graphics.Bitmap> gifPreviewCache=new LinkedHashMap<>();
    private String gifCategory="hug",gifQuery="";
    private boolean gifLoading,gifExhausted;
    private int gifRepeatedBatches,gifGeneration;
    private int pollCounter;
    private int defaultWindowAnimations;
    private final Runnable pollTask = new Runnable() { @Override public void run() { if(engine!=null&&engine.ready()){engine.poll();pollCounter++;if(contact!=null&&!contact.optBoolean("deleted")&&!contact.optBoolean("blocked")&&!contact.optBoolean("history_only")){if(pollCounter%12==0)engine.refreshPeers();if(pollCounter%3==0)refreshContactPresence();if(pollCounter%6==0){engine.retryPending();}}}if(started)handler.postDelayed(this,5000); } };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        defaultWindowAnimations=getWindow().getAttributes().windowAnimations;
        boolean reduced=getSharedPreferences("serein",MODE_PRIVATE).getBoolean("reduce_motion",false);
        getWindow().setWindowAnimations(reduced?0:defaultWindowAnimations);
        try {
            JSONObject account = new JSONObject(getIntent().getStringExtra("account"));
            accountId=account.optJSONObject("user")==null?"":account.optJSONObject("user").optString("id","");
            contact = new JSONObject(getIntent().getStringExtra("contact"));
            String ringInvitation=getIntent().getStringExtra("ring_invitation");
            if(ringInvitation!=null&&!ringInvitation.isEmpty()){
                try{wokenInvitation=new JSONObject(ringInvitation);}catch(Exception malformed){wokenInvitation=null;}
            }
            api = new SereinApi(this);
            String configured = getSharedPreferences("serein", MODE_PRIVATE).getString("api_base", "https://api.example.invalid"); api.setBaseUrl(configured);
            buildUi();
            engine = new SereinChatEngine(this, api, account, contact, this::render);
            setTitle(contact.optString("display_name", "Conversation"));
            engine.initialize().whenComplete((ignored,error)->runOnUiThread(()->{
status.setText(error==null?shortSecurityStatus():safeError(error));
                if(error==null){boolean writable=!contact.optBoolean("deleted")&&!contact.optBoolean("blocked")&&!contact.optBoolean("history_only");composer.setEnabled(writable);updateSendAvailability();attach.setEnabled(writable);emojiToggle.setEnabled(writable);render();pollTask.run();startAndroidCallController();}else{composer.setEnabled(false);send.setEnabled(false);attach.setEnabled(false);emojiToggle.setEnabled(false);refreshCallButtons();}
            }));
        } catch (Exception error) { finish(); Toast.makeText(this,"This conversation could not be opened.",Toast.LENGTH_LONG).show(); }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        String reopen=intent.getStringExtra("return_to_call_user_id");
        if(reopen!=null&&contact!=null&&reopen.equals(contact.optString("user_id",""))){
            if(activeControlCallId!=null){setCallStatus("Returned to the ongoing encrypted call.");return;}
        }
        // A notification is only navigation, never authority to answer or revive a call.
        if(activeControlCallId==null)finish();
    }

    private void startAndroidCallController(){
        if(callTransportReconnectRunnable!=null){handler.removeCallbacks(callTransportReconnectRunnable);callTransportReconnectRunnable=null;}
        if(callController!=null||engine==null||!engine.ready()||contact.optBoolean("deleted")||contact.optBoolean("blocked")||contact.optBoolean("history_only"))return;
        callController=new SereinAndroidCallController(this,api,engine,new SereinAndroidCallController.Listener(){
            @Override public void onTransportReady(){
                if(isFinishing())return;callTransportReady=true;callTransportReconnectAttempt=0;
                setCallStatus("Authenticated QUIC/MOQT call control ready · encrypted Opus audio starts only after both key confirmations and microphone permission.");
                refreshCallButtons();
                if(wokenInvitation!=null){JSONObject invitation=wokenInvitation;wokenInvitation=null;handleAndroidCallEvent(invitation);}
            }
            @Override public void onHubEvent(JSONObject event){if(isFinishing()||event==null)return;if(started)handleAndroidCallEvent(event);else if(deferredCallEvents.size()<16)deferredCallEvents.addLast(event);}
            @Override public void onEndpointKeysConfirmed(UUID callId,int mediaMode){
                if(isFinishing()||activeControlCallId==null||!activeControlCallId.equals(callId))return;
                activeCallMediaMode=mediaMode;
                if(mediaMode==2){attachCallVideoSurface();setCallStatus("Both endpoint key layers are confirmed. Preparing encrypted H.264 video and audio; nothing is Connected until audio is verified both ways.");}
                startConfirmedAndroidAudio(callId);
            }
            @Override public void onRemoteVideo(boolean visible){
                if(isFinishing())return;
                callRemoteVideoVisible=visible;
                if(callVideoView!=null&&activeCallMediaMode==2)callVideoView.setContentDescription(visible?"Decoded remote video":"Waiting for remote video");
                if(callPipButton!=null)callPipButton.setVisibility((visible||callMediaConnected)?View.VISIBLE:View.GONE);
                if(callAudioPipLabel!=null)callAudioPipLabel.setVisibility(visible?View.GONE:View.VISIBLE);
                if(callStageBadge!=null)updateCallStageBadge();
                setCallStatus(visible?"Remote video decoded and rendering. Encrypted audio and video are separate paths.":(callMediaConnected?"Video is not currently decoded; encrypted audio continues.":callStatusText));
            }
            @Override public void onVideoStatus(String message){
                if(isFinishing()||message==null||message.isEmpty())return;
                if(message.startsWith("Camera unavailable")){callCameraEnabled=false;refreshCallActionButtons();}
                setCallStatus(message);
            }
            @Override public void onMediaStatus(String message){if(!isFinishing()){
                String text=message==null?"":message;
                if(text.startsWith("RECONNECTING")){pauseCallDurationTicker();callReconnecting=true;updateCallLiveBanner("Reconnecting…",false);refreshCallActionButtons();}
                else if(text.startsWith("RECONNECTED ·")){callReconnecting=false;callMediaConnected=true;startCallDurationTicker();updateCallLiveBanner("Connected",true);refreshCallActionButtons();}
                else if(text.startsWith("RECONNECT FAILED")||text.startsWith("RECONNECT VERIFIED")&&text.contains("NOT RESTORED")){callReconnecting=false;updateCallLiveBanner("Connecting…",false);}
                else if(text.startsWith("Connected: encrypted ")){cancelAndroidCallDeadline(activeControlCallId);callMediaConnected=true;callReconnecting=false;callMuted=false;callSpeakerphoneEnabled=false;updateCallLiveBanner("Connected",true);refreshCallActionButtons();startCallDurationTicker();}
                setCallStatus(text);}}
            @Override public void onGroupAudioState(UUID callId,long epoch,boolean captureStarted,String message){
                if(isFinishing()||activeControlCallId==null||!activeControlCallId.equals(callId))return;
                pauseCallDurationTicker();callReconnecting=false;callGroupAudioActive=captureStarted;
                refreshCallActionButtons();setCallStatus(message);
            }
            @Override public void onMediaFailure(String message){if(!isFinishing()){callMediaConnected=false;refreshCallActionButtons();setCallStatus(message+" NOT CONNECTED.");}}
            @Override public void onEndpointSetupFailure(String message){if(isFinishing()||activeControlCallId==null)return;finishAndroidCallControl("Authenticated endpoint setup failed: "+message+" No media was started.");}
            @Override public void onTransportFailure(String message){
                if(isFinishing()||isDestroyed())return;
                callTransportReady=false;
                setCallStatus("Call transport unavailable: "+message);
                refreshCallButtons();
                if(activeControlCallId==null){
                    if(callController!=null){callController.close();callController=null;}
                    scheduleAndroidCallTransportReconnect();
                }
            }
        });
        refreshCallButtons();
        callController.start().whenComplete((ignored,error)->runOnUiThread(()->{
            if(isFinishing())return;
            if(error!=null){setCallStatus("Call invitation transport unavailable: "+safeError(error));refreshCallButtons();}
        }));
    }

    private void scheduleAndroidCallTransportReconnect(){
        if(callTransportReconnectRunnable!=null||activeControlCallId!=null||isFinishing()||isDestroyed())return;
        int attempt=callTransportReconnectAttempt;
        callTransportReconnectAttempt=Math.min(attempt+1,8);
        long delayMs=Math.min(30_000L,3_000L<<Math.min(attempt,4));
        callTransportReconnectRunnable=()->{
            callTransportReconnectRunnable=null;
            if(activeControlCallId!=null||isFinishing()||isDestroyed()||callController!=null)return;
            startAndroidCallController();
        };
        handler.postDelayed(callTransportReconnectRunnable,delayMs);
    }

    private boolean hasPinnedCallPeer(){
        if(engine==null)return false;
        for(SereinChatEngine.Peer peer:engine.peers())if(peer!=null&&peer.trusted&&engine.pinnedCallPeer(engine.contactId(),peer.deviceId)!=null)return true;
        return false;
    }
    private void refreshCallButtons(){
        boolean eligible=engine!=null&&engine.ready()&&callController!=null&&callTransportReady&&hasPinnedCallPeer()&&!contact.optBoolean("deleted")&&!contact.optBoolean("blocked")&&!contact.optBoolean("history_only");
        boolean active=activeControlCallId!=null;
        boolean enabled=eligible&&(!creatingControlCall||active);
        boolean videoAvailable=callController!=null&&callController.nativeVideoAvailable();
        if(audioCallButton!=null){audioCallButton.setEnabled(enabled);audioCallButton.setContentDescription(active?"End the current signed QUIC/MOQT call session":"Start an encrypted audio call invitation; media begins only after endpoint keys and microphone permission");}
        if(videoCallButton!=null){videoCallButton.setEnabled(enabled&&videoAvailable);videoCallButton.setContentDescription(videoAvailable?"Start an encrypted H.264 video call invitation":"Video calling is unavailable on this device or build");}
    }
    /** Explicit start step: permission is requested here, never at app start or from a chat. */
    private void startAndroidCall(int mode){
        if((mode!=1&&mode!=2)||(mode==2&&(callController==null||!callController.nativeVideoAvailable()))){setCallStatus("This device or build has no verified native video path, so only audio calls can start.");return;}
        if(activeControlCallId!=null){endAndroidCallControl();return;}
        if(callController==null){toast("Authenticated QUIC/MOQT call transport is not ready.");return;}
        String mediaName=mode==1?"audio":"video";
        new SereinAlertDialog.Builder(this).setTitle("Start "+mediaName+" call")
            .setMessage(mode==2 ? "Start call checks microphone and camera access before sending the invitation. Capture waits for authenticated tracks."
                                : "Start call checks microphone access before sending the invitation. Capture waits for authenticated tracks.")
            .setNegativeButton("Cancel",null).setPositiveButton("Start call",(dialog,which)->continueAndroidStart(mode)).show();
    }
    private void continueAndroidStart(int mode){
        if(isFinishing()||isDestroyed()||callController==null||activeControlCallId!=null||pendingIncomingCall!=null||creatingControlCall)return;
        if(checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
            pendingStartCallMode=mode;requestPermissions(new String[]{android.Manifest.permission.RECORD_AUDIO},REQUEST_CALL_AUDIO_PERMISSION);return;
        }
        if(mode==2&&checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
            pendingStartCallMode=mode;requestPermissions(new String[]{android.Manifest.permission.CAMERA},REQUEST_CALL_CAMERA_PERMISSION);return;
        }
        placeAndroidCall(mode);
    }
    private void placeAndroidCall(int mode){
        String mediaName=mode==1?"audio":"video";
        lastRequestedCallMode=mode;
        hideCallEndedBanner();
        updateCallLiveBanner("Calling…",false);
        setCallStatus("Creating signed call invitation…");creatingControlCall=true;refreshCallButtons();
        callController.createOneToOne(mode).whenComplete((callId,error)->runOnUiThread(()->{
            if(isFinishing())return;
            creatingControlCall=false;
            if(error!=null){hideCallLiveBanner();setCallStatus("Call invitation was not sent: "+safeError(error));refreshCallButtons();drainDeferredCallEvents();return;}
            activeControlCallId=callId;activeControlPeerDeviceId=null;activeControlMembershipEpoch=1;activeControlCallIsCaller=true;activeCallMediaMode=mode;callCameraEnabled=mode==2;
            armAndroidCallDeadline(callId,1);
            updateCallLiveBanner("Calling…",false);
            setCallStatus("Call request sent; waiting for an invite-delivery event. Endpoint setup and "+mediaName+" media are not ready.");refreshCallButtons();drainDeferredCallEvents();
        }));
    }
    private void drainDeferredCallEvents(){while(started&&!creatingControlCall&&!deferredCallEvents.isEmpty())handleAndroidCallEvent(deferredCallEvents.removeFirst());}
    private void armAndroidCallDeadline(UUID callId,int phase){
        if(callId==null||(phase!=1&&phase!=2))return;
        if(callId.equals(callDeadlineId)&&callDeadlinePhase==phase)return;
        if(callId.equals(callDeadlineId)&&callDeadlinePhase==2&&phase==1)return;
        cancelAndroidCallDeadline(null);
        callDeadlineId=callId;callDeadlinePhase=phase;
        final int armedPhase=phase;
        callDeadlineRunnable=()->{
            if(!callId.equals(callDeadlineId)||callDeadlinePhase!=armedPhase)return;
            callDeadlineId=null;callDeadlinePhase=0;callDeadlineRunnable=null;
            expireAndroidCall(callId,armedPhase);
        };
        handler.postDelayed(callDeadlineRunnable,phase==1?120_000L:60_000L);
    }
    private void cancelAndroidCallDeadline(UUID callId){
        if(callDeadlineId==null||(callId!=null&&!callDeadlineId.equals(callId)))return;
        if(callDeadlineRunnable!=null)handler.removeCallbacks(callDeadlineRunnable);
        callDeadlineId=null;callDeadlinePhase=0;callDeadlineRunnable=null;
    }
    private void expireAndroidCall(UUID callId,int phase){
        if(phase==1&&pendingIncomingCall!=null&&callId.toString().equals(pendingIncomingCall.optString("call_id"))){
            JSONObject expiredInvite=pendingIncomingCall;pendingIncomingCall=null;
            stopIncomingCallRing("ring_deadline");
            if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
            if(callController!=null)callController.declineInvite(expiredInvite);
            setCallStatus("Incoming invitation reached the 120-second ring deadline; signed decline sent through the hub.");return;
        }
        if(activeControlCallId==null||!activeControlCallId.equals(callId))return;
        if(phase==2&&(callMediaConnected||callReconnecting)){
            setCallStatus("An invited contact did not finish setup within 60 seconds. Your existing call continues.");
            return;
        }
        String reason=phase==1?"No eligible device answered within 120 seconds.":"Authenticated endpoint setup did not complete within 60 seconds.";
        if(callController!=null&&activeControlPeerDeviceId!=null){
            if(activeControlCallIsCaller)callController.endCall(callId,activeControlMembershipEpoch,activeControlPeerDeviceId);
            else callController.leaveCall(callId,activeControlMembershipEpoch,activeControlPeerDeviceId);
        }
        finishAndroidCallControl((phase==1?"Call expired: ":"Call setup timed out: ")+reason+" Signed QUIC/MOQT teardown was attempted; no media is declared connected.");
    }
    private void handleAndroidCallEvent(JSONObject event){

        String kind=event.optString("kind"),callId=event.optString("call_id"),peerUser=contact.optString("user_id","");
        if(creatingControlCall&&activeControlCallId==null){if(deferredCallEvents.size()<16)deferredCallEvents.addLast(event);return;}
        if("invite".equals(kind)&&peerUser.equals(event.optString("caller_user_id"))){
            if(activeControlCallId!=null||pendingIncomingCall!=null)return;
            pendingIncomingCall=event;
            try{armAndroidCallDeadline(UUID.fromString(event.getString("call_id")),1);}catch(Exception ignored){}
            String mode="video".equals(event.optString("media_mode"))?"video":"audio";
            JSONArray invitedMembers=event.optJSONArray("participants");
            // Group invitations stage a new room epoch; media readiness is not yet proven.
            boolean groupInvite=invitedMembers!=null&&invitedMembers.length()>2;
            boolean videoInvite="video".equals(mode);
            boolean canAnswerVideo=videoInvite&&!groupInvite&&callController!=null&&callController.nativeVideoAvailable();
            String title=groupInvite
                ? "Group call from "+contact.optString("display_name","contact")
                : "Incoming "+mode+" call from "+contact.optString("display_name","contact");
            String message=groupInvite
                ? "This invitation belongs to a group call with "+(invitedMembers.length()-1)+" other members. Answering stages sender keys for the new epoch. Declining affects only your invitation and never ends an established call."
                : canAnswerVideo ? "Choose video or audio only. Permissions are checked before sending your answer."
                : videoInvite ? "This device can answer with encrypted audio only. No camera access will be requested."
                : "Microphone access is checked before answering. No capture starts until encrypted audio tracks are authorized.";
            incomingCallDialog=new SereinAlertDialog.Builder(this).setTitle(title)
                .setMessage(message)
                .setNegativeButton("Decline",(dialog,which)->declineAndroidInvite())
                .setNeutralButton(canAnswerVideo?"Audio only":null,canAnswerVideo?(dialog,which)->acceptAndroidInvite():null)
                .setPositiveButton(canAnswerVideo?"Answer with video":"Answer",(dialog,which)->{
                    if(canAnswerVideo)answerAndroidInviteWithVideo();else acceptAndroidInvite();
                }).create();
            incomingCallDialog.setOnCancelListener(dialog->declineAndroidInvite());
            SereinUi.showStyledDialog(incomingCallDialog,true);
            startIncomingCallRing();
            setCallStatus("Incoming signed call invitation · waiting for explicit acceptance and authenticated endpoint setup.");
            return;
        }
        if(activeControlCallId==null||!activeControlCallId.toString().equals(callId)){
            // Authoritative single-seat signal. Checked before the inference below so
            // a device that already accepted never relies on guessing from the roster.
            if("seat_taken".equals(kind)&&pendingIncomingCall!=null&&pendingIncomingCall.optString("call_id").equals(callId)
                    && !engine.localDeviceId().equals(event.optString("sender_device_id"))){
                cancelAndroidCallDeadline(UUID.fromString(callId));stopIncomingCallRing("answered_elsewhere");pendingIncomingCall=null;
                if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
                setCallStatus("Answered on another of your devices. One account holds one seat per call, so this device cannot answer it too.");
                return;
            }
            if(("invite_withdrawn".equals(kind)||"call_refused".equals(kind))
                    &&pendingIncomingCall!=null&&pendingIncomingCall.optString("call_id").equals(callId)){
                cancelAndroidCallDeadline(UUID.fromString(callId));stopIncomingCallRing(kind);pendingIncomingCall=null;
                if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
                setCallStatus("invite_withdrawn".equals(kind)
                    ?"That invitation was withdrawn because this account joined another call. One account holds one active call across all of its devices."
                    :"The hub refused this call because one of the accounts is already in another call.");
                return;
            }
            if("security_ended".equals(kind)){
                cancelAndroidCallDeadline(UUID.fromString(callId));stopIncomingCallRing("security_ended");pendingIncomingCall=null;
                if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
                setCallStatus("The hub ended that call for security reasons. Start a new call with fresh keys.");
                return;
            }
            if("participant_connecting".equals(kind)&&pendingIncomingCall!=null&&pendingIncomingCall.optString("call_id").equals(callId)){
                JSONArray participants=event.optJSONArray("participants");
                String selfUser=engine.localUserId();
                for(int i=0;participants!=null&&i<participants.length();i++){JSONObject p=participants.optJSONObject(i);if(p!=null&&selfUser!=null&&selfUser.equals(p.optString("user_id"))&&p.has("device_id")&&!p.isNull("device_id")&&!engine.localDeviceId().equals(p.optString("device_id"))){
                    cancelAndroidCallDeadline(UUID.fromString(callId));stopIncomingCallRing("answered_elsewhere");pendingIncomingCall=null;if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;setCallStatus("Answered on another device.");break;
                }}
            }
            return;
        }
        activeControlMembershipEpoch=Math.max(1,event.optLong("membership_epoch",activeControlMembershipEpoch));
        switch(kind){
            case "calling": setCallStatus("Ringing\u2026 the hub authorized this call and delivered the invitation to the pinned recipient device. Waiting for an answer; Connected appears only after encrypted audio is verified in both directions.");updateCallLiveBanner("Ringing…",false);break;
            case "participant_connecting":
                JSONArray participants=event.optJSONArray("participants");
                int joinedCount=0,acceptedPending=0;
                for(int i=0;participants!=null&&i<participants.length();i++){
                    JSONObject p=participants.optJSONObject(i);
                    if(p==null)continue;
                    if(p.optBoolean("joined"))joinedCount++;
                    else if(!p.isNull("device_id"))acceptedPending++;
                    if(peerUser.equals(p.optString("user_id"))&&!p.isNull("device_id"))activeControlPeerDeviceId=p.optString("device_id");
                }
                boolean isGroupUpgrade=(callMediaConnected||callReconnecting)&&joinedCount>=2&&acceptedPending>=1;
                if(!isGroupUpgrade)armAndroidCallDeadline(activeControlCallId,2);
                setCallStatus(isGroupUpgrade
                    ?"A new participant accepted · staging sender keys while your existing call continues."
                    :"Recipient accepted · awaiting authenticated endpoint setup. No call is Connected until bidirectional media is verified.");break;
            case "participant_joined": setCallStatus("Hub reports endpoint setup completion only; this is not media readiness. NOT CONNECTED.");break;
            case "setup_failed": if(establishedRoomContinues(event)){setCallStatus("An invited contact could not complete endpoint setup. The existing call continues.");break;} finishAndroidCallControl("Endpoint setup failed or expired; no media was active.");break;
            case "declined": if(establishedRoomContinues(event)){setCallStatus("An invited contact declined. The existing call continues.");break;} finishAndroidCallControl("Call invitation declined.");break;
            case "expired": if(establishedRoomContinues(event)){setCallStatus("A pending invitation expired. The existing call continues.");break;} finishAndroidCallControl("Call invitation expired; no media was active.");break;
            case "participant_left": if(establishedRoomContinues(event)){setCallStatus("An invited participant left. The remaining participants stay connected.");break;} finishAndroidCallControl("Call-control session ended; no media was active.");break;
            case "ended": finishAndroidCallControl("Call-control session ended; no media was active.");break;
            case "security_ended": finishAndroidCallControl("The hub ended this call for security reasons. Start a new call with fresh keys.");break;
            case "seat_taken": finishAndroidCallControl("This call\u2019s seat was claimed by another of your devices.");break;
            case "call_refused": if(callController!=null)callController.stopActiveCallLocally(); finishAndroidCallControl("This call was not placed: one of the accounts is already in another call on another device.");break;
            case "invite_withdrawn": if(callController!=null)callController.stopActiveCallLocally(); finishAndroidCallControl("The invited account joined another call, so this call could not be placed. One account holds one active call across all of its devices.");break;
            case "participant_reconnecting":
                if(!callReconnecting)setCallStatus("The other device is reconnecting. The hub holds its seat for a bounded grace window; Connected and mutual media readiness must be proven again.");
                break;
            case "participant_reconnected":
                setCallStatus("The other device reconnected. The call stays not Connected until the endpoints re-prove the call keys and mutual media readiness.");break;
            case "participant_invited": setCallStatus("A contact was invited into this call. Existing participants stay connected while they answer and stage keys.");break;
            default: break;
        }
    }

    /** A late invitee's failure/decline/leave is not a teardown while another joined pair remains. */
    private boolean establishedRoomContinues(JSONObject event){
        if(event==null||engine==null||activeControlCallId==null||(!callMediaConnected&&!callReconnecting))return false;
        JSONArray participants=event.optJSONArray("participants");
        if(participants==null)return false;
        int joined=0;boolean self=false;
        for(int i=0;i<participants.length();i++){
            JSONObject p=participants.optJSONObject(i);
            if(p==null||!p.optBoolean("joined"))continue;
            joined++;
            if(engine.localUserId()!=null&&engine.localUserId().equals(p.optString("user_id"))
                    &&engine.localDeviceId().equals(p.optString("device_id")))self=true;
        }
        return joined>=2&&self;
    }
    private void acceptAndroidInvite(){
        JSONObject invite=pendingIncomingCall;if(invite==null||callController==null)return;
        answerAndroidInvite(invite,false);
    }
    private void answerAndroidInviteWithVideo(){
        JSONObject invite=pendingIncomingCall;if(invite==null||callController==null)return;
        answerAndroidInvite(invite,true);
    }
    private void answerAndroidInvite(JSONObject invite,boolean withVideo){
        if(isFinishing()||isDestroyed()||callController==null||invite!=pendingIncomingCall||activeControlCallId!=null)return;
        if(checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
            pendingAnswerInvite=invite;pendingAnswerWithVideo=withVideo;
            requestPermissions(new String[]{android.Manifest.permission.RECORD_AUDIO},REQUEST_CALL_AUDIO_PERMISSION);return;
        }
        if(withVideo&&checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
            pendingAnswerInvite=invite;pendingAnswerWithVideo=true;
            requestPermissions(new String[]{android.Manifest.permission.CAMERA},REQUEST_CALL_CAMERA_PERMISSION);return;
        }
        JSONArray invitedMembers=invite.optJSONArray("participants");
        boolean groupInvite=invitedMembers!=null&&invitedMembers.length()>2;
        boolean keepVideoMode=!groupInvite&&"video".equals(invite.optString("media_mode"))&&callController.nativeVideoAvailable();
        boolean video=withVideo&&keepVideoMode;
        try{activeControlCallId=UUID.fromString(invite.getString("call_id"));activeControlPeerDeviceId=invite.getString("caller_device_id");activeControlMembershipEpoch=invite.getLong("membership_epoch");activeControlCallIsCaller=false;activeCallMediaMode=keepVideoMode?2:1;lastRequestedCallMode=activeCallMediaMode;callCameraEnabled=video;}
        catch(Exception invalid){stopIncomingCallRing("malformed_invite");cancelAndroidCallDeadline(null);if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;pendingIncomingCall=null;setCallStatus("Incoming call context was malformed.");refreshCallButtons();return;}
        hideCallEndedBanner();
        updateCallLiveBanner("Connecting…",false);
        pendingIncomingCall=null;incomingCallDialog=null;stopIncomingCallRing("answered");armAndroidCallDeadline(activeControlCallId,2);
        setCallStatus(video?"Sending signed video answer; waiting for authenticated endpoint setup. No media is active.":"Sending signed answer; waiting for authenticated endpoint setup. No media is active.");refreshCallButtons();
        callController.answerInvite(invite,video).whenComplete((ignored,error)->runOnUiThread(()->{if(isFinishing())return;if(error!=null){finishAndroidCallControl("Answer failed: "+safeError(error));}else setCallStatus("Answer accepted by the hub. Connecting\u2026 endpoint setup is running; Connected appears only after encrypted audio is verified in both directions.");}));
    }
    private void startConfirmedAndroidAudio(UUID callId){
        if(callController==null||activeControlCallId==null||!activeControlCallId.equals(callId))return;
        try{
            callController.startConfirmedAudio();
            // Keep microphone capture alive if the user leaves the app mid-call.
            SereinCallForegroundService.start(this, contact==null?"":contact.optString("display_name",""), activeCallMediaMode==2, contact==null?null:contact.optString("user_id",null));
            if(activeCallMediaMode==2){attachCallVideoSurface();ensureCallCameraButton();callController.setCameraEnabled(callCameraEnabled);}
            setCallStatus("Authenticated media tracks requested. Encrypted capture/playback is starting; NOT CONNECTED until encrypted audio is verified both ways.");
        }catch(RuntimeException failure){
            setCallStatus("Encrypted Android audio could not start: "+safeError(failure)+" NOT CONNECTED.");
            finishAndroidCallControl("Audio media start failed closed; no call is connected.");
        }
    }

    @Override public void onRequestPermissionsResult(int requestCode,String[] permissions,int[] grantResults){
        super.onRequestPermissionsResult(requestCode,permissions,grantResults);
        boolean granted=grantResults.length>0&&grantResults[0]==android.content.pm.PackageManager.PERMISSION_GRANTED;
        if(requestCode==REQUEST_CALL_CAMERA_PERMISSION){
            if(pendingToggleCamera){
                pendingToggleCamera=false;
                if(granted&&activeCallMediaMode==2&&callController!=null){
                    callCameraEnabled=true;
                    callController.setCameraEnabled(true);
                    if(callCameraButton!=null)callCameraButton.setText("Camera off");
                    setCallStatus("Camera capture enabled. Video is sent only after authenticated track authorization.");
                    refreshCallActionButtons();
                }else if(!granted){
                    setCallStatus("Camera permission denied. Encrypted audio continues.");
                }
                return;
            }
            if(!granted) callCameraEnabled=false;
            if(pendingAnswerInvite!=null){
                JSONObject invite=pendingAnswerInvite;boolean video=pendingAnswerWithVideo;
                pendingAnswerInvite=null;pendingAnswerWithVideo=false;
                if(invite!=pendingIncomingCall)return;
                if(!granted&&video){
                    new SereinAlertDialog.Builder(this).setTitle("Camera permission denied")
                        .setMessage("No video answer was sent. You can answer with audio only.")
                        .setNegativeButton("Decline",(dialog,which)->declineAndroidInvite())
                        .setPositiveButton("Audio only",(dialog,which)->answerAndroidInvite(invite,false)).show();
                    return;
                }
                if(granted)answerAndroidInvite(invite,video);
                return;
            }
            int mode=pendingStartCallMode;
            if(!granted&&mode==2){pendingStartCallMode=0;setCallStatus("Camera permission was denied, so no video invitation was sent. Enable it in Settings or choose an audio call.");return;}
            pendingStartCallMode=0;if(granted&&(mode==1||mode==2))continueAndroidStart(mode);
            return;
        }
        if(requestCode!=REQUEST_CALL_AUDIO_PERMISSION)return;
        if(!granted){
            JSONObject deniedInvite=pendingAnswerInvite;
            pendingAnswerInvite=null;pendingAnswerWithVideo=false;pendingStartCallMode=0;
            if(activeControlCallId!=null){setCallStatus("Microphone permission was denied. Ending the call; no audio was captured.");endAndroidCallControl();}
            else if(deniedInvite!=null&&deniedInvite==pendingIncomingCall){
                stopIncomingCallRing("permission_denied");
                try{cancelAndroidCallDeadline(UUID.fromString(deniedInvite.getString("call_id")));}catch(Exception ignored){cancelAndroidCallDeadline(null);}
                if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
                pendingIncomingCall=null;
                if(callController!=null)callController.declineInvite(deniedInvite);
                setCallStatus("Microphone permission was denied, so the incoming call was declined and no audio was captured.");
            }
            else setCallStatus("Microphone permission was denied, so no call was sent or answered.");
            return;
        }
        if(pendingAnswerInvite!=null){
            JSONObject invite=pendingAnswerInvite;boolean video=pendingAnswerWithVideo;
            pendingAnswerInvite=null;pendingAnswerWithVideo=false;
            if(invite!=pendingIncomingCall)return;
            if(video&&checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
                pendingAnswerInvite=invite;pendingAnswerWithVideo=true;
                requestPermissions(new String[]{android.Manifest.permission.CAMERA},REQUEST_CALL_CAMERA_PERMISSION);
            } else answerAndroidInvite(invite,video);
            return;
        }
        if(pendingStartCallMode!=0){
            int mode=pendingStartCallMode;pendingStartCallMode=0;
            if(mode==2&&checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
                pendingStartCallMode=mode;requestPermissions(new String[]{android.Manifest.permission.CAMERA},REQUEST_CALL_CAMERA_PERMISSION);
            } else continueAndroidStart(mode);
        }
    }
    private void attachCallVideoSurface(){
        if(callVideoView==null||activeCallMediaMode!=2||activeControlCallId==null)return;
        callPipContainer.setVisibility(View.VISIBLE);
        callVideoView.setVisibility(View.VISIBLE);
        callVideoView.setContentDescription(callRemoteVideoVisible?"Decoded remote video":"Waiting for remote video");
        android.graphics.SurfaceTexture texture=callVideoView.getSurfaceTexture();
        if(texture!=null&&(callVideoSurface==null||!callVideoSurface.isValid())){
            if(callVideoSurface!=null)callVideoSurface.release();
            callVideoSurface=new android.view.Surface(texture);
            if(callController!=null)callController.setVideoSurface(callVideoSurface);
        }
    }
    private void ensureCallCameraButton(){
        if(callCameraButton==null||callActionRow==null)return;
        callCameraButton.setVisibility(activeCallMediaMode==2?View.VISIBLE:View.GONE);
    }
    private void toggleCallCamera(){
        if(activeCallMediaMode!=2||callController==null)return;
        if(!callCameraEnabled&&checkSelfPermission(android.Manifest.permission.CAMERA)!=android.content.pm.PackageManager.PERMISSION_GRANTED){
            pendingToggleCamera=true;
            requestPermissions(new String[]{android.Manifest.permission.CAMERA},REQUEST_CALL_CAMERA_PERMISSION);
            return;
        }
        callCameraEnabled=!callCameraEnabled;
        callController.setCameraEnabled(callCameraEnabled);
        if(callCameraButton!=null)callCameraButton.setText(callCameraEnabled?"Camera off":"Camera on");
        setCallStatus(callCameraEnabled?"Camera capture enabled. Video is sent only after authenticated track authorization.":"Camera off. Encrypted audio continues.");
        refreshCallActionButtons();
    }

    private void declineAndroidInvite(){
        JSONObject invite=pendingIncomingCall;pendingIncomingCall=null;incomingCallDialog=null;
        stopIncomingCallRing("declined");
        if(invite==null){cancelAndroidCallDeadline(null);return;}
        try{cancelAndroidCallDeadline(UUID.fromString(invite.getString("call_id")));}catch(Exception ignored){cancelAndroidCallDeadline(null);}
        if(callController==null)return;
        callController.declineInvite(invite).whenComplete((ignored,error)->runOnUiThread(()->{if(!isFinishing())setCallStatus(error==null?"Signed decline sent through QUIC/MOQT.":"Decline failed: "+safeError(error));}));
    }
    private void leaveConversationSafely(){
        if(incomingCallDialog!=null&&incomingCallDialog.isShowing()){declineAndroidInvite();return;}
        if(activeControlCallId!=null){endAndroidCallControl(true);return;}
        finish();
    }
    private void endAndroidCallControl(){endAndroidCallControl(false);}
    private void endAndroidCallControl(boolean finishAfter){
        if(activeControlCallId==null||callController==null||activeControlPeerDeviceId==null){
            if(finishAfter&&activeControlCallId!=null){setCallStatus("Cannot safely leave while the QUIC hub teardown route is unavailable. Stay here and retry when transport is ready.");return;}
            finishAndroidCallControl("Call-control session closed locally; no media was active.");if(finishAfter)finish();return;
        }
        UUID callId=activeControlCallId;long epoch=activeControlMembershipEpoch;String peerDevice=activeControlPeerDeviceId;
        // Stop capture and release call keys before waiting for the remote end request.
        callController.stopActiveCallLocally();
        callMediaConnected=false;refreshCallActionButtons();
        CompletableFuture<Void> sent=activeControlCallIsCaller?callController.endCall(callId,epoch,peerDevice):callController.leaveCall(callId,epoch,peerDevice);
        sent.whenComplete((ignored,error)->runOnUiThread(()->{
            if(isFinishing())return;
            if(error!=null){
                callController.stopActiveCallLocally();callMediaConnected=false;refreshCallActionButtons();
                setCallStatus("Signed end/leave failed: "+safeError(error)+" Local capture/playback stopped. Retry hub teardown before leaving.");
                if(!finishAfter)refreshCallButtons();
                return;
            }
            finishAndroidCallControl("Signed end/leave sent through QUIC/MOQT · local media stopped.");
            if(finishAfter)finish();
        }));
    }
    /** Live connected duration, shown only while encrypted audio is verified in both directions. */
    private void startCallDurationTicker(){
        if(!callMediaConnected||callDurationRunnable!=null)return;
        if(callConnectedAtMs==0)callConnectedAtMs=System.currentTimeMillis()-callPausedElapsedMs;
        callDurationRunnable=()->{
            callDurationRunnable=null;
            if(!callMediaConnected||isFinishing())return;
            Long coreElapsed=callController==null?null:callController.connectedElapsedMs();
            long seconds=coreElapsed!=null?Math.max(0,coreElapsed/1000):Math.max(0,(System.currentTimeMillis()-callConnectedAtMs)/1000);
            String clock=String.format(java.util.Locale.ROOT,"%02d:%02d",seconds/60,seconds%60);
            if(callLiveTimer!=null){callLiveTimer.setText(clock);callLiveTimer.setVisibility(View.VISIBLE);}
            if(callStageBadge!=null)updateCallStageBadge(clock);
            if(callAudioPipLabel!=null&&!callRemoteVideoVisible)callAudioPipLabel.setText(contact.optString("display_name","Call")+"\n"+clock);
            setCallStatus(String.format(java.util.Locale.ROOT,
                "Connected · %02d:%02d · encrypted audio verified in both directions.",seconds/60,seconds%60));
            startCallDurationTicker();
        };
        handler.postDelayed(callDurationRunnable,1000);
    }
    /** The reconnect window pauses the timer; the anchor is kept so it resumes, not restarts. */
    private void pauseCallDurationTicker(){
        if(callDurationRunnable!=null)handler.removeCallbacks(callDurationRunnable);
        callDurationRunnable=null;
        if(callConnectedAtMs>0)callPausedElapsedMs=Math.max(0,System.currentTimeMillis()-callConnectedAtMs);
        callMediaConnected=false;
    }
    private void stopCallDurationTicker(){
        if(callDurationRunnable!=null)handler.removeCallbacks(callDurationRunnable);
        callDurationRunnable=null;callConnectedAtMs=0;callPausedElapsedMs=0;callReconnecting=false;
    }
    /** OS-owned ringtone, vibration, and full-screen call notification; never a bundled tone. */
    private void startIncomingCallRing(){
        try{
            if(callRinger==null)callRinger=new SereinCallRinger(this);
            boolean videoInvite=pendingIncomingCall!=null&&"video".equals(pendingIncomingCall.optString("media_mode"));
            callRinger.start(contact.optString("display_name","contact"),videoInvite);
        }catch(RuntimeException ignored){}
    }
    private void stopIncomingCallRing(String reason){
        try{ if(callRinger!=null)callRinger.stop(reason); }catch(RuntimeException ignored){}
    }
    private void finishAndroidCallControl(String message){
        cancelAndroidCallDeadline(null);
        // Capture is gone: drop the foreground-call notification with it.
        SereinCallForegroundService.stop(this);
        stopCallDurationTicker();
        stopIncomingCallRing("teardown");
        activeControlCallId=null;activeControlPeerDeviceId=null;activeControlMembershipEpoch=1;activeControlCallIsCaller=false;pendingIncomingCall=null;
        pendingStartCallMode=0;pendingAnswerInvite=null;pendingAnswerWithVideo=false;
        callMediaConnected=false;callGroupAudioActive=false;callMuted=false;callSpeakerphoneEnabled=false;
        activeCallMediaMode=1;callCameraEnabled=false;callRemoteVideoVisible=false;
        if(callController!=null)callController.setVideoSurface(null);
        if(callVideoSurface!=null){callVideoSurface.release();callVideoSurface=null;}
        if(callVideoView!=null)callVideoView.setVisibility(View.GONE);
        if(callPipContainer!=null)callPipContainer.setVisibility(View.GONE);
        if(callPipButton!=null)callPipButton.setVisibility(View.GONE);
        if(callCameraButton!=null)callCameraButton.setVisibility(View.GONE);
        hideCallLiveBanner();
        refreshCallActionButtons();
        if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();incomingCallDialog=null;
        setCallStatus(message);refreshCallButtons();
        if(!isFinishing()&&!isDestroyed()&&message!=null&&!message.isEmpty())showCallEndedBanner(message);
    }
    private boolean callGroupAudioActive;
    private void toggleCallMute(){
        if((!callMediaConnected&&!callGroupAudioActive)||callController==null)return;
        try{callMuted=!callMuted;callController.setMuted(callMuted);refreshCallActionButtons();setCallStatus(callMuted?"Microphone muted · encrypted audio playback continues.":"Microphone unmuted · encrypted call continues.");}
        catch(RuntimeException failure){callMuted=false;refreshCallActionButtons();setCallStatus("Could not change microphone mute state: "+safeError(failure));}
    }
    private void toggleCallSpeakerphone(){
        if(!callMediaConnected||callController==null)return;
        try{callSpeakerphoneEnabled=!callSpeakerphoneEnabled;callController.setSpeakerphoneEnabled(callSpeakerphoneEnabled);refreshCallActionButtons();setCallStatus(callSpeakerphoneEnabled?"Speakerphone enabled · check your surroundings for privacy.":"Speakerphone disabled · audio routed to the current private output.");}
        catch(RuntimeException failure){callSpeakerphoneEnabled=false;refreshCallActionButtons();setCallStatus("Could not change audio route: "+safeError(failure));}
    }
    private void refreshCallActionButtons(){
        boolean visible=(callMediaConnected||callGroupAudioActive)&&activeControlCallId!=null;
        if(callActionRow!=null)callActionRow.setVisibility(visible?View.VISIBLE:View.GONE);
        int neutralBg=SereinUi.isDark(this)?0xFF202C33:0xFFF1F5F3;
        int neutralFg=SereinUi.text(this);
        int activeBg=SereinUi.accent(this);
        int activeFg=SereinUi.isDark(this)?0xFF0B201A:0xFFFFFFFF;
        if(callCameraButton!=null){
            boolean videoControlActive=(callMediaConnected||callGroupAudioActive)&&activeCallMediaMode==2;
            callCameraButton.setVisibility(videoControlActive?View.VISIBLE:View.GONE);
            styleCallActionButton(callCameraButton,
                callCameraEnabled?R.drawable.ic_media_video_24:R.drawable.ic_call_video_off_24,
                callCameraEnabled?"Cam on":"Cam off",
                callCameraEnabled?activeBg:neutralBg,
                callCameraEnabled?activeFg:neutralFg);
            callCameraButton.setContentDescription(callCameraEnabled?"Stop sending camera frames":"Start sending camera frames");
        }
        if(muteCallButton!=null){
            styleCallActionButton(muteCallButton,
                callMuted?R.drawable.ic_call_mic_off_24:R.drawable.ic_call_mic_24,
                callMuted?"Unmute":"Mute",
                callMuted?0xFFB45309:neutralBg,
                callMuted?0xFFFFFFFF:neutralFg);
            muteCallButton.setContentDescription(callMuted?"Unmute microphone":"Mute microphone");
            muteCallButton.setEnabled(visible);
        }
        if(speakerCallButton!=null){
            styleCallActionButton(speakerCallButton,
                callSpeakerphoneEnabled?R.drawable.ic_call_speaker_24:R.drawable.ic_call_speaker_off_24,
                callSpeakerphoneEnabled?"Earpiece":"Speaker",
                callSpeakerphoneEnabled?activeBg:neutralBg,
                callSpeakerphoneEnabled?activeFg:neutralFg);
            speakerCallButton.setContentDescription(callSpeakerphoneEnabled?"Route call audio away from speakerphone":"Route call audio to speakerphone");
            speakerCallButton.setEnabled(callMediaConnected);
        }
        if(addPersonCallButton!=null){
            styleCallActionButton(addPersonCallButton,R.drawable.ic_call_add_person_24,"Add",neutralBg,neutralFg);
            addPersonCallButton.setEnabled(visible&&callController!=null);
            addPersonCallButton.setVisibility(visible?View.VISIBLE:View.GONE);
        }
        if(endCallButton!=null){
            styleCallActionButton(endCallButton,R.drawable.ic_call_end_24,"End",0xFFD93025,0xFFFFFFFF);
            endCallButton.setEnabled(activeControlCallId!=null);
            endCallButton.setVisibility(activeControlCallId!=null?View.VISIBLE:View.GONE);
        }
        if(callPipButton!=null&&!isInPictureInPictureMode()){
            callPipButton.setVisibility((callMediaConnected||callRemoteVideoVisible)&&activeControlCallId!=null?View.VISIBLE:View.GONE);
        }
        if(callBannerPipButton!=null&&!isInPictureInPictureMode()){
            callBannerPipButton.setVisibility(callMediaConnected&&activeCallMediaMode!=2&&activeControlCallId!=null?View.VISIBLE:View.GONE);
        }
        updateCallStageBadge();
    }
    private void styleCallActionButton(Button button,int iconRes,String label,int bgColor,int fgColor){
        button.setText(label);
        button.setTextColor(fgColor);
        button.setAllCaps(false);
        button.setMaxLines(1);
        button.setSingleLine(true);
        button.setEllipsize(android.text.TextUtils.TruncateAt.END);
        button.setTextSize(SereinUi.fontSize(this,10));
        button.setPadding(dp(2),dp(6),dp(2),dp(6));
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setMinHeight(dp(54));
        button.setBackground(SereinUi.shape(this,bgColor,14));
        android.graphics.drawable.Drawable icon=getDrawable(iconRes);
        if(icon!=null){
            icon=icon.mutate();
            icon.setTint(fgColor);
            icon.setBounds(0,0,dp(21),dp(21));
            button.setCompoundDrawables(null,icon,null,null);
            button.setCompoundDrawablePadding(dp(2));
        }
    }
    private void updateCallLiveBanner(String label,boolean showTimer){
        if(callLiveBanner==null)return;
        callLiveBanner.setVisibility(View.VISIBLE);
        String peerName=contact==null?"Call":contact.optString("display_name","Call");
        if(callLiveTitle!=null)callLiveTitle.setText(peerName+" · "+label);
        if(callLiveTimer!=null){
            if(!showTimer){callLiveTimer.setVisibility(View.GONE);callLiveTimer.setText("");}
            else if(callLiveTimer.getText().length()==0)callLiveTimer.setVisibility(View.VISIBLE);
        }
        updateCallStageBadge();
    }
    private void hideCallLiveBanner(){
        if(callLiveBanner!=null)callLiveBanner.setVisibility(View.GONE);
        if(callLiveTimer!=null){callLiveTimer.setText("");callLiveTimer.setVisibility(View.GONE);}
    }
    private void updateCallStageBadge(){updateCallStageBadge(callLiveTimer==null?"":callLiveTimer.getText().toString());}
    private void updateCallStageBadge(String clock){
        if(callStageBadge==null)return;
        String peerName=contact==null?"Call":contact.optString("display_name","Call");
        if(callRemoteVideoVisible){
            callStageBadge.setText(clock.isEmpty()?peerName:peerName+" · "+clock);
        }else if(activeCallMediaMode==2){
            callStageBadge.setText(clock.isEmpty()?"Waiting for remote video":peerName+" · "+clock+" · audio live");
        }else{
            callStageBadge.setText(clock.isEmpty()?peerName:peerName+" · "+clock);
        }
    }
    private void showCallEndedBanner(String message){
        if(callEndedBanner==null||callEndedText==null)return;
        callEndedText.setText(message);
        callEndedBanner.setVisibility(View.VISIBLE);
    }
    private void hideCallEndedBanner(){
        if(callEndedBanner!=null)callEndedBanner.setVisibility(View.GONE);
    }
    private void updateVideoTransform(int viewWidth,int viewHeight){
        if(callVideoView==null||viewWidth<=0||viewHeight<=0)return;
        float videoRatio=640f/480f;
        float viewRatio=(float)viewWidth/(float)viewHeight;
        float scaleX=1f,scaleY=1f;
        if(viewRatio>videoRatio){scaleX=videoRatio/viewRatio;}
        else{scaleY=viewRatio/videoRatio;}
        android.graphics.Matrix matrix=new android.graphics.Matrix();
        matrix.setScale(scaleX,scaleY,viewWidth/2f,viewHeight/2f);
        callVideoView.setTransform(matrix);
    }
    private void showAddPersonPicker(){
        if(callController==null||activeControlCallId==null||(!callMediaConnected&&!callGroupAudioActive)){toast("Connect the call before adding someone.");return;}
        api.contacts((result,error)->runOnUiThread(()->{
            if(isFinishing()||isDestroyed())return;
            if(error!=null||!(result instanceof JSONArray)){toast("Could not load accepted contacts.");return;}
            JSONArray rows=(JSONArray)result;
            String selfUser=engine==null?"":engine.localUserId();
            String currentPeer=contact==null?"":contact.optString("user_id","");
            java.util.Set<String> roomMemberIds=callController.currentRoomParticipantUserIds();
            java.util.Map<String,String> namesById=new java.util.HashMap<>();
            if(contact!=null)namesById.put(currentPeer,contact.optString("display_name",contact.optString("username","Contact")));
            for(int i=0;i<rows.length();i++){
                JSONObject row=rows.optJSONObject(i);
                if(row!=null&&!row.optString("user_id","").isEmpty())
                    namesById.put(row.optString("user_id"),row.optString("display_name",row.optString("username","Contact")));
            }
            LinearLayout rootSheet=SereinUi.column(this);rootSheet.setPadding(dp(14),dp(12),dp(14),dp(12));
            rootSheet.addView(SereinUi.label(this,"IN THIS CALL"),SereinUi.margin(this,-1,-2,0,0,0,6));
            LinearLayout rosterBox=SereinUi.column(this);
            String selfMeta=(callMuted?"Muted":"Mic on")+(activeCallMediaMode==2?(callCameraEnabled?" · Camera on":" · Camera off"):" · Audio only");
            rosterBox.addView(buildRosterRow("You",selfMeta,true),SereinUi.margin(this,-1,-2,0,0,0,4));
            java.util.List<JSONObject> participants=callController.currentRoomParticipants();
            java.util.Set<String> shownUsers=new java.util.HashSet<>();
            shownUsers.add(selfUser);
            for(JSONObject p:participants){
                String uid=p.optString("user_id","");
                if(uid.isEmpty()||!shownUsers.add(uid))continue;
                String label=namesById.getOrDefault(uid,"Participant");
                String state=p.optBoolean("joined")?"Joined call":(!p.isNull("device_id")?"Connecting…":"Invited");
                rosterBox.addView(buildRosterRow(label,state,p.optBoolean("joined")),SereinUi.margin(this,-1,-2,0,0,0,4));
            }
            if(!currentPeer.isEmpty()&&shownUsers.add(currentPeer)){
                rosterBox.addView(buildRosterRow(namesById.getOrDefault(currentPeer,"Contact"),callMediaConnected?"In this call":"Connecting…",callMediaConnected),SereinUi.margin(this,-1,-2,0,0,0,4));
            }
            rootSheet.addView(rosterBox,SereinUi.margin(this,-1,-2,0,0,0,10));
            rootSheet.addView(SereinUi.divider(this),SereinUi.margin(this,-1,1,0,0,0,10));
            rootSheet.addView(SereinUi.label(this,"ADD ACCEPTED CONTACT"),SereinUi.margin(this,-1,-2,0,0,0,6));
            EditText search=SereinUi.field(this,"Search contacts…",false);
            rootSheet.addView(search,SereinUi.margin(this,-1,dp(40),0,0,0,8));
            LinearLayout list=SereinUi.column(this);
            final Dialog picker=new Dialog(this);
            picker.setTitle("Call participants");
            final Runnable renderFiltered=()->{
                list.removeAllViews();
                String query=search.getText()==null?"":search.getText().toString().trim().toLowerCase(java.util.Locale.ROOT);
                int added=0;
                for(int i=0;i<rows.length();i++){
                    JSONObject row=rows.optJSONObject(i);
                    if(row==null||row.optBoolean("deleted")||row.optBoolean("blocked")||row.optBoolean("history_only"))continue;
                    String uid=row.optString("user_id","");
                    if(uid.isEmpty()||uid.equals(selfUser))continue;
                    String name=row.optString("display_name",row.optString("username","Contact"));
                    if(!query.isEmpty()&&!name.toLowerCase(java.util.Locale.ROOT).contains(query))continue;
                    boolean inCall=uid.equals(currentPeer)||roomMemberIds.contains(uid);
                    JSONArray devs=row.optJSONArray("devices");
                    java.util.List<String> devIds=new java.util.ArrayList<>();
                    for(int d=0;devs!=null&&d<devs.length();d++){
                        JSONObject dev=devs.optJSONObject(d);
                        if(dev!=null&&!dev.optString("id","").isEmpty()&&!dev.optString("id","").equals(engine.localDeviceId()))
                            devIds.add(dev.optString("id"));
                    }
                    Button item=SereinUi.button(this,inCall?(name+" · In this call"):(devIds.isEmpty()?(name+" · Offline"):name),!inCall&&!devIds.isEmpty());
                    item.setEnabled(!inCall&&!devIds.isEmpty());
                    item.setOnClickListener(v->{
                        picker.dismiss();
                        // Only locally pinned identities are ever trusted by SereinCallRoomSession.
                        callController.addMember(uid,devIds,null).whenComplete((ignored,err)->runOnUiThread(()->{
                            if(err!=null)toast("Could not invite "+name+": "+safeError(err));
                            else setCallStatus("Invited "+name+" into this call. Their device key must already be pinned; your call continues while they answer.");
                        }));
                    });
                    list.addView(item,SereinUi.margin(this,-1,dp(44),0,3,0,3));
                    added++;
                }
                if(added==0)list.addView(SereinUi.text(this,query.isEmpty()?"No accepted contacts to invite.":"No contacts match \""+query+"\".",12,SereinUi.muted(this),false));
            };
            search.addTextChangedListener(new android.text.TextWatcher(){
                @Override public void beforeTextChanged(CharSequence s,int st,int c,int a){}
                @Override public void onTextChanged(CharSequence s,int st,int b,int c){renderFiltered.run();}
                @Override public void afterTextChanged(android.text.Editable e){}
            });
            renderFiltered.run();
            ScrollView sc=new ScrollView(this);sc.addView(list);
            rootSheet.addView(sc,new LinearLayout.LayoutParams(-1,-2));
            picker.setContentView(rootSheet);
            picker.show();
            if(picker.getWindow()!=null)picker.getWindow().setLayout(Math.min(getResources().getDisplayMetrics().widthPixels-dp(24),dp(480)),-2);
        }));
    }
    private LinearLayout buildRosterRow(String name,String detail,boolean active){
        LinearLayout row=SereinUi.row(this);
        row.setPadding(dp(10),dp(7),dp(10),dp(7));
        row.setBackground(SereinUi.shape(this,SereinUi.isDark(this)?0xFF1F2C33:0xFFF1F5F3,12));
        TextView avatar=SereinUi.avatar(this,name.isEmpty()?"S":name.substring(0,1).toUpperCase(java.util.Locale.ROOT),30);
        row.addView(avatar,SereinUi.margin(this,30,30,0,0,10,0));
        LinearLayout meta=SereinUi.column(this);
        meta.addView(SereinUi.text(this,name,13,SereinUi.text(this),true));
        meta.addView(SereinUi.text(this,detail,10,active?SereinUi.accent(this):SereinUi.muted(this),false));
        row.addView(meta,new LinearLayout.LayoutParams(0,-2,1));
        return row;
    }
    private void setCallStatus(String value){callStatusText=value;if(status!=null)status.setText(value);}
    private int dp(float value){return (int)(value*getResources().getDisplayMetrics().density+0.5f);}
    private void buildUi(){
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setBackgroundColor(SereinUi.chatBackground(this));
        LinearLayout top=SereinUi.row(this);top.setPadding(dp(8),dp(6),dp(8),dp(6));top.setBackgroundColor(SereinUi.surface(this));
        Button back=SereinUi.button(this,"←",false);back.setContentDescription("Back to chats");back.setTextSize(22);back.setPadding(0,0,0,0);back.setBackgroundColor(android.graphics.Color.TRANSPARENT);top.addView(back,new LinearLayout.LayoutParams(dp(40),dp(48)));back.setOnClickListener(v->leaveConversationSafely());
        String displayName=contact.optString("display_name","Conversation");String initial=displayName.isEmpty()?"S":displayName.substring(0,1).toUpperCase(java.util.Locale.getDefault());TextView avatar=SereinUi.avatar(this,initial,42);avatar.setBackground(SereinUi.shape(this,SereinUi.accent(this),21));LinearLayout.LayoutParams avatarParams=SereinUi.margin(this,42,42,1,0,10,0);top.addView(avatar,avatarParams);
        LinearLayout titleBox=SereinUi.column(this);TextView title=SereinUi.text(this,displayName,17,SereinUi.text(this),true);title.setMaxLines(1);titleBox.addView(title);presence=SereinUi.text(this,presenceSummary(contact),10,contact.optBoolean("online")?SereinUi.accent(this):SereinUi.muted(this),contact.optBoolean("online"));presence.setMaxLines(1);presence.setEllipsize(android.text.TextUtils.TruncateAt.END);presence.setVisibility(presence.getText().length()==0?View.GONE:View.VISIBLE);titleBox.addView(presence);status=SereinUi.text(this,"Preparing secure messaging…",10,SereinUi.muted(this),false);status.setMaxLines(1);status.setEllipsize(android.text.TextUtils.TruncateAt.END);titleBox.addView(status);top.addView(titleBox,new LinearLayout.LayoutParams(0,-2,1));
        audioCallButton=SereinUi.composerIconButton(this,R.drawable.ic_action_phone_24,"Start a signed QUIC/MOQT audio-call invitation · encrypted Opus after endpoint key confirmation",false);audioCallButton.setEnabled(false);top.addView(audioCallButton,new LinearLayout.LayoutParams(dp(SereinTokens.ICON_BUTTON_SIZE_DP),dp(SereinTokens.ICON_BUTTON_SIZE_DP)));audioCallButton.setOnClickListener(v->startAndroidCall(1));videoCallButton=SereinUi.composerIconButton(this,R.drawable.ic_media_video_24,"Start a signed QUIC/MOQT video-call invitation · Android video media unavailable",false);videoCallButton.setEnabled(false);top.addView(videoCallButton,new LinearLayout.LayoutParams(dp(SereinTokens.ICON_BUTTON_SIZE_DP),dp(SereinTokens.ICON_BUTTON_SIZE_DP)));videoCallButton.setOnClickListener(v->startAndroidCall(2));Button info=SereinUi.iconButton(this,"ⓘ","Contact profile and shared media");top.addView(info,new LinearLayout.LayoutParams(dp(SereinTokens.ICON_BUTTON_SIZE_DP),dp(SereinTokens.ICON_BUTTON_SIZE_DP)));info.setOnClickListener(v->showContactProfile());Button sync=SereinUi.iconButton(this,"⇄","Main-device history sync and key rotation");top.addView(sync,new LinearLayout.LayoutParams(dp(SereinTokens.ICON_BUTTON_SIZE_DP),dp(SereinTokens.ICON_BUTTON_SIZE_DP)));sync.setOnClickListener(v->showHistorySyncDialog());View keys=SereinUi.lockIconButton(this,"View device-key status");top.addView(keys,new LinearLayout.LayoutParams(dp(SereinTokens.ICON_BUTTON_SIZE_DP),dp(SereinTokens.ICON_BUTTON_SIZE_DP)));keys.setOnClickListener(v->showPeerKeys());root.addView(top);
        callLiveBanner=SereinUi.row(this);callLiveBanner.setPadding(dp(12),dp(6),dp(12),dp(6));callLiveBanner.setBackgroundColor(0xFF0B141A);callLiveBanner.setVisibility(View.GONE);
        callLiveTitle=SereinUi.text(this,"",12,0xFFE6F4EF,true);callLiveTitle.setMaxLines(1);callLiveTitle.setEllipsize(android.text.TextUtils.TruncateAt.END);
        callLiveBanner.addView(callLiveTitle,new LinearLayout.LayoutParams(0,-2,1));
        callLiveTimer=SereinUi.text(this,"",15,0xFF34D399,true);callLiveTimer.setTypeface(android.graphics.Typeface.MONOSPACE,android.graphics.Typeface.BOLD);callLiveTimer.setVisibility(View.GONE);
        callLiveBanner.addView(callLiveTimer,SereinUi.margin(this,-2,-2,8,0,0,0));
        callBannerPipButton=SereinUi.button(this,"PiP",false);callBannerPipButton.setVisibility(View.GONE);
        styleCallActionButton(callBannerPipButton,R.drawable.ic_call_pip_24,"PiP",0x33FFFFFF,0xFFFFFFFF);
        callBannerPipButton.setMinHeight(dp(34));callBannerPipButton.setPadding(dp(8),dp(2),dp(8),dp(2));
        callBannerPipButton.setContentDescription("Minimize live audio call to picture-in-picture");
        callBannerPipButton.setOnClickListener(v->enterLiveVideoPip());
        callLiveBanner.addView(callBannerPipButton,SereinUi.margin(this,-2,-2,8,0,0,0));
        root.addView(callLiveBanner,new LinearLayout.LayoutParams(-1,-2));
        callEndedBanner=SereinUi.row(this);callEndedBanner.setPadding(dp(12),dp(6),dp(10),dp(6));callEndedBanner.setBackgroundColor(SereinUi.surface(this));callEndedBanner.setVisibility(View.GONE);
        callEndedText=SereinUi.text(this,"",11,SereinUi.muted(this),false);callEndedText.setMaxLines(2);callEndedText.setEllipsize(android.text.TextUtils.TruncateAt.END);
        callEndedBanner.addView(callEndedText,new LinearLayout.LayoutParams(0,-2,1));
        callAgainButton=SereinUi.button(this,"Call again",true);callAgainButton.setPadding(dp(10),dp(4),dp(10),dp(4));callAgainButton.setMinHeight(dp(34));
        callAgainButton.setOnClickListener(v->{int mode=(lastRequestedCallMode==2&&callController!=null&&callController.nativeVideoAvailable())?2:1;hideCallEndedBanner();continueAndroidStart(mode);});
        callEndedBanner.addView(callAgainButton,SereinUi.margin(this,-2,dp(34),8,0,4,0));
        callEndedDismissButton=SereinUi.button(this,"×",false);callEndedDismissButton.setContentDescription("Dismiss call status");callEndedDismissButton.setPadding(dp(8),dp(2),dp(8),dp(2));callEndedDismissButton.setMinHeight(dp(34));
        callEndedDismissButton.setOnClickListener(v->hideCallEndedBanner());
        callEndedBanner.addView(callEndedDismissButton,new LinearLayout.LayoutParams(dp(36),dp(34)));
        root.addView(callEndedBanner,new LinearLayout.LayoutParams(-1,-2));
        callActionRow=SereinUi.row(this);callActionRow.setGravity(Gravity.CENTER);callActionRow.setPadding(dp(6),dp(6),dp(6),dp(6));callActionRow.setBackgroundColor(SereinUi.surface(this));
        muteCallButton=SereinUi.button(this,"Mute",false);muteCallButton.setOnClickListener(v->toggleCallMute());callActionRow.addView(muteCallButton,new LinearLayout.LayoutParams(0,dp(56),1));((LinearLayout.LayoutParams)muteCallButton.getLayoutParams()).setMargins(dp(3),0,dp(3),0);
        speakerCallButton=SereinUi.button(this,"Speaker",false);speakerCallButton.setOnClickListener(v->toggleCallSpeakerphone());callActionRow.addView(speakerCallButton,new LinearLayout.LayoutParams(0,dp(56),1));((LinearLayout.LayoutParams)speakerCallButton.getLayoutParams()).setMargins(dp(3),0,dp(3),0);
        addPersonCallButton=SereinUi.button(this,"Add",false);addPersonCallButton.setContentDescription("Add an accepted contact to this call");addPersonCallButton.setOnClickListener(v->showAddPersonPicker());callActionRow.addView(addPersonCallButton,new LinearLayout.LayoutParams(0,dp(56),1));((LinearLayout.LayoutParams)addPersonCallButton.getLayoutParams()).setMargins(dp(3),0,dp(3),0);
        callCameraButton=SereinUi.button(this,"Cam off",false);callCameraButton.setVisibility(View.GONE);callCameraButton.setOnClickListener(v->toggleCallCamera());callActionRow.addView(callCameraButton,new LinearLayout.LayoutParams(0,dp(56),1));((LinearLayout.LayoutParams)callCameraButton.getLayoutParams()).setMargins(dp(3),0,dp(3),0);
        endCallButton=SereinUi.button(this,"End",true);endCallButton.setContentDescription("End this call");endCallButton.setOnClickListener(v->endAndroidCallControl());callActionRow.addView(endCallButton,new LinearLayout.LayoutParams(0,dp(56),1));((LinearLayout.LayoutParams)endCallButton.getLayoutParams()).setMargins(dp(3),0,dp(3),0);
        callActionRow.setVisibility(View.GONE);root.addView(callActionRow,new LinearLayout.LayoutParams(-1,-2));
        callVideoView=new android.view.TextureView(this);
        callVideoView.setVisibility(View.GONE);
        callVideoView.setSurfaceTextureListener(new android.view.TextureView.SurfaceTextureListener(){
            @Override public void onSurfaceTextureAvailable(android.graphics.SurfaceTexture texture,int width,int height){attachCallVideoSurface();updateVideoTransform(width,height);}
            @Override public void onSurfaceTextureSizeChanged(android.graphics.SurfaceTexture texture,int width,int height){updateVideoTransform(width,height);}
            @Override public boolean onSurfaceTextureDestroyed(android.graphics.SurfaceTexture texture){
                if(callController!=null)callController.setVideoSurface(null);
                if(callVideoSurface!=null){callVideoSurface.release();callVideoSurface=null;}
                return true;
            }
            @Override public void onSurfaceTextureUpdated(android.graphics.SurfaceTexture texture){}
        });
        callPipContainer=new FrameLayout(this);
        callPipContainer.setBackgroundColor(0xFF0B141A);
        callPipContainer.setVisibility(View.GONE);
        callPipContainer.addView(callVideoView,new FrameLayout.LayoutParams(-1,-1));
        callAudioPipLabel=SereinUi.text(this,displayName,16,0xFFFFFFFF,true);callAudioPipLabel.setGravity(Gravity.CENTER);callAudioPipLabel.setVisibility(View.GONE);
        callPipContainer.addView(callAudioPipLabel,new FrameLayout.LayoutParams(-1,-1,Gravity.CENTER));
        callStageBadge=SereinUi.text(this,displayName,11,0xFFFFFFFF,true);
        callStageBadge.setPadding(dp(10),dp(4),dp(10),dp(4));
        callStageBadge.setBackground(SereinUi.shape(this,0x99000000,12));
        FrameLayout.LayoutParams badgeParams=new FrameLayout.LayoutParams(-2,-2,Gravity.BOTTOM|Gravity.START);badgeParams.setMargins(dp(10),0,0,dp(10));
        callPipContainer.addView(callStageBadge,badgeParams);
        callPipButton=SereinUi.button(this,"PiP",false);callPipButton.setVisibility(View.GONE);
        styleCallActionButton(callPipButton,R.drawable.ic_call_pip_24,"PiP",0x99000000,0xFFFFFFFF);
        callPipButton.setMinHeight(dp(40));callPipButton.setPadding(dp(10),dp(4),dp(10),dp(4));
        callPipButton.setContentDescription("Show live call in picture-in-picture");
        callPipButton.setOnClickListener(v->enterLiveVideoPip());
        FrameLayout.LayoutParams pipBtnParams=new FrameLayout.LayoutParams(-2,-2,Gravity.TOP|Gravity.END);pipBtnParams.setMargins(0,dp(8),dp(8),0);
        callPipContainer.addView(callPipButton,pipBtnParams);
        root.addView(callPipContainer,new LinearLayout.LayoutParams(-1,dp(260)));
        selectionBar=SereinUi.row(this);selectionBar.setGravity(Gravity.CENTER_VERTICAL);selectionBar.setPadding(dp(14),dp(5),dp(10),dp(5));selectionBar.setBackgroundColor(SereinUi.surface(this));selectionBar.setVisibility(View.GONE);root.addView(selectionBar,new LinearLayout.LayoutParams(-1,dp(48)));
        FrameLayout chatArea=new FrameLayout(this);messageScroll=new EmojiAwareScrollView();messageScroll.setFillViewport(false);messageScroll.setBackground(new SereinChatWallpaper(this));messages=new LinearLayout(this);messages.setOrientation(LinearLayout.VERTICAL);messages.setPadding(dp(10),dp(8),dp(10),dp(8));messageScroll.addView(messages);chatArea.addView(messageScroll,new FrameLayout.LayoutParams(-1,-1));Button jumpLatest=SereinUi.button(this,"↓",true);jumpLatest.setTextSize(SereinUi.fontSize(this,22));jumpLatest.setVisibility(View.GONE);jumpLatest.setBackground(SereinUi.shape(this,SereinUi.surface(this),dp(25)));FrameLayout.LayoutParams jumpParams=new FrameLayout.LayoutParams(dp(50),dp(50),Gravity.CENTER);chatArea.addView(jumpLatest,jumpParams);jumpLatest.setOnClickListener(v->messageScroll.post(()->messageScroll.fullScroll(View.FOCUS_DOWN)));messageScroll.setOnScrollChangeListener((View view,int x,int y,int oldX,int oldY)->{int distance=messages.getHeight()-messageScroll.getHeight()-y;jumpLatest.setVisibility(distance>Math.max(dp(150),(int)(messageScroll.getHeight()*.55f))?View.VISIBLE:View.GONE);messageScroll.post(this::loadVisibleInlineGifs);});
        emojiPanel=buildEmojiPanel();emojiPanel.setVisibility(View.GONE);int panelWidth=Math.min(getResources().getDisplayMetrics().widthPixels-dp(24),dp(560));FrameLayout.LayoutParams pickerParams=new FrameLayout.LayoutParams(panelWidth,-2,Gravity.BOTTOM|Gravity.CENTER_HORIZONTAL);chatArea.addView(emojiPanel,pickerParams);root.addView(chatArea,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout composerRow=new LinearLayout(this);composerRow.setGravity(Gravity.CENTER_VERTICAL);composerRow.setPadding(dp(6),dp(5),dp(6),dp(5));android.graphics.drawable.GradientDrawable composerBg=SereinUi.shape(this,SereinUi.surface(this),20);composerBg.setStroke(dp(1),SereinUi.isDark(this)?SereinTokens.BORDER_DARK:SereinTokens.BORDER_LIGHT);composerRow.setBackground(composerBg);composerRow.setElevation(dp(3));LinearLayout.LayoutParams composerParams=SereinUi.margin(this,-1,-2,10,7,10,8);
        emojiToggle=SereinUi.composerIconButton(this,R.drawable.ic_composer_emoji,"Open emoji and GIF picker",false);composerRow.addView(emojiToggle,new LinearLayout.LayoutParams(dp(42),dp(44)));emojiToggle.setOnClickListener(v->toggleEmojiPanel());
        attach=SereinUi.composerIconButton(this,R.drawable.ic_composer_attach,"Attach an encrypted file",false);composerRow.addView(attach,new LinearLayout.LayoutParams(dp(42),dp(44)));attach.setOnClickListener(v->pickFile());
        composer=new RichContentEditText(this,(content,mime,permission)->receiveKeyboardContent(content,mime,permission));composer.setHint("Write a message…");composer.setTextSize(SereinUi.fontSize(this,16));composer.setMinLines(1);composer.setMaxLines(4);composer.setPadding(dp(8),dp(10),dp(6),dp(10));composer.setImeOptions(EditorInfo.IME_ACTION_SEND);composer.setBackgroundColor(android.graphics.Color.TRANSPARENT);composerRow.addView(composer,new LinearLayout.LayoutParams(0,-2,1));composer.setOnEditorActionListener((view,action,event)->{if(action==EditorInfo.IME_ACTION_SEND){sendText();return true;}return false;});composer.addTextChangedListener(new android.text.TextWatcher(){public void beforeTextChanged(CharSequence text,int start,int count,int after){}public void onTextChanged(CharSequence text,int start,int before,int count){updateSendAvailability();}public void afterTextChanged(android.text.Editable value){}});
        send=SereinUi.composerIconButton(this,R.drawable.ic_composer_send,"Send encrypted message",true);composerRow.addView(send,new LinearLayout.LayoutParams(dp(44),dp(44)));send.setOnClickListener(v->sendText());root.addView(composerRow,composerParams);composer.setEnabled(false);send.setEnabled(false);attach.setEnabled(false);emojiToggle.setEnabled(false);setContentView(root);
    }
    private String presenceSummary(JSONObject row){if(row==null)return "";if(row.optBoolean("deleted"))return "Archived account";if(!row.optBoolean("presence_visible",true))return "";if(row.optBoolean("online"))return "Online now";Object raw=row.opt("last_seen_at");String value=raw==null||raw==JSONObject.NULL?"":String.valueOf(raw);if(value.isEmpty())return "Offline";try{return "Last seen "+DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM).withLocale(Locale.getDefault()).withZone(ZoneId.systemDefault()).format(Instant.parse(value));}catch(Exception ignored){return "Offline";}}
    private void refreshContactPresence(){if(api==null||contact==null||contact.optBoolean("deleted"))return;api.contacts((value,error)->runOnUiThread(()->{if(!started||presence==null||error!=null||!(value instanceof JSONArray))return;JSONArray rows=(JSONArray)value;String target=contact.optString("user_id","");for(int i=0;i<rows.length();i++){JSONObject row=rows.optJSONObject(i);if(row!=null&&target.equals(row.optString("user_id"))){presence.setText(presenceSummary(row));presence.setVisibility(presence.getText().length()==0?View.GONE:View.VISIBLE);presence.setTextColor(row.optBoolean("online")?SereinUi.accent(this):SereinUi.muted(this));presence.setTypeface(null,row.optBoolean("online")?android.graphics.Typeface.BOLD:android.graphics.Typeface.NORMAL);break;}}}));}
    @Override public void onBackPressed(){if(!selectedMessageIds.isEmpty()){selectedMessageIds.clear();updateSelectionBar();render();return;}if(emojiPanelVisible){toggleEmojiPanel();return;}leaveConversationSafely();}
    private void updateSendAvailability(){if(send==null||composer==null)return;send.setEnabled(!sending&&engine!=null&&engine.ready()&&composer.isEnabled()&&!composer.getText().toString().trim().isEmpty()&&!contact.optBoolean("deleted"));}
    private void sendText(){if(contact!=null&&contact.optBoolean("deleted")){toast("This archived conversation is read-only.");return;}String text=composer.getText().toString();if(text.trim().isEmpty()||sending)return;sending=true;updateSendAvailability();status.setText(R.string.ui_encrypting_for_signed_in_recipient_devices);engine.sendText(text).whenComplete((ignored,error)->runOnUiThread(()->{sending=false;if(error!=null)status.setText(safeError(error));else{composer.setText("");status.setText(engine.status());}updateSendAvailability();render();}));}
    private void pickFile(){if(contact!=null&&contact.optBoolean("deleted")){toast("This archived conversation is read-only.");return;}if(engine==null||!engine.ready()){toast("Secure messaging is still starting.");return;}Intent pick=new Intent(Intent.ACTION_OPEN_DOCUMENT);pick.addCategory(Intent.CATEGORY_OPENABLE);pick.setType("*/*");pickFileIntent(pick);}
    private void pickFileIntent(Intent intent){try{startActivityForResult(intent,PICK_FILE);}catch(Exception error){toast("No file picker is available on this device.");}}
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){super.onActivityResult(requestCode,resultCode,data);if(requestCode!=PICK_FILE||resultCode!=RESULT_OK||data==null||data.getData()==null)return;Uri uri=data.getData();String name=displayName(uri);String type=SereinChatEngine.mimeType(this,uri,name);stageAndUploadAttachment(uri,name,type,null);}
    private void receiveKeyboardContent(InputContentInfo content,String mime,boolean permissionGranted){runOnUiThread(()->{if(contact==null||contact.optBoolean("deleted")||engine==null||!engine.ready()){if(permissionGranted)try{content.releasePermission();}catch(Exception ignored){}toast("Secure messaging is not ready for this GIF or image.");return;}String name=displayName(content.getContentUri());if(name==null||name.trim().isEmpty()||"attachment".equals(name))name="image/gif".equalsIgnoreCase(mime)?"keyboard.gif":"keyboard-image";stageAndUploadAttachment(content.getContentUri(),name,mime,permissionGranted?content:null);});}
    private void stageAndUploadAttachment(Uri uri,String name,String type,InputContentInfo permission){if(engine==null||!engine.ready()){toast("Secure messaging is still starting.");if(permission!=null)try{permission.releasePermission();}catch(Exception ignored){}return;}status.setText(R.string.ui_preparing_encrypted_file_transfer);attach.setEnabled(false);
        CompletableFuture.supplyAsync(()->{File staged=null;try{staged=File.createTempFile("serein-upload-",".bin",getCacheDir());long copied=0;try(InputStream in=getContentResolver().openInputStream(uri);FileOutputStream out=new FileOutputStream(staged)){if(in==null)throw new java.io.IOException("Selected file could not be opened.");byte[] buffer=new byte[64*1024];int n;while((n=in.read(buffer))!=-1){copied+=n;if(copied>SereinDeviceCrypto.MAX_FILE_CIPHERTEXT_BYTES)throw new java.io.IOException("Selected file exceeds the 64 MiB encrypted-transfer limit.");out.write(buffer,0,n);}out.flush();out.getFD().sync();}return staged;}catch(Exception error){if(staged!=null)staged.delete();throw new java.util.concurrent.CompletionException(error);}finally{if(permission!=null)try{permission.releasePermission();}catch(Exception ignored){}}}).thenCompose(file->engine.uploadAttachment(file,name,type).whenComplete((ignored,error)->file.delete())).whenComplete((ignored,error)->runOnUiThread(()->{attach.setEnabled(!contact.optBoolean("deleted"));status.setText(error==null?engine.status():safeError(error));render();}));
    }
    private LinearLayout buildEmojiPanel(){LinearLayout panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);panel.setPadding(dp(7),dp(6),dp(7),dp(6));panel.setBackgroundColor(SereinUi.surface(this));LinearLayout mediaActions=SereinUi.row(this);Button gif=SereinUi.button(this,"Browse GIFs",false);gif.setOnClickListener(v->showNekosGifPicker());mediaActions.addView(gif,new LinearLayout.LayoutParams(-1,dp(40)));panel.addView(mediaActions);String[] emojis={"😀","😃","😄","😁","😆","😅","😂","🙂","🙃","😉","😊","😍","🥰","😘","😋","😎","🤔","🥳","😴","😭","😡","🤗","🤩","🤝","👋","🙌","👏","👍","👎","👌","✌️","🤞","🙏","💪","❤️","🧡","💛","💚","💙","💜","🖤","🤍","💔","💕","💖","💯","🔥","✨","🎉","🎂","☕","🍕","🌈","🌻","🐱","🐶","🦋","🌍","🚀","🎵"};int columns=Math.max(5,Math.min(10,(getResources().getDisplayMetrics().widthPixels/dp(48))));ScrollView scroll=new ScrollView(this);LinearLayout rows=new LinearLayout(this);rows.setOrientation(LinearLayout.VERTICAL);for(int offset=0;offset<emojis.length;offset+=columns){LinearLayout row=new LinearLayout(this);for(int i=offset;i<Math.min(offset+columns,emojis.length);i++){final String emoji=emojis[i];Button option=SereinUi.button(this,emoji,false);option.setTextSize(SereinUi.fontSize(this,23));option.setPadding(0,0,0,0);option.setContentDescription("Insert "+emoji);option.setOnClickListener(v->insertEmoji(emoji));row.addView(option,new LinearLayout.LayoutParams(0,dp(42),1));}rows.addView(row,new LinearLayout.LayoutParams(-1,-2));}scroll.addView(rows);LinearLayout.LayoutParams scrollParams=new LinearLayout.LayoutParams(-1,dp(132));scrollParams.topMargin=dp(4);panel.addView(scroll,scrollParams);return panel;}
    private void showNekosGifPicker(){
        if(contact!=null&&contact.optBoolean("deleted")){toast("This archived conversation is read-only.");return;}
        LinearLayout layout=SereinUi.column(this);layout.setPadding(dp(10),dp(8),dp(10),dp(8));LinearLayout searchRow=SereinUi.row(this);gifSearch=new EditText(this);gifSearch.setSingleLine(true);gifSearch.setTextSize(SereinUi.fontSize(this,16));gifSearch.setHint("Search GIFs");searchRow.addView(gifSearch,new LinearLayout.LayoutParams(0,dp(46),1));Button search=SereinUi.button(this,"Search",true);search.setTextSize(SereinUi.fontSize(this,13));searchRow.addView(search,new LinearLayout.LayoutParams(dp(76),dp(42)));search.setOnClickListener(v->searchNekosGifs());layout.addView(searchRow);
        HorizontalScrollView categories=new HorizontalScrollView(this);categories.setHorizontalScrollBarEnabled(false);gifCategoryRow=new LinearLayout(this);gifCategoryRow.setOrientation(LinearLayout.HORIZONTAL);categories.addView(gifCategoryRow);layout.addView(categories,new LinearLayout.LayoutParams(-1,dp(44)));
        gifResultsScroll=new ScrollView(this);gifResults=new LinearLayout(this);gifResults.setOrientation(LinearLayout.VERTICAL);gifResultsScroll.addView(gifResults);layout.addView(gifResultsScroll,new LinearLayout.LayoutParams(-1,0,1));gifStatus=SereinUi.text(this,"GIF categories and results load from nekos.best.",10,SereinUi.muted(this),false);gifStatus.setMaxLines(2);gifStatus.setEllipsize(android.text.TextUtils.TruncateAt.END);layout.addView(gifStatus);
        gifDialog=new Dialog(this);gifDialog.setTitle("GIF picker");gifDialog.setContentView(layout);gifDialog.setCancelable(true);gifDialog.show();if(gifDialog.getWindow()!=null)gifDialog.getWindow().setLayout(Math.min(getResources().getDisplayMetrics().widthPixels-dp(24),dp(560)),(int)(getResources().getDisplayMetrics().heightPixels*.78));
        gifResultsScroll.setOnScrollChangeListener((View view,int x,int y,int oldX,int oldY)->{View child=gifResultsScroll.getChildAt(0);if(child!=null&&y+gifResultsScroll.getHeight()>=child.getHeight()-dp(100))loadNekosGifBatch();});
        if(gifCategories.isEmpty())loadNekosCategories();else{renderNekosCategories();if(gifRows.isEmpty())loadNekosGifBatch();else renderNekosResults();}
    }
    private JSONObject requestNekosJson(String urlText)throws Exception{URL url=new URL(urlText);if(!"https".equals(url.getProtocol())||!"nekos.best".equalsIgnoreCase(url.getHost()))throw new SecurityException("Unexpected GIF provider URL.");HttpURLConnection connection=(HttpURLConnection)url.openConnection();connection.setConnectTimeout(10000);connection.setReadTimeout(15000);connection.setInstanceFollowRedirects(false);connection.setRequestProperty("Accept","application/json");try{int code=connection.getResponseCode();if(code<200||code>=300)throw new java.io.IOException("GIF service returned HTTP "+code);try(InputStream in=connection.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] buffer=new byte[8192];int n;while((n=in.read(buffer))!=-1){if(out.size()+n>2*1024*1024)throw new java.io.IOException("GIF response exceeded the safe size limit.");out.write(buffer,0,n);}return new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));}}finally{connection.disconnect();}}
    private void loadNekosCategories(){if(gifLoading)return;gifLoading=true;gifStatus.setText(R.string.ui_loading_gif_categories);gifExecutor.execute(()->{try{JSONObject payload=requestNekosJson("https://nekos.best/api/v2/endpoints");ArrayList<String> found=new ArrayList<>();String[] preferred={"hug","pat","wave","laugh","dance","smile"};Set<String> available=new HashSet<>();java.util.Iterator<String> keys=payload.keys();while(keys.hasNext()){String key=keys.next();if("gif".equalsIgnoreCase(payload.optJSONObject(key)==null?"":payload.optJSONObject(key).optString("format")))available.add(key);}for(String key:preferred)if(available.contains(key))found.add(key);if(found.isEmpty()){for(String key:available){found.add(key);if(found.size()==6)break;}}runOnUiThread(()->{gifLoading=false;gifCategories.clear();gifCategories.addAll(found);if(!gifCategories.contains(gifCategory)&&!gifCategories.isEmpty())gifCategory=gifCategories.get(0);renderNekosCategories();if(gifCategories.isEmpty())gifStatus.setText(R.string.ui_no_gif_categories_are_available);else loadNekosGifBatch();});}catch(Exception error){runOnUiThread(()->{gifLoading=false;gifCategories.clear();gifCategories.addAll(java.util.Arrays.asList("hug","pat","wave","laugh","dance","smile"));renderNekosCategories();gifStatus.setText(R.string.ui_categories_unavailable_try_again_or_attach_a_local_f);});}});}
    private void renderNekosCategories(){if(gifCategoryRow==null)return;gifCategoryRow.removeAllViews();for(String value:gifCategories){Button pill=SereinUi.button(this,value.substring(0,1).toUpperCase(java.util.Locale.ROOT)+value.substring(1),value.equals(gifCategory)&&gifQuery.isEmpty());pill.setTextSize(SereinUi.fontSize(this,12));pill.setOnClickListener(v->{gifCategory=value;gifQuery="";if(gifSearch!=null)gifSearch.setText("");resetNekosResults();renderNekosCategories();loadNekosGifBatch();});gifCategoryRow.addView(pill,SereinUi.margin(this,-2,dp(36),0,3,4,3));}}
    private void resetNekosResults(){gifGeneration++;gifLoading=false;gifRows.clear();gifSeen.clear();gifPreviewRequested.clear();for(android.graphics.Bitmap bitmap:gifPreviewCache.values())bitmap.recycle();gifPreviewCache.clear();gifExhausted=false;gifRepeatedBatches=0;renderNekosResults();}
    private void searchNekosGifs(){String value=gifSearch==null?"":gifSearch.getText().toString().trim().replaceAll("\\s+"," ");if(value.isEmpty()){gifStatus.setText(R.string.ui_enter_a_search_phrase);return;}gifQuery=value.length()>80?value.substring(0,80):value;resetNekosResults();renderNekosCategories();loadNekosGifBatch();}
    private void loadNekosGifBatch(){
        if(gifLoading||gifExhausted||gifResults==null)return;gifLoading=true;if(gifStatus!=null)gifStatus.setText(R.string.ui_loading_15_gifs);String query=gifQuery,category=gifCategory;int generation=gifGeneration;
        gifExecutor.execute(()->{try{
            String endpoint=query.isEmpty()?category:"search";String url="https://nekos.best/api/v2/"+URLEncoder.encode(endpoint,"UTF-8")+"?type=2&amount=15"+(query.isEmpty()?"":"&query="+URLEncoder.encode(query,"UTF-8"));JSONObject payload=requestNekosJson(url);JSONArray rows=payload.optJSONArray("results");ArrayList<JSONObject> batch=new ArrayList<>();if(rows!=null)for(int i=0;i<rows.length();i++){JSONObject row=rows.optJSONObject(i);String image=row==null?"":row.optString("url","");if(isSafeNekosUrl(image))batch.add(row);}int count=rows==null?0:rows.length();
            runOnUiThread(()->{if(generation!=gifGeneration)return;gifLoading=false;int added=0;for(JSONObject row:batch){String image=row.optString("url","");if(gifSeen.add(image)){gifRows.add(row);added++;}}gifRepeatedBatches=added==0?gifRepeatedBatches+1:0;if(count<15||gifRepeatedBatches>=3||gifRows.size()>=120)gifExhausted=true;renderNekosResults();if(gifStatus!=null)gifStatus.setText(getString(R.string.gif_results_privacy,gifQuery.isEmpty()?gifCategory:getString(R.string.gif_search_label,gifQuery),gifRows.size()));});
        }catch(Exception error){runOnUiThread(()->{if(generation!=gifGeneration)return;gifLoading=false;if(gifStatus!=null)gifStatus.setText(R.string.ui_could_not_load_gifs_try_again_or_attach_a_local_file);});}});
    }
    private boolean isSafeNekosUrl(String value){try{URL url=new URL(value);return "https".equals(url.getProtocol())&&"nekos.best".equalsIgnoreCase(url.getHost())&&url.getPath().startsWith("/api/v2/");}catch(Exception ignored){return false;}}
    private void renderNekosResults(){
        if(gifResults==null)return;gifResults.removeAllViews();for(JSONObject result:gifRows){String url=result.optString("url"),title=result.optString("anime_name","GIF");LinearLayout tile=SereinUi.column(this);tile.setGravity(Gravity.CENTER);tile.setPadding(dp(6),dp(6),dp(6),dp(6));tile.setBackground(SereinUi.shape(this,SereinUi.surface(this),12));tile.setClickable(true);tile.setFocusable(true);ImageView preview=new ImageView(this);preview.setTag(url);preview.setScaleType(ImageView.ScaleType.CENTER_CROP);preview.setBackgroundColor(0xFFE5E9E8);tile.addView(preview,new LinearLayout.LayoutParams(-1,dp(105)));TextView label=SereinUi.text(this,(title.isEmpty()?"GIF":title)+" · Tap to send",11,SereinUi.text(this),true);label.setGravity(Gravity.CENTER);label.setMaxLines(2);tile.addView(label,SereinUi.margin(this,-1,-2,0,5,0,1));tile.setOnClickListener(v->downloadAndSendNekosGif(url,title));gifResults.addView(tile,SereinUi.margin(this,-1,-2,0,3,4,3));android.graphics.Bitmap cached=gifPreviewCache.get(url);if(cached!=null)preview.setImageBitmap(cached);else if(gifPreviewRequested.size()<24&&gifPreviewRequested.add(url))loadNekosPreview(url,preview);}if(gifRows.isEmpty()&&!gifLoading){TextView empty=SereinUi.text(this,"No GIF results yet.",12,SereinUi.muted(this),false);gifResults.addView(empty);}if(gifStatus!=null&&gifExhausted)gifStatus.setText(R.string.ui_no_more_new_gifs_in_this_result_set);
    }
    private void loadNekosPreview(String imageUrl,ImageView target){if(!isSafeNekosUrl(imageUrl))return;gifExecutor.execute(()->{try{HttpURLConnection connection=(HttpURLConnection)new URL(imageUrl).openConnection();connection.setConnectTimeout(8000);connection.setReadTimeout(10000);connection.setInstanceFollowRedirects(false);int code=connection.getResponseCode();String type=connection.getContentType();if(code<200||code>=300||type==null||!type.toLowerCase(java.util.Locale.ROOT).startsWith("image/")){connection.disconnect();return;}byte[] bytes;try(InputStream in=connection.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] buffer=new byte[8192];int n;while((n=in.read(buffer))!=-1){if(out.size()+n>900*1024)throw new java.io.IOException("Preview exceeds the size cap.");out.write(buffer,0,n);}bytes=out.toByteArray();}finally{connection.disconnect();}BitmapFactory.Options bounds=new BitmapFactory.Options();bounds.inJustDecodeBounds=true;BitmapFactory.decodeByteArray(bytes,0,bytes.length,bounds);BitmapFactory.Options options=new BitmapFactory.Options();options.inSampleSize=Math.max(1,Math.min(bounds.outWidth/360,bounds.outHeight/240));android.graphics.Bitmap bitmap=BitmapFactory.decodeByteArray(bytes,0,bytes.length,options);if(bitmap!=null)runOnUiThread(()->{if(isFinishing()){bitmap.recycle();return;}gifPreviewCache.put(imageUrl,bitmap);if(imageUrl.equals(target.getTag()))target.setImageBitmap(bitmap);});}catch(Exception ignored){}});}
    private void downloadAndSendNekosGif(String imageUrl,String title){if(!isSafeNekosUrl(imageUrl)){toast("GIF provider returned an untrusted URL.");return;}if(gifStatus!=null)gifStatus.setText(R.string.ui_downloading_gif_then_encrypting_it_as_a_serein_attac);gifExecutor.execute(()->{File saved=null;try{URL url=new URL(imageUrl);HttpURLConnection connection=(HttpURLConnection)url.openConnection();connection.setConnectTimeout(10000);connection.setReadTimeout(30000);connection.setInstanceFollowRedirects(false);int code=connection.getResponseCode();String type=connection.getContentType();if(code<200||code>=300||type==null||!type.toLowerCase(java.util.Locale.ROOT).startsWith("image/"))throw new java.io.IOException("GIF download failed validation.");saved=File.createTempFile("serein-nekos-",".gif",getCacheDir());try(InputStream in=connection.getInputStream();java.io.FileOutputStream out=new java.io.FileOutputStream(saved)){byte[] buffer=new byte[64*1024];int n;while((n=in.read(buffer))!=-1){if(saved.length()+n>SereinDeviceCrypto.MAX_FILE_CIPHERTEXT_BYTES)throw new java.io.IOException("GIF exceeds the 64 MiB encrypted attachment limit.");out.write(buffer,0,n);}out.flush();out.getFD().sync();}finally{connection.disconnect();}if(saved.length()<=0)throw new java.io.IOException("GIF download was empty.");File file=saved;runOnUiThread(()->{if(gifDialog!=null)gifDialog.dismiss();status.setText(R.string.ui_preparing_encrypted_gif_attachment);engine.uploadAttachment(file,file.getName(),"image/gif").whenComplete((ignored,error)->runOnUiThread(()->{file.delete();status.setText(error==null?engine.status():safeError(error));render();}));});}catch(Exception error){if(saved!=null)saved.delete();runOnUiThread(()->{if(gifStatus!=null)gifStatus.setText(R.string.ui_gif_could_not_be_sent_securely_try_a_different_resul);});}});}
    private void toggleEmojiPanel(){emojiPanelVisible=!emojiPanelVisible;emojiPanel.setVisibility(emojiPanelVisible?View.VISIBLE:View.GONE);emojiToggle.setSelected(emojiPanelVisible);}
    private void insertEmoji(String emoji){if(composer==null||!composer.isEnabled())return;Editable value=composer.getText();int start=Selection.getSelectionStart(value),end=Selection.getSelectionEnd(value);if(start<0)start=value.length();if(end<0)end=start;value.replace(Math.min(start,end),Math.max(start,end),emoji);int cursor=Math.min(start,end)+emoji.length();composer.setSelection(Math.min(cursor,value.length()));composer.requestFocus();}
    private static final class RichContentEditText extends EditText{
        interface Receiver{void receive(InputContentInfo content,String mime,boolean permissionGranted);}
        private final Receiver receiver;
        RichContentEditText(Context context,Receiver receiver){super(context);this.receiver=receiver;setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_CAP_SENTENCES|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);}
        @Override public InputConnection onCreateInputConnection(EditorInfo attrs){InputConnection base=super.onCreateInputConnection(attrs);if(base==null)return null;attrs.contentMimeTypes=new String[]{"image/gif","image/*"};return new InputConnectionWrapper(base,false){@Override public boolean commitContent(InputContentInfo content,int flags,Bundle opts){String mime=null;android.content.ClipDescription description=content.getDescription();for(int i=0;i<description.getMimeTypeCount();i++){String candidate=description.getMimeType(i);if(candidate!=null&&candidate.toLowerCase(java.util.Locale.ROOT).startsWith("image/")){mime=candidate;break;}}if(mime==null)return super.commitContent(content,flags,opts);boolean granted=false;if((flags&InputConnection.INPUT_CONTENT_GRANT_READ_URI_PERMISSION)!=0){try{content.requestPermission();granted=true;}catch(Exception error){return false;}}receiver.receive(content,mime,granted);return true;}};}
    }
    private String displayName(Uri uri){try(Cursor cursor=getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)){if(cursor!=null&&cursor.moveToFirst())return cursor.getString(0);}catch(Exception ignored){}return "attachment";}
    private String shortSecurityStatus(){String value=engine==null?"Preparing secure messaging…":engine.status();if(value.startsWith("All ")&&value.contains("app-checked"))return "Encryption ready · device keys checked";if(value.contains("changed"))return "Security change · sending blocked";if(value.contains("not published"))return "Recipient keys unavailable";if(value.startsWith("No active"))return "No active recipient devices";if(value.startsWith("Archived"))return "Archived · read only";return value;}
    private void render(){if(!started||messages==null)return;runOnUiThread(()->{try{int oldScrollY=messageScroll.getScrollY(),oldContentHeight=messages.getHeight();int oldRange=Math.max(0,oldContentHeight-messageScroll.getHeight());boolean wasNearBottom=oldRange-oldScrollY<dp(48);status.setText(callStatusText==null?shortSecurityStatus():callStatusText);if(contact.optBoolean("deleted")){String name=contact.optString("display_name","Conversation");setTitle(name);composer.setEnabled(false);send.setEnabled(false);attach.setEnabled(false);}JSONArray rows=engine.messages();Set<String> liveIds=new HashSet<>();for(int i=0;i<rows.length();i++){JSONObject live=rows.optJSONObject(i);if(live!=null)liveIds.add(live.optString("id"));}selectedMessageIds.retainAll(liveIds);updateSelectionBar();messages.removeAllViews();ArrayList<TimelineItem> timeline=new ArrayList<>();String baseName=contact.optString("display_name","this person").replaceFirst("\\s+\\(Deleted User\\)$","");String connected=contact.optString("connected_at","");if(!connected.isEmpty())timeline.add(new TimelineItem("connection-event",connected,null,"You and "+baseName+" are now friends."));for(int i=0;i<rows.length();i++){JSONObject row=rows.optJSONObject(i);if(row!=null)timeline.add(row.optBoolean("system")?new TimelineItem(row.optString("id",Integer.toString(i)),row.optString("created_at",""),null,row.optString("text")):new TimelineItem(row.optString("id",Integer.toString(i)),row.optString("created_at",""),row,null));}if(contact.optBoolean("deleted")){String deletedAt=contact.optString("deleted_at","");if(!deletedAt.isEmpty())timeline.add(new TimelineItem("deleted-event",deletedAt,null,baseName+" deleted his account. No new messages are allowed."));}timeline.sort((a,b)->{int order=a.createdAt.compareTo(b.createdAt);return order!=0?order:a.id.compareTo(b.id);});String previousDay="";for(TimelineItem item:timeline){String day=localDay(item.createdAt);if(!day.equals(previousDay)){renderDaySeparator(item.createdAt);previousDay=day;}if(item.eventText!=null)renderSystemEvent(item.eventText,item.createdAt);else renderMessage(item.message);}messageScroll.post(()->{if(wasNearBottom)messageScroll.fullScroll(View.FOCUS_DOWN);else messageScroll.scrollTo(0,oldScrollY+Math.max(0,messages.getHeight()-oldContentHeight));loadVisibleInlineGifs();});}catch(Exception error){status.setText(R.string.ui_encrypted_local_history_could_not_be_displayed);}});}
    private void renderSystemEvent(String text,String timestamp){LinearLayout event=new LinearLayout(this);event.setOrientation(LinearLayout.VERTICAL);event.setGravity(Gravity.CENTER);event.setPadding(dp(12),dp(9),dp(12),dp(9));event.setBackgroundColor(0x122b7664);TextView label=SereinUi.text(this,text,11,SereinUi.muted(this),false);label.setGravity(Gravity.CENTER);event.addView(label);if(timestamp!=null&&!timestamp.isEmpty()){TextView date=SereinUi.text(this,formatEventDate(timestamp),9,SereinUi.muted(this),false);date.setGravity(Gravity.CENTER);event.addView(date);}messages.addView(event,SereinUi.margin(this,-2,-2,0,12,0,12));}
    private String formatEventDate(String timestamp){try{return java.time.Instant.parse(timestamp).atZone(java.time.ZoneId.systemDefault()).format(java.time.format.DateTimeFormatter.ofPattern("MMM d, yyyy · h:mm a",java.util.Locale.getDefault()));}catch(Exception ignored){return timestamp;}}
    private void renderMessage(JSONObject row){
        boolean mine=row.optBoolean("mine");
        LinearLayout line=new LinearLayout(this);line.setGravity(mine?Gravity.END:Gravity.START);String messageId=row.optString("id","");line.setTag(messageId);line.setClickable(true);if(selectedMessageIds.contains(messageId))line.setBackground(SereinUi.shape(this,0x2230A37C,dp(14)));line.setOnLongClickListener(v->{toggleSelectedMessage(messageId,true);return true;});line.setOnClickListener(v->{if(!selectedMessageIds.isEmpty())toggleSelectedMessage(messageId,false);});
        LinearLayout bubble=new LinearLayout(this);bubble.setOrientation(LinearLayout.VERTICAL);bubble.setPadding(dp(12),dp(8),dp(12),dp(7));bubble.setBackground(SereinUi.chatBubble(this,mine));
        int bubbleMaxWidth=Math.max(dp(180),(int)(getResources().getDisplayMetrics().widthPixels*.84f));
        int contentMaxWidth=Math.max(dp(140),bubbleMaxWidth-dp(24));
        LinearLayout.LayoutParams bubbleParams=new LinearLayout.LayoutParams(-2,-2);line.addView(bubble,bubbleParams);messages.addView(line,SereinUi.margin(this,-1,-2,0,4,0,5));
        JSONObject attachment=row.optJSONObject("attachment");boolean gif=attachment!=null&&("image/gif".equalsIgnoreCase(attachment.optString("content_type"))||attachment.optString("filename","").toLowerCase(java.util.Locale.ROOT).endsWith(".gif"));String messageText=row.optString("text");if(!gif||(!messageText.isEmpty()&&!messageText.equals("📎 "+attachment.optString("filename")))){TextView body=SereinUi.text(this,messageText,16,SereinUi.chatBubbleText(this,mine),false);body.setTextIsSelectable(true);body.setMaxWidth(contentMaxWidth);bubble.addView(body);}
        if(gif){String filename=attachment.optString("filename","attachment"),mime=attachment.optString("content_type","image/gif");File saved=SereinAttachmentStore.existing(this,accountId,attachment.optString("transfer_id"),filename,attachment.optLong("size",-1));if(saved!=null){try{String transferId=attachment.optString("transfer_id","");GifMovieView preview=new GifMovieView(this,saved,2,inlineGifAutoplayed.contains(transferId),()->inlineGifAutoplayed.add(transferId));preview.setContentDescription("GIF "+filename+". Autoplays twice; tap to open details.");preview.setOnClickListener(v->openAttachmentPreview(attachment));bubble.addView(preview,SereinUi.margin(this,dp(260),dp(190),0,2,0,3));}catch(Exception unavailable){Button open=SereinUi.button(this,"View GIF",false);bubble.addView(open);open.setOnClickListener(v->openAttachmentPreview(attachment));}}else{Button open=SereinUi.button(this,"GIF · "+formatBytes(attachment.optLong("size")),false);open.setTag(attachment);bubble.addView(open,SereinUi.margin(this,-1,40,0,2,0,3));open.setOnClickListener(v->openAttachmentPreview(attachment));}}
        else if(attachment!=null){String filename=attachment.optString("filename","attachment"),mime=attachment.optString("content_type","application/octet-stream");long size=attachment.optLong("size",0);TextView details=SereinUi.text(this,mime+" · "+formatBytes(size),10,SereinUi.muted(this),false);details.setMaxWidth(contentMaxWidth);bubble.addView(details);File saved=SereinAttachmentStore.existing(this,accountId,attachment.optString("transfer_id"),filename,size);Button action=SereinUi.button(this,saved==null?"Download":"Open",false);bubble.addView(action,SereinUi.margin(this,-1,40,0,8,0,0));action.setOnClickListener(v->{if(saved!=null){try{SereinAttachmentStore.open(this,saved,mime);}catch(Exception error){toast(error.getMessage());}return;}action.setEnabled(false);action.setText(R.string.ui_decrypting);engine.downloadAttachment(attachment).whenComplete((file,error)->runOnUiThread(()->{action.setEnabled(true);if(error!=null){action.setText(R.string.ui_download);toast(safeError(error));}else{action.setText(R.string.ui_open);try{SereinAttachmentStore.open(this,file,mime);}catch(Exception openError){toast(openError.getMessage());}}render();}));});}
        TextView meta=SereinUi.text(this,mine?deliverySummary(row):formatEventDate(row.optString("created_at")),10,mine&&SereinUi.isDark(this)?0xFFB9D9D0:SereinUi.muted(this),false);meta.setGravity(Gravity.END);bubble.addView(meta);if(mine&&"expired".equals(row.optString("status"))){Button retry=SereinUi.button(this,row.has("attachment")?"Select file to retry":"Retry message",false);bubble.addView(retry,SereinUi.margin(this,-1,40,0,5,0,0));retry.setOnClickListener(v->{if(row.has("attachment")){toast("Choose the original file again; attachment bytes may have expired.");pickFile();return;}retry.setEnabled(false);engine.retryExpiredMessage(row.optString("id")).whenComplete((ignored,error)->runOnUiThread(()->{retry.setEnabled(true);if(error!=null)toast(safeError(error));else status.setText(engine.status());render();}));});}
    }
    private void toggleSelectedMessage(String id,boolean enter){if(id==null||id.isEmpty())return;if(selectedMessageIds.contains(id))selectedMessageIds.remove(id);else selectedMessageIds.add(id);updateSelectionBar();render();}
    private void updateSelectionBar(){if(selectionBar==null)return;selectionBar.removeAllViews();if(selectedMessageIds.isEmpty()){selectionBar.setVisibility(View.GONE);return;}selectionBar.setVisibility(View.VISIBLE);TextView count=SereinUi.text(this,selectedMessageIds.size()+" selected",13,SereinUi.text(this),true);selectionBar.addView(count,new LinearLayout.LayoutParams(0,-2,1));Button cancel=SereinUi.button(this,"Cancel",false);selectionBar.addView(cancel,new LinearLayout.LayoutParams(dp(76),dp(38)));cancel.setOnClickListener(v->{selectedMessageIds.clear();updateSelectionBar();render();});Button delete=SereinUi.button(this,"Delete",false);delete.setTextColor(0xFFB42318);selectionBar.addView(delete,new LinearLayout.LayoutParams(dp(76),dp(38)));delete.setOnClickListener(v->showDeleteSelectionDialog());}
    private void showDeleteSelectionDialog(){try{JSONArray rows=engine.messages(),records=new JSONArray();boolean allMine=true;for(int i=0;i<rows.length();i++){JSONObject row=rows.optJSONObject(i);if(row==null||!selectedMessageIds.contains(row.optString("id")))continue;JSONObject attachment=row.optJSONObject("attachment");if(!row.optBoolean("mine"))allMine=false;JSONArray transfers=new JSONArray();if(attachment!=null&&!attachment.optString("transfer_id").isEmpty())transfers.put(attachment.optString("transfer_id"));records.put(new JSONObject().put("id",row.getString("id")).put("transfer_ids",transfers));}if(records.length()!=selectedMessageIds.size()){toast("Some selected messages are no longer available.");return;}ArrayList<String> choices=new ArrayList<>();choices.add("Delete for me");if(allMine)choices.add("Delete for everyone");new SereinAlertDialog.Builder(this).setTitle("Delete "+records.length()+" selected message"+(records.length()==1?"":"s")+"?").setItems(choices.toArray(new String[0]),(dialog,which)->confirmDeleteSelection(records,which==0?"me":"everyone")).setNegativeButton("Cancel",null).show();}catch(Exception error){toast("Selected messages could not be prepared for deletion.");}}
    private void confirmDeleteSelection(JSONArray records,String scope){String label="everyone".equals(scope)?"Delete for everyone":"Delete for me";new SereinAlertDialog.Builder(this).setTitle(label+"?").setMessage("The selected message and attached media will be removed from Serein-managed copies. Offline devices apply the request when they next sync.").setNegativeButton("Cancel",null).setPositiveButton(label,(dialog,which)->engine.deleteMessages(records,scope).whenComplete((ignored,error)->runOnUiThread(()->{if(error!=null)toast(safeError(error));else{selectedMessageIds.clear();updateSelectionBar();render();Toast.makeText(this,"Deletion request applied.",Toast.LENGTH_SHORT).show();}}))).show();}
    private void loadVisibleInlineGifs(){if(messageScroll==null||engine==null||!engine.ready()||contact==null||contact.optBoolean("deleted"))return;int[] viewport=new int[2];messageScroll.getLocationOnScreen(viewport);int top=viewport[1],bottom=top+messageScroll.getHeight();for(int i=0;i<messages.getChildCount();i++){View row=messages.getChildAt(i);if(!(row instanceof LinearLayout))continue;LinearLayout line=(LinearLayout)row;if(line.getChildCount()==0)continue;View bubble=line.getChildAt(line.getChildCount()-1);if(!(bubble instanceof LinearLayout))continue;LinearLayout contents=(LinearLayout)bubble;for(int j=0;j<contents.getChildCount();j++){View child=contents.getChildAt(j);Object tag=child.getTag();if(!(tag instanceof JSONObject))continue;int[] location=new int[2];child.getLocationOnScreen(location);if(location[1]+child.getHeight()<top||location[1]>bottom)continue;JSONObject attachment=(JSONObject)tag;String transfer=attachment.optString("transfer_id","");if(transfer.isEmpty()||SereinAttachmentStore.existing(this,accountId,transfer,attachment.optString("filename","attachment"),attachment.optLong("size",-1))!=null||!inlineGifDownloads.add(transfer))continue;engine.downloadAttachment(attachment).whenComplete((file,error)->runOnUiThread(()->{inlineGifDownloads.remove(transfer);if(error==null&&started)render();}));}}}
    private String deliverySummary(JSONObject row){String state=row.optString("status","sent");String label="expired".equals(state)?"Not delivered · expired":"read".equals(state)?"Read":"delivered".equals(state)?"Delivered":"pending".equals(state)?"Queued":"Sent";int recipients=row.optInt("recipient_count"),count="read".equals(state)?row.optInt("read_count"):row.optInt("delivered_count");return label+(recipients>0?" · "+count+"/"+recipients+" devices":"")+" · "+formatEventDate(row.optString("created_at"));}
    private String localDay(String timestamp){try{return java.time.Instant.parse(timestamp).atZone(java.time.ZoneId.systemDefault()).toLocalDate().toString();}catch(Exception ignored){return timestamp.length()>=10?timestamp.substring(0,10):timestamp;}}
    private void renderDaySeparator(String timestamp){TextView label=SereinUi.text(this,localDayLabel(timestamp).toUpperCase(java.util.Locale.getDefault()),10,SereinUi.muted(this),true);label.setGravity(Gravity.CENTER);label.setPadding(dp(12),dp(5),dp(12),dp(5));messages.addView(label,SereinUi.margin(this,-1,-2,0,5,0,5));}
    private String localDayLabel(String timestamp){try{java.time.LocalDate date=java.time.Instant.parse(timestamp).atZone(java.time.ZoneId.systemDefault()).toLocalDate(),today=java.time.LocalDate.now();if(date.equals(today))return "Today";if(date.equals(today.minusDays(1)))return "Yesterday";return date.format(java.time.format.DateTimeFormatter.ofPattern(date.getYear()==today.getYear()?"EEEE, MMM d":"EEEE, MMM d, yyyy",java.util.Locale.getDefault()));}catch(Exception ignored){return timestamp;}}
    private String formatBytes(long value){if(value<1024)return value+" B";if(value<1024*1024)return String.format(java.util.Locale.ROOT,"%.1f KB",value/1024.0);return String.format(java.util.Locale.ROOT,"%.1f MB",value/1048576.0);}
    private ArrayList<JSONObject> contactAttachments(){ArrayList<JSONObject> result=new ArrayList<>();try{JSONArray rows=engine==null?new JSONArray():engine.messages();for(int i=rows.length()-1;i>=0;i--){JSONObject row=rows.optJSONObject(i),attachment=row==null?null:row.optJSONObject("attachment");if(attachment!=null)result.add(attachment);}}catch(Exception ignored){}return result;}
    private String attachmentKind(JSONObject item){String mime=item.optString("content_type","").toLowerCase(java.util.Locale.ROOT),name=item.optString("filename","").toLowerCase(java.util.Locale.ROOT);if("image/gif".equals(mime)||name.endsWith(".gif"))return "gif";if(mime.startsWith("image/"))return "photo";if(mime.startsWith("video/"))return "video";if(mime.startsWith("audio/"))return "audio";return "document";}
    private ImageButton profileIconButton(int drawable,String description){
        ImageButton button=new ImageButton(this);button.setImageResource(drawable);button.setContentDescription(description);button.setScaleType(ImageView.ScaleType.CENTER);button.setPadding(0,0,0,0);button.setFocusable(true);button.setClickable(true);
        android.graphics.drawable.GradientDrawable base=SereinUi.shape(this,SereinUi.surface(this),14);base.setStroke(dp(1),SereinUi.isDark(this)?SereinTokens.BORDER_DARK:SereinTokens.BORDER_LIGHT);
        button.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(SereinUi.isDark(this)?0x337BCBB1:0x33187C68),base,null));button.setImageTintList(android.content.res.ColorStateList.valueOf(SereinUi.text(this)));button.setMinimumWidth(dp(42));button.setMinimumHeight(dp(42));return button;
    }
    private int profileMediaDrawable(String kind){return kind.equals("video")?R.drawable.ic_media_video_24:kind.equals("audio")?R.drawable.ic_media_audio_24:kind.equals("document")?R.drawable.ic_media_file_24:R.drawable.ic_media_photo_24;}
    private LinearLayout profileMediaTile(JSONObject file,int previewHeight){
        String kind=attachmentKind(file),filename=file.optString("filename","Attachment");LinearLayout tile=SereinUi.column(this);tile.setPadding(dp(6),dp(6),dp(6),dp(6));tile.setFocusable(true);tile.setClickable(true);tile.setGravity(Gravity.TOP);
        android.graphics.drawable.GradientDrawable tileBackground=SereinUi.shape(this,SereinUi.surface(this),14);tileBackground.setStroke(dp(1),SereinUi.isDark(this)?SereinTokens.BORDER_DARK:SereinTokens.BORDER_LIGHT);tile.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(SereinUi.isDark(this)?0x227BCBB1:0x22187C68),tileBackground,null));
        android.widget.FrameLayout preview=new android.widget.FrameLayout(this);preview.setBackground(SereinUi.shape(this,SereinUi.isDark(this)?SereinTokens.ACCENT_SOFT_DARK:SereinTokens.ACCENT_SOFT_LIGHT,10));
        ImageView image=new ImageView(this);image.setScaleType(ImageView.ScaleType.CENTER_CROP);boolean loaded=false;
        if(kind.equals("photo")||kind.equals("gif")){File saved=SereinAttachmentStore.existing(this,accountId,file.optString("transfer_id"),filename,file.optLong("size",-1));if(saved!=null){android.graphics.Bitmap bitmap=readMediaThumbnail(saved);if(bitmap!=null){image.setImageBitmap(bitmap);loaded=true;}}}
        if(loaded)preview.addView(image,new android.widget.FrameLayout.LayoutParams(-1,-1));else{ImageView icon=new ImageView(this);icon.setImageResource(profileMediaDrawable(kind));icon.setImageTintList(android.content.res.ColorStateList.valueOf(SereinUi.accent(this)));android.widget.FrameLayout.LayoutParams iconParams=new android.widget.FrameLayout.LayoutParams(dp(32),dp(32),Gravity.CENTER);preview.addView(icon,iconParams);}
        if(kind.equals("video")){ImageView playIcon=new ImageView(this);playIcon.setImageResource(R.drawable.ic_media_play_24);playIcon.setImageTintList(android.content.res.ColorStateList.valueOf(0xFFFFFFFF));android.widget.FrameLayout.LayoutParams playParams=new android.widget.FrameLayout.LayoutParams(dp(28),dp(28),Gravity.BOTTOM|Gravity.END);playParams.setMargins(0,0,0,dp(5));playParams.setMarginEnd(dp(5));preview.addView(playIcon,playParams);}
        tile.addView(preview,new LinearLayout.LayoutParams(-1,dp(previewHeight)));
        TextView title=SereinUi.text(this,filename,10,SereinUi.text(this),true);title.setMaxLines(1);title.setEllipsize(android.text.TextUtils.TruncateAt.END);tile.addView(title,SereinUi.margin(this,-1,-2,0,5,0,1));
        TextView details=SereinUi.text(this,kind.toUpperCase(java.util.Locale.ROOT)+" · "+formatBytes(file.optLong("size")),9,SereinUi.muted(this),false);details.setMaxLines(1);details.setEllipsize(android.text.TextUtils.TruncateAt.END);tile.addView(details,new LinearLayout.LayoutParams(-1,-2));
        tile.setOnClickListener(v->openAttachmentPreview(file));return tile;
    }
    private View profileActionButton(int drawable,String label,boolean enabled,Runnable action){LinearLayout item=SereinUi.column(this);item.setGravity(Gravity.CENTER);item.setPadding(dp(4),dp(7),dp(4),dp(7));item.setFocusable(enabled);item.setClickable(enabled);item.setEnabled(enabled);android.graphics.drawable.GradientDrawable surface=SereinUi.shape(this,SereinUi.isDark(this)?SereinTokens.SURFACE_DARK:SereinTokens.SURFACE_LIGHT,15);item.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(SereinUi.isDark(this)?0x337BCBB1:0x33187C68),surface,null));android.widget.FrameLayout iconFrame=new android.widget.FrameLayout(this);iconFrame.setBackground(SereinUi.shape(this,enabled?(SereinUi.isDark(this)?SereinTokens.ACCENT_SOFT_DARK:SereinTokens.ACCENT_SOFT_LIGHT):SereinUi.bg(this),16));ImageView icon=new ImageView(this);icon.setImageResource(drawable);icon.setImageTintList(android.content.res.ColorStateList.valueOf(enabled?SereinUi.accent(this):SereinUi.muted(this)));iconFrame.addView(icon,new android.widget.FrameLayout.LayoutParams(dp(24),dp(24),Gravity.CENTER));item.addView(iconFrame,new LinearLayout.LayoutParams(dp(44),dp(44)));TextView title=SereinUi.text(this,label,11,enabled?SereinUi.text(this):SereinUi.muted(this),true);title.setGravity(Gravity.CENTER);item.addView(title,SereinUi.margin(this,-1,-2,0,6,0,0));item.setContentDescription(enabled?label:label+" is not available yet");if(enabled&&action!=null)item.setOnClickListener(v->action.run());return item;}
    private LinearLayout viewAllMediaTile(int count,Dialog profile,View profilePage,boolean[] libraryOpen,View[] libraryPage){
        LinearLayout tile=SereinUi.column(this);tile.setGravity(Gravity.TOP);tile.setPadding(dp(6),dp(6),dp(6),dp(6));tile.setFocusable(true);tile.setClickable(true);
        android.graphics.drawable.GradientDrawable background=SereinUi.shape(this,SereinUi.isDark(this)?SereinTokens.ACCENT_SOFT_DARK:SereinTokens.ACCENT_SOFT_LIGHT,14);background.setStroke(dp(1),SereinUi.accent(this),dp(5),dp(3));tile.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(SereinUi.isDark(this)?0x337BCBB1:0x33187C68),background,null));
        android.widget.FrameLayout preview=new android.widget.FrameLayout(this);TextView arrow=SereinUi.text(this,"→",42,SereinUi.accent(this),true);arrow.setGravity(Gravity.CENTER);preview.addView(arrow,new android.widget.FrameLayout.LayoutParams(-1,-1));tile.addView(preview,new LinearLayout.LayoutParams(-1,dp(88)));
        TextView title=SereinUi.text(this,"View all",11,SereinUi.accent(this),true);tile.addView(title,SereinUi.margin(this,-1,-2,0,5,0,1));TextView detail=SereinUi.text(this,count+" shared "+(count==1?"file":"files"),9,SereinUi.muted(this),false);detail.setMaxLines(1);detail.setEllipsize(android.text.TextUtils.TruncateAt.END);tile.addView(detail,new LinearLayout.LayoutParams(-1,-2));tile.setOnClickListener(v->showMediaLibrary(profile,profilePage,libraryOpen,libraryPage));return tile;
    }
    private void switchProfilePage(Dialog dialog,View outgoing,View incoming,boolean forward){
        if(dialog==null||outgoing==null||incoming==null)return;float distance=getResources().getDisplayMetrics().widthPixels*.12f;outgoing.animate().cancel();outgoing.animate().translationX(forward?-distance:distance).alpha(.55f).setDuration(SereinTokens.MOTION_DURATION_MS).withEndAction(()->{dialog.setContentView(incoming);if(dialog.getWindow()!=null)dialog.getWindow().setLayout(-1,-1);incoming.setTranslationX(forward?distance:-distance);incoming.setAlpha(.72f);incoming.animate().translationX(0).alpha(1).setDuration(SereinTokens.MOTION_DURATION_MS).setInterpolator(new android.view.animation.DecelerateInterpolator()).start();}).start();
    }
    private void showContactProfile(){
        if(contact==null)return;String name=contact.optString("display_name","Contact"),username=contact.optString("username","");ArrayList<JSONObject> attachments=contactAttachments();Dialog profile=new Dialog(this);
        LinearLayout panel=SereinUi.column(this);panel.setPadding(dp(14),dp(12),dp(14),dp(14));panel.setGravity(Gravity.CENTER_HORIZONTAL);
        String initial=name.isEmpty()?"S":name.substring(0,1).toUpperCase(java.util.Locale.getDefault());TextView avatar=SereinUi.avatar(this,initial,82);avatar.setTextSize(27);avatar.setBackground(SereinUi.shape(this,SereinUi.accent(this),24));panel.addView(avatar,SereinUi.margin(this,82,82,0,4,0,10));
        TextView title=SereinUi.text(this,name,21,SereinUi.text(this),true);title.setGravity(Gravity.CENTER);panel.addView(title);TextView handle=SereinUi.text(this,username.isEmpty()?"":("@"+username),13,SereinUi.muted(this),false);handle.setGravity(Gravity.CENTER);panel.addView(handle,SereinUi.margin(this,-1,-2,0,2,0,8));
        TextView verified=SereinUi.text(this,contact.optBoolean("email_verified")?"✓  Email verified":"Email not verified",11,contact.optBoolean("email_verified")?SereinUi.accent(this):SereinUi.muted(this),true);verified.setGravity(Gravity.CENTER);verified.setPadding(dp(10),dp(5),dp(10),dp(5));verified.setBackground(SereinUi.shape(this,SereinUi.isDark(this)?SereinTokens.ACCENT_SOFT_DARK:SereinTokens.ACCENT_SOFT_LIGHT,30));panel.addView(verified,SereinUi.margin(this,-2,-2,0,4,0,3));
        TextView presence=SereinUi.text(this,contact.optBoolean("online")?"●  Online":"●  Offline",11,contact.optBoolean("online")?SereinUi.accent(this):SereinUi.muted(this),false);presence.setGravity(Gravity.CENTER);panel.addView(presence,SereinUi.margin(this,-1,-2,0,3,0,6));
        LinearLayout actions=SereinUi.row(this);actions.setGravity(Gravity.CENTER);actions.addView(profileActionButton(R.drawable.ic_action_message_24,"Message",!contact.optBoolean("deleted"),profile::dismiss),new LinearLayout.LayoutParams(0,dp(78),1));boolean audioEligible=callTransportReady&&callController!=null&&hasPinnedCallPeer()&&!contact.optBoolean("deleted")&&!contact.optBoolean("blocked")&&!contact.optBoolean("history_only");actions.addView(profileActionButton(R.drawable.ic_action_phone_24,"Encrypted QUIC/MOQT audio call",audioEligible,()->{profile.dismiss();startAndroidCall(1);}),new LinearLayout.LayoutParams(0,dp(78),1));boolean videoEligible=audioEligible&&callController.nativeVideoAvailable();actions.addView(profileActionButton(R.drawable.ic_media_video_24,videoEligible?"Encrypted H.264 video call":"Video calling unavailable on this device or build",videoEligible,()->{profile.dismiss();startAndroidCall(2);}),new LinearLayout.LayoutParams(0,dp(78),1));panel.addView(actions,SereinUi.margin(this,-1,-2,0,0,0,11));
        LinearLayout details=SereinUi.card(this);addProfileLine(details,"Username",username.isEmpty()?"—":"@"+username);addProfileLine(details,"Email verification",contact.has("email_verified")?(contact.optBoolean("email_verified")?"Verified":"Not verified"):"Not available");addProfileLine(details,"Active devices",String.valueOf(contact.optJSONArray("devices")==null?0:contact.optJSONArray("devices").length()));String since=contact.optString("connected_at","");if(!since.isEmpty())addProfileLine(details,"Friends since",formatEventDate(since));addProfileLine(details,"Email address","Private · not shared");panel.addView(details,SereinUi.margin(this,-1,-2,0,3,0,12));
        String favoriteKey="favorite_"+accountId+"_"+contact.optString("user_id");
        LinearLayout mediaCard=SereinUi.card(this);LinearLayout mediaHeading=SereinUi.row(this);TextView mediaTitle=SereinUi.text(this,"Shared media",14,SereinUi.text(this),true);mediaHeading.addView(mediaTitle,new LinearLayout.LayoutParams(0,-2,1));TextView mediaCount=SereinUi.text(this,attachments.size()+" · newest first",10,SereinUi.muted(this),false);mediaHeading.addView(mediaCount);mediaCard.addView(mediaHeading,SereinUi.margin(this,-1,-2,0,0,0,8));
        if(attachments.isEmpty()){TextView empty=SereinUi.text(this,"Photos, videos and files shared here will appear in this gallery.",11,SereinUi.muted(this),false);empty.setGravity(Gravity.CENTER_VERTICAL);mediaCard.addView(empty,SereinUi.margin(this,-1,-2,0,0,0,8));}
        boolean[] libraryOpen={false};View[] libraryPage={null};LinearLayout page=SereinUi.column(this);page.setBackgroundColor(SereinUi.bg(this));LinearLayout header=SereinUi.row(this);header.setPadding(dp(12),dp(8),dp(12),dp(8));ImageButton back=profileIconButton(R.drawable.ic_nav_back_24,"Back to conversation");header.addView(back,new LinearLayout.LayoutParams(dp(42),dp(42)));LinearLayout heading=SereinUi.column(this);TextView eyebrow=SereinUi.label(this,"CONTACT");TextView pageTitle=SereinUi.text(this,"Contact profile",17,SereinUi.text(this),true);heading.addView(eyebrow);heading.addView(pageTitle);header.addView(heading,new LinearLayout.LayoutParams(0,-2,1));ImageButton close=profileIconButton(R.drawable.ic_nav_close_24,"Close contact profile");header.addView(close,new LinearLayout.LayoutParams(dp(42),dp(42)));page.addView(header);back.setOnClickListener(v->profile.dismiss());close.setOnClickListener(v->profile.dismiss());
        HorizontalScrollView gallery=new HorizontalScrollView(this);gallery.setHorizontalScrollBarEnabled(false);LinearLayout galleryRow=new LinearLayout(this);galleryRow.setOrientation(LinearLayout.HORIZONTAL);galleryRow.setGravity(Gravity.CENTER_VERTICAL);galleryRow.setPadding(0,0,dp(2),0);for(int i=0;i<Math.min(10,attachments.size());i++){LinearLayout tile=profileMediaTile(attachments.get(i),88);galleryRow.addView(tile,new LinearLayout.LayoutParams(dp(122),dp(146)));if(i<Math.min(10,attachments.size())-1)galleryRow.addView(new View(this),new LinearLayout.LayoutParams(dp(9),1));}gallery.addView(galleryRow);mediaCard.addView(gallery,new LinearLayout.LayoutParams(-1,dp(154)));
        panel.addView(mediaCard,SereinUi.margin(this,-1,-2,0,2,0,10));ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.addView(panel);page.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        if(!attachments.isEmpty())galleryRow.addView(new View(this),new LinearLayout.LayoutParams(dp(9),1));LinearLayout viewAll=viewAllMediaTile(attachments.size(),profile,page,libraryOpen,libraryPage);galleryRow.addView(viewAll,new LinearLayout.LayoutParams(dp(122),dp(146)));
        LinearLayout footer=SereinUi.row(this);Button favoriteButton=SereinUi.button(this,getSharedPreferences("serein",MODE_PRIVATE).getBoolean(favoriteKey,false)?"★  Favorited":"☆  Add to favorites",false);favoriteButton.setOnClickListener(v->{boolean next=!getSharedPreferences("serein",MODE_PRIVATE).getBoolean(favoriteKey,false);getSharedPreferences("serein",MODE_PRIVATE).edit().putBoolean(favoriteKey,next).apply();favoriteButton.setText(next?"★  Favorited":"☆  Add to favorites");});footer.addView(favoriteButton,new LinearLayout.LayoutParams(0,dp(44),1));Button block=SereinUi.button(this,"Block contact",false);block.setTextColor(0xFFB42318);block.setEnabled(!contact.optBoolean("deleted")&&!contact.optBoolean("blocked")&&!contact.optBoolean("history_only"));footer.addView(block,SereinUi.margin(this,0,dp(44),8,0,0,0));page.addView(footer,SereinUi.margin(this,-1,-2,dp(14),0,dp(14),dp(10)));block.setOnClickListener(v->{SereinAlertDialog confirm=new SereinAlertDialog.Builder(this).setTitle("Block @"+username+"?").setMessage("Blocking prevents messaging and removes the connection. Saved messages remain on this device and this conversation stays open read-only. Unblocking will not restore the connection.").setNegativeButton("Cancel",null).setPositiveButton("Block",(dialog,which)->api.blockUser(contact.optString("user_id"),(value,error)->runOnUiThread(()->{if(error!=null)toast(error);else{try{contact.put("blocked",true);contact.put("history_only",true);}catch(Exception ignored){}if(engine!=null)engine.markBlockedHistory(true);composer.setEnabled(false);attach.setEnabled(false);emojiToggle.setEnabled(false);updateSendAvailability();status.setText(R.string.ui_blocked_saved_local_history_read_only);toast("Contact blocked. Saved history remains available here.");}}))).create();SereinUi.showStyledDialog(confirm,true);});
        profile.setContentView(page);profile.setCancelable(true);profile.setOnShowListener(dialog->{if(profile.getWindow()!=null){profile.getWindow().setBackgroundDrawable(new ColorDrawable(SereinUi.bg(this)));profile.getWindow().setLayout(-1,-1);}page.setTranslationX(getResources().getDisplayMetrics().widthPixels*.08f);page.setAlpha(.8f);page.animate().translationX(0).alpha(1).setDuration(SereinTokens.MOTION_DURATION_MS).setInterpolator(new android.view.animation.DecelerateInterpolator()).start();});profile.setOnKeyListener((dialog,keyCode,event)->{if(keyCode==android.view.KeyEvent.KEYCODE_BACK&&libraryOpen[0]){if(event.getAction()==android.view.KeyEvent.ACTION_UP){libraryOpen[0]=false;switchProfilePage(profile,libraryPage[0],page,false);}return true;}return false;});profile.show();if(profile.getWindow()!=null)profile.getWindow().setLayout(-1,-1);
    }
    private void addProfileLine(LinearLayout panel,String label,String value){LinearLayout row=SereinUi.row(this);TextView key=SereinUi.text(this,label,12,SereinUi.muted(this),false);row.addView(key,new LinearLayout.LayoutParams(0,-2,1));TextView detail=SereinUi.text(this,value,12,SereinUi.text(this),true);detail.setGravity(Gravity.END);detail.setMaxWidth(getResources().getDisplayMetrics().widthPixels/2);row.addView(detail);panel.addView(row,SereinUi.margin(this,-1,-2,0,6,0,6));View divider=SereinUi.divider(this);panel.addView(divider,new LinearLayout.LayoutParams(-1,dp(1)));}
    private void styleProfileChip(Button button,boolean selected){int background=selected?(SereinUi.isDark(this)?SereinTokens.ACCENT_SOFT_DARK:SereinTokens.ACCENT_SOFT_LIGHT):SereinUi.surface(this);int border=selected?SereinUi.accent(this):(SereinUi.isDark(this)?SereinTokens.BORDER_DARK:SereinTokens.BORDER_LIGHT);android.graphics.drawable.GradientDrawable shape=SereinUi.shape(this,background,30);shape.setStroke(dp(1),border);button.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(SereinUi.isDark(this)?0x337BCBB1:0x33187C68),shape,null));button.setTextColor(selected?SereinUi.accent(this):SereinUi.muted(this));}
    private void showMediaLibrary(Dialog profile,View profilePage,boolean[] libraryOpen,View[] libraryPage){
        ArrayList<JSONObject> all=contactAttachments();final String[] tab={"media"},filter={"all"};LinearLayout root=SereinUi.column(this);root.setBackgroundColor(SereinUi.bg(this));
        LinearLayout header=SereinUi.row(this);header.setPadding(dp(12),dp(8),dp(12),dp(8));ImageButton back=profileIconButton(R.drawable.ic_nav_back_24,"Back to contact profile");header.addView(back,new LinearLayout.LayoutParams(dp(42),dp(42)));LinearLayout heading=SereinUi.column(this);heading.addView(SereinUi.label(this,"SHARED FILES"));heading.addView(SereinUi.text(this,"Media & documents",17,SereinUi.text(this),true),new LinearLayout.LayoutParams(0,-2));header.addView(heading,new LinearLayout.LayoutParams(0,-2,1));ImageButton close=profileIconButton(R.drawable.ic_nav_close_24,"Close contact profile");header.addView(close,new LinearLayout.LayoutParams(dp(42),dp(42)));root.addView(header);back.setOnClickListener(v->{libraryOpen[0]=false;switchProfilePage(profile,root,profilePage,false);});close.setOnClickListener(v->profile.dismiss());
        LinearLayout tabs=SereinUi.row(this);Button mediaTab=SereinUi.chip(this,"Media",true),docsTab=SereinUi.chip(this,"Documents",false);styleProfileChip(mediaTab,true);styleProfileChip(docsTab,false);tabs.addView(mediaTab,new LinearLayout.LayoutParams(0,dp(42),1));tabs.addView(docsTab,new LinearLayout.LayoutParams(0,dp(42),1));root.addView(tabs,SereinUi.margin(this,-1,-2,dp(12),8,dp(12),4));
        HorizontalScrollView filters=new HorizontalScrollView(this);filters.setHorizontalScrollBarEnabled(false);LinearLayout filterRow=new LinearLayout(this);filterRow.setOrientation(LinearLayout.HORIZONTAL);filters.addView(filterRow);root.addView(filters,new LinearLayout.LayoutParams(-1,dp(42)));
        TextView count=SereinUi.text(this,"",11,SereinUi.muted(this),false);root.addView(count,SereinUi.margin(this,-1,-2,dp(14),5,dp(12),2));ScrollView scroll=new ScrollView(this);LinearLayout listing=SereinUi.column(this);listing.setPadding(dp(12),dp(4),dp(12),dp(14));scroll.addView(listing);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        Map<String,Button> filterButtons=new LinkedHashMap<>();Runnable[] render={null};render[0]=()->{boolean docs="documents".equals(tab[0]);styleProfileChip(mediaTab,!docs);styleProfileChip(docsTab,docs);for(Map.Entry<String,Button> entry:filterButtons.entrySet())styleProfileChip(entry.getValue(),entry.getKey().equals(filter[0]));filters.setVisibility(docs?View.GONE:View.VISIBLE);listing.removeAllViews();ArrayList<JSONObject> shown=new ArrayList<>();for(JSONObject file:all){String kind=attachmentKind(file);if(docs?kind.equals("document"):( !kind.equals("document")&&(filter[0].equals("all")||filter[0].equals(kind))))shown.add(file);}count.setText(getResources().getQuantityString(docs?R.plurals.document_count:R.plurals.media_file_count,shown.size(),shown.size()));if(shown.isEmpty()){TextView empty=SereinUi.text(this,docs?"No documents in this conversation yet.":"No media in this conversation yet.",12,SereinUi.muted(this),false);empty.setGravity(Gravity.CENTER);listing.addView(empty,new LinearLayout.LayoutParams(-1,dp(130)));return;}for(int offset=0;offset<shown.size();offset+=2){LinearLayout row=SereinUi.row(this);for(int col=offset;col<Math.min(offset+2,shown.size());col++){LinearLayout tile=profileMediaTile(shown.get(col),96);row.addView(tile,new LinearLayout.LayoutParams(0,dp(154),1));if(col+1<Math.min(offset+2,shown.size()))row.addView(new View(this),new LinearLayout.LayoutParams(dp(9),1));}listing.addView(row,SereinUi.margin(this,-1,dp(154),0,4,0,5));}};
        mediaTab.setOnClickListener(v->{tab[0]="media";render[0].run();});docsTab.setOnClickListener(v->{tab[0]="documents";render[0].run();});for(String value:new String[]{"all","photo","gif","video","audio"}){String label=value.equals("all")?"All media":value.equals("photo")?"Photos":value.equals("gif")?"GIFs":value.equals("video")?"Videos":"Audio";Button chip=SereinUi.chip(this,label,value.equals("all"));filterButtons.put(value,chip);styleProfileChip(chip,value.equals(filter[0]));filterRow.addView(chip,SereinUi.margin(this,-2,dp(SereinTokens.CHIP_HEIGHT_DP),dp(4),2,dp(4),2));chip.setOnClickListener(v->{filter[0]=value;render[0].run();});}
        render[0].run();libraryPage[0]=root;libraryOpen[0]=true;switchProfilePage(profile,profilePage,root,true);
    }
    private void openAttachmentPreview(JSONObject attachment){if(engine==null)return;status.setText(R.string.ui_decrypting_and_saving_the_authenticated_attachment);engine.downloadAttachment(attachment).whenComplete((file,error)->runOnUiThread(()->{if(error!=null){toast(safeError(error));status.setText(engine.status());return;}status.setText(engine.status());showAttachmentViewer(file,attachment.optString("content_type","application/octet-stream"),attachment.optString("filename","Attachment"));}));}
    private void showAttachmentViewer(File file,String mime,String filename){
        if(file==null||!file.isFile()){toast("Downloaded attachment is unavailable.");return;}String type=mime==null?"application/octet-stream":mime.toLowerCase(java.util.Locale.ROOT);Dialog viewer=new Dialog(this);FrameLayout stage=new FrameLayout(this);stage.setBackgroundColor(0xFF050607);View content;
        if(type.startsWith("image/gif")||filename.toLowerCase(java.util.Locale.ROOT).endsWith(".gif")){try{content=new GifMovieView(this,file,0);}catch(Exception error){content=new ImageView(this);((ImageView)content).setImageBitmap(readScaledBitmap(file));((ImageView)content).setScaleType(ImageView.ScaleType.FIT_CENTER);}}
        else if(type.startsWith("image/")){ImageView image=new ImageView(this);image.setImageBitmap(readScaledBitmap(file));image.setScaleType(ImageView.ScaleType.FIT_CENTER);content=image;}
        else if(type.startsWith("video/")){android.widget.VideoView video=new android.widget.VideoView(this);video.setVideoURI(Uri.fromFile(file));android.widget.MediaController controls=new android.widget.MediaController(this);controls.setAnchorView(video);video.setMediaController(controls);video.setOnPreparedListener(player->{player.setLooping(false);video.start();});content=video;}
        else{try{SereinAttachmentStore.open(this,file,type);}catch(Exception error){toast(error.getMessage());}return;}
        final View previewContent=content;FrameLayout.LayoutParams body=new FrameLayout.LayoutParams(-1,-1);body.setMargins(dp(8),dp(92),dp(8),dp(62));stage.addView(previewContent,body);TextView name=SereinUi.text(this,filename,14,0xFFFFFFFF,true);name.setGravity(Gravity.CENTER_VERTICAL);name.setMaxLines(1);name.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);FrameLayout.LayoutParams nameParams=new FrameLayout.LayoutParams(-1,dp(52),Gravity.TOP);nameParams.setMargins(dp(14),0,dp(60),0);stage.addView(name,nameParams);TextView properties=SereinUi.text(this,mime+" · "+formatBytes(file.length())+"\n"+file.getAbsolutePath(),10,0xCCFFFFFF,false);properties.setMaxLines(2);properties.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);FrameLayout.LayoutParams propertyParams=new FrameLayout.LayoutParams(-1,dp(42),Gravity.TOP);propertyParams.setMargins(dp(14),dp(45),dp(56),0);stage.addView(properties,propertyParams);Button done=SereinUi.button(this,"×",false);done.setContentDescription("Close attachment preview");done.setTextSize(22);FrameLayout.LayoutParams closeParams=new FrameLayout.LayoutParams(dp(48),dp(48),Gravity.TOP|Gravity.END);stage.addView(done,closeParams);done.setOnClickListener(v->viewer.dismiss());viewer.setContentView(stage);viewer.setCancelable(true);viewer.show();viewer.setOnKeyListener((dialog,keyCode,event)->{if(keyCode==android.view.KeyEvent.KEYCODE_ESCAPE&&event.getAction()==android.view.KeyEvent.ACTION_UP){viewer.dismiss();return true;}return false;});if(viewer.getWindow()!=null)viewer.getWindow().setLayout(-1,-1);viewer.setOnDismissListener(dialog->{if(previewContent instanceof android.widget.VideoView)((android.widget.VideoView)previewContent).stopPlayback();if(previewContent instanceof GifMovieView)((GifMovieView)previewContent).stop();});
    }
    private android.graphics.Bitmap readMediaThumbnail(File file){android.graphics.BitmapFactory.Options bounds=new android.graphics.BitmapFactory.Options();bounds.inJustDecodeBounds=true;BitmapFactory.decodeFile(file.getAbsolutePath(),bounds);android.graphics.BitmapFactory.Options options=new android.graphics.BitmapFactory.Options();int sample=1;while(Math.max(bounds.outWidth,bounds.outHeight)/sample>192&&sample<64)sample*=2;options.inSampleSize=sample;return BitmapFactory.decodeFile(file.getAbsolutePath(),options);}
    private android.graphics.Bitmap readScaledBitmap(File file){android.graphics.BitmapFactory.Options bounds=new android.graphics.BitmapFactory.Options();bounds.inJustDecodeBounds=true;BitmapFactory.decodeFile(file.getAbsolutePath(),bounds);android.graphics.BitmapFactory.Options options=new android.graphics.BitmapFactory.Options();options.inSampleSize=Math.max(1,Math.min(bounds.outWidth/1200, bounds.outHeight/1600));return BitmapFactory.decodeFile(file.getAbsolutePath(),options);}
    private static final class GifMovieView extends View {private final android.graphics.Movie movie;private final long started=android.os.SystemClock.uptimeMillis();private final int autoplayLoops;private final boolean staticFrame;private final Runnable onAutoplayFinished;private boolean running=true;GifMovieView(Context context,File file)throws Exception{this(context,file,0,false,null);}GifMovieView(Context context,File file,int autoplayLoops)throws Exception{this(context,file,autoplayLoops,false,null);}GifMovieView(Context context,File file,int autoplayLoops,boolean staticFrame,Runnable finished)throws Exception{super(context);this.autoplayLoops=Math.max(0,autoplayLoops);this.staticFrame=staticFrame;this.running=!staticFrame;this.onAutoplayFinished=finished;if(file.length()>16L*1024*1024)throw new java.io.IOException("GIF is too large for the animated in-app viewer.");try(InputStream in=new FileInputStream(file)){movie=android.graphics.Movie.decodeStream(in);}if(movie==null)throw new java.io.IOException("GIF preview is unavailable.");}void stop(){running=false;}@Override protected void onDraw(android.graphics.Canvas canvas){super.onDraw(canvas);if(!running&&!staticFrame)return;int duration=Math.max(1,movie.duration());long elapsed=android.os.SystemClock.uptimeMillis()-started;if(staticFrame)movie.setTime(duration-1);else if(autoplayLoops>0&&elapsed>=duration*(long)autoplayLoops){movie.setTime(duration-1);running=false;if(onAutoplayFinished!=null)onAutoplayFinished.run();}else movie.setTime((int)(elapsed%duration));float scale=Math.min((float)getWidth()/Math.max(1,movie.width()),(float)getHeight()/Math.max(1,movie.height()));float left=(getWidth()-movie.width()*scale)/2f,top=(getHeight()-movie.height()*scale)/2f;canvas.save();canvas.translate(left,top);canvas.scale(scale,scale);movie.draw(canvas,0,0);canvas.restore();if(running)postInvalidateDelayed(40);}}
    private void cancelHistorySyncWithConfirmation(JSONObject request){new SereinAlertDialog.Builder(this).setTitle("Cancel history sync?").setMessage("Any encrypted relay batches will be deleted. Local history will not be changed.").setNegativeButton("Keep request",null).setPositiveButton("Cancel request",(d,w)->engine.cancelHistorySync(request).whenComplete((ignored,failure)->runOnUiThread(()->status.setText(failure==null?"History sync cancelled.":safeError(failure))))).show();}
    private void showHistorySyncDialog(){if(engine==null||!engine.ready()){toast("Secure device setup is still starting.");return;}status.setText(R.string.ui_checking_main_device_history_sync);api.ownDeviceKeyDirectory().thenCombine(engine.historySyncRequests(),(directory,requests)->new Object[]{directory,requests}).whenComplete((result,error)->runOnUiThread(()->{if(error!=null){status.setText(safeError(error));return;}JSONObject directory=(JSONObject)result[0];JSONArray requests=(JSONArray)result[1];String mainId=directory.isNull("main_device_id")?"":directory.optString("main_device_id","");boolean isMain;String currentDevice=directory.optString("current_device_id","");isMain=!mainId.isEmpty()&&mainId.equals(currentDevice);java.util.ArrayList<String> labels=new java.util.ArrayList<>();java.util.ArrayList<Runnable> actions=new java.util.ArrayList<>();if(isMain){for(int i=0;i<requests.length();i++){JSONObject request=requests.optJSONObject(i);if(request==null||!request.optBoolean("caller_is_main")||!("pending".equals(request.optString("status"))||"transferring".equals(request.optString("status"))||"ready".equals(request.optString("status"))))continue;final JSONObject target=request;if("ready".equals(target.optString("status"))){labels.add("Cancel ready sync to "+target.optString("child_device_name","child device"));actions.add(()->cancelHistorySyncWithConfirmation(target));}else{labels.add("Sync everything to "+target.optString("child_device_name","child device"));actions.add(()->{new SereinAlertDialog.Builder(this).setTitle("Send local history?").setMessage("Only decrypted local timeline rows are included. Ratchet snapshots, settings, keys, and attachment bytes are excluded. The selected child must import explicitly; server relay expires within 24 hours.").setNegativeButton("Cancel",null).setPositiveButton("Sync",(d,w)->engine.sendHistorySync(target).whenComplete((ignored,failure)->runOnUiThread(()->{status.setText(failure==null?"History encrypted and sent to child.":safeError(failure));if(failure==null)toast("History sync batches sent.");}))).show();});actions.add(()->cancelHistorySyncWithConfirmation(target));labels.add("Cancel request to "+target.optString("child_device_name","child device"));}}}else{if(!mainId.isEmpty()){labels.add("Request ‘Sync everything’ from main");actions.add(()->engine.requestHistorySync().whenComplete((created,failure)->runOnUiThread(()->{status.setText(failure==null?"Request sent. The main device must explicitly sync.":safeError(failure));if(failure==null)toast("History request sent to the designated main device.");})));}for(int i=0;i<requests.length();i++){JSONObject request=requests.optJSONObject(i);if(request==null||request.optBoolean("caller_is_main"))continue;final JSONObject target=request;if("ready".equals(target.optString("status"))){labels.add("Import ready history ("+target.optInt("batch_count")+" batches)");actions.add(()->engine.receiveHistorySync(target).whenComplete((added,failure)->runOnUiThread(()->{status.setText(failure==null?"Imported "+added+" history records.":safeError(failure));if(failure==null)toast("History imported; ratchet state was not changed.");render();})));}if(java.util.Arrays.asList("pending","transferring","ready").contains(target.optString("status"))){labels.add("Cancel history sync request");actions.add(()->new SereinAlertDialog.Builder(this).setTitle("Cancel history sync?").setMessage("Any encrypted relay batches will be deleted. Local history will not be changed.").setNegativeButton("Keep request",null).setPositiveButton("Cancel request",(d,w)->engine.cancelHistorySync(target).whenComplete((ignored,failure)->runOnUiThread(()->status.setText(failure==null?"History sync cancelled.":safeError(failure))))).show());}}}String preferredMobile=directory.isNull("preferred_mobile_device_id")?"":directory.optString("preferred_mobile_device_id","");if(mainId.isEmpty()&&(preferredMobile.isEmpty()||preferredMobile.equals(currentDevice))){labels.add("Promote this device to main (future history only)");actions.add(()->new SereinAlertDialog.Builder(this).setTitle("Promote this device?").setMessage("This only authorizes future explicit history sync. It cannot recover a former main device’s older history.").setNegativeButton("Cancel",null).setPositiveButton("Promote",(d,w)->engine.promoteCurrentDeviceToMain().whenComplete((reply,failure)->runOnUiThread(()->status.setText(failure==null?"Main device designated for future sync.":safeError(failure))))).show());}if(mainId.isEmpty()&&!preferredMobile.isEmpty()&&!preferredMobile.equals(currentDevice))labels.add("The oldest active mobile device has priority for main");if(labels.isEmpty())labels.add("No active history-sync requests");SereinAlertDialog dialog=new SereinAlertDialog.Builder(this).setTitle("Main-device history sync").setItems(labels.toArray(new String[0]),(d,index)->{if(index<actions.size())actions.get(index).run();}).setNeutralButton("Refresh",(d,w)->{d.dismiss();showHistorySyncDialog();}).setPositiveButton("Done",null).create();SereinUi.showStyledDialog(dialog,false);status.setText(isMain?"This device is the designated "+("android".equals(directory.optString("main_device_platform"))?"Android":"ios".equals(directory.optString("main_device_platform"))?"iOS":"")+" main history authority.":mainId.isEmpty()?(preferredMobile.isEmpty()?"No main device is designated; the oldest active mobile device is preferred.":preferredMobile.equals(currentDevice)?"This mobile device has priority. Explicitly promote it to enable future history sync.":"The oldest active mobile device has priority for main."):(directory.optBoolean("main_device_online")?"Designated main is online and available for explicit history sync. ":"History sync waits for the designated main device to come online. ")+"iOS and Android devices take priority over browser devices.");}));}
    private void showPeerKeys(){
        if(engine==null)return;List<SereinChatEngine.Peer> peers=engine.peers();LinearLayout list=new LinearLayout(this);list.setOrientation(LinearLayout.VERTICAL);list.setPadding(dp(12),dp(8),dp(12),dp(8));
        TextView intro=SereinUi.text(this,"The app checks both public-key layers against their combined fingerprint and pins first-seen keys on this device. A changed key is blocked.",12,SereinUi.muted(this),false);list.addView(intro,SereinUi.margin(this,-1,-2,0,0,0,12));
        if(peers.isEmpty()){TextView empty=SereinUi.text(this,engine.status(),12,SereinUi.muted(this),false);list.addView(empty);}
        for(SereinChatEngine.Peer peer:peers){
            LinearLayout card=SereinUi.card(this);TextView title=SereinUi.text(this,peer.name,14,SereinUi.text(this),true);card.addView(title);
            TextView state=SereinUi.text(this,peer.trusted?"App checked · locally pinned":"Key changed or capability downgraded · sending blocked",11,peer.trusted?SereinUi.accent(this):SereinTokens.WARNING_LIGHT,false);card.addView(state,SereinUi.margin(this,-1,-2,0,4,0,4));
            TextView capability=SereinUi.text(this,"Both key layers checked · "+(peer.ratchetVersion>=3?"ratchet v3 capability":"static v2 capability"),10,SereinUi.muted(this),false);card.addView(capability,SereinUi.margin(this,-1,-2,0,4,0,6));
            TextView fingerprint=SereinUi.text(this,peer.fingerprint.replaceAll("(.{4})","$1 ").trim(),11,SereinUi.text(this),false);fingerprint.setTextIsSelectable(true);fingerprint.setVisibility(View.GONE);card.addView(fingerprint);
            String previous=engine.previousFingerprint(peer.deviceId);if(!previous.isEmpty()&&!previous.equals(peer.fingerprint)){TextView old=SereinUi.text(this,"Previously pinned: "+previous.replaceAll("(.{4})","$1 ").trim(),10,SereinTokens.WARNING_LIGHT,false);old.setTextIsSelectable(true);old.setVisibility(View.GONE);card.addView(old);}
            Button details=SereinUi.button(this,"Show combined fingerprint",false);card.addView(details,SereinUi.margin(this,-1,40,0,8,0,0));details.setOnClickListener(v->{boolean show=fingerprint.getVisibility()!=View.VISIBLE;fingerprint.setVisibility(show?View.VISIBLE:View.GONE);for(int i=0;i<card.getChildCount();i++){View child=card.getChildAt(i);if(child instanceof TextView&&((TextView)child).getText().toString().startsWith("Previously pinned:"))child.setVisibility(show?View.VISIBLE:View.GONE);}details.setText(show?"Hide fingerprint":"Show combined fingerprint");});list.addView(card,SereinUi.margin(this,-1,-2,0,0,0,9));
        }
        ScrollView scroll=new ScrollView(this);scroll.addView(list);SereinAlertDialog dialog=new SereinAlertDialog.Builder(this).setTitle("Encryption status · "+peers.size()+" device"+(peers.size()==1?"":"s")).setView(scroll).setNeutralButton("Rotate this device’s keys",(d,w)->new SereinAlertDialog.Builder(this).setTitle("Rotate encryption keys?").setMessage("A fresh ECDH key bundle will be signed by this device’s separate continuity key. Rotation waits until every queued old-key message is acknowledged or expires. Existing local history and fingerprint-namespaced ratchet snapshots are retained.").setNegativeButton("Cancel",null).setPositiveButton("Rotate",(confirm,which)->{status.setText(R.string.ui_proving_signed_device_key_continuity);engine.rotateDeviceKeys().whenComplete((ignored,error)->runOnUiThread(()->{status.setText(error==null?"Device encryption keys rotated with continuity proof.":safeError(error));if(error==null)Toast.makeText(this,"Device encryption keys rotated.",Toast.LENGTH_LONG).show();render();}));}).show()).setPositiveButton("Done",null).create();SereinUi.showStyledDialog(dialog,false);
    }
    private String safeError(Throwable error){Throwable value=error;while(value.getCause()!=null&&(value instanceof java.util.concurrent.CompletionException||value instanceof java.util.concurrent.ExecutionException))value=value.getCause();String message=value.getMessage();return message==null?"Encrypted operation failed; no cleartext was sent.":message;}
    private void toast(String value){Toast.makeText(this,value==null?"Operation failed.":value,Toast.LENGTH_LONG).show();}
    private boolean enterLiveVideoPip(){
        if((!callRemoteVideoVisible&&!callMediaConnected)||!getPackageManager().hasSystemFeature("android.software.picture_in_picture"))return false;
        try { return enterPictureInPictureMode(new android.app.PictureInPictureParams.Builder()
                .setAspectRatio(callRemoteVideoVisible?new android.util.Rational(4,3):new android.util.Rational(16,9)).build()); }
        catch(RuntimeException refused){return false;}
    }
    @Override protected void onUserLeaveHint(){super.onUserLeaveHint();enterLiveVideoPip();}
    @Override public void onPictureInPictureModeChanged(boolean inPip,android.content.res.Configuration configuration){
        super.onPictureInPictureModeChanged(inPip,configuration);
        if(root==null||callPipContainer==null)return;
        if(inPip){
            pipChildVisibility.clear();
            for(int i=0;i<root.getChildCount();i++){
                View child=root.getChildAt(i);
                if(child!=callPipContainer){pipChildVisibility.put(child,child.getVisibility());child.setVisibility(View.GONE);}
            }
            callPipContainer.setVisibility(View.VISIBLE);
            callPipButton.setVisibility(View.GONE);
            if(callAudioPipLabel!=null){
                String clock=callLiveTimer==null?"":callLiveTimer.getText().toString();
                String title=contact==null?"Call":contact.optString("display_name","Call");
                callAudioPipLabel.setText(clock.isEmpty()?title:title+"\n"+clock);
                callAudioPipLabel.setVisibility(callRemoteVideoVisible?View.GONE:View.VISIBLE);
            }
            callPipContainer.setLayoutParams(new LinearLayout.LayoutParams(-1,-1));
        }else{
            for(java.util.Map.Entry<View,Integer> entry:pipChildVisibility.entrySet())entry.getKey().setVisibility(entry.getValue());
            pipChildVisibility.clear();
            if(callAudioPipLabel!=null)callAudioPipLabel.setVisibility(View.GONE);
            callPipContainer.setVisibility(activeCallMediaMode==2&&activeControlCallId!=null?View.VISIBLE:View.GONE);
            callPipContainer.setLayoutParams(new LinearLayout.LayoutParams(-1,dp(260)));
            callPipButton.setVisibility((callRemoteVideoVisible||callMediaConnected)&&activeControlCallId!=null?View.VISIBLE:View.GONE);
            refreshCallActionButtons();
        }
    }
    @Override protected void onResume(){super.onResume();started=true;drainDeferredCallEvents();if(engine!=null&&engine.ready())pollTask.run();if(callController!=null&&activeCallMediaMode==2)callController.setCameraEnabled(callCameraEnabled);}
    @Override protected void onStop(){if(callController!=null&&!isInPictureInPictureMode())callController.setCameraEnabled(false);super.onStop();}
    @Override protected void onDestroy(){started=false;SereinCallForegroundService.stop(this);if(callTransportReconnectRunnable!=null){handler.removeCallbacks(callTransportReconnectRunnable);callTransportReconnectRunnable=null;}handler.removeCallbacks(pollTask);cancelAndroidCallDeadline(null);stopCallDurationTicker();stopIncomingCallRing("activity_destroyed");if(incomingCallDialog!=null&&incomingCallDialog.isShowing())incomingCallDialog.dismiss();deferredCallEvents.clear();if(callController!=null){callController.close();callController=null;}callTransportReady=false;if(gifDialog!=null&&gifDialog.isShowing())gifDialog.dismiss();gifExecutor.shutdownNow();for(android.graphics.Bitmap bitmap:gifPreviewCache.values())bitmap.recycle();gifPreviewCache.clear();super.onDestroy();}
    @Override protected void onPause(){started=false;handler.removeCallbacks(pollTask);super.onPause();}
}
