//! Browser MoQT session over ordered WebTransport streams and unreliable datagrams.
//! The browser adds HTTP/3 association headers; these exports never add them.
use crate::quic::{moqt, moqt_datagram::ObjectDatagram};
use crate::{
    call_control::SignedCallControl,
    call_packet, call_room_packet,
    call_track::{CallMediaKind, CallTrack, RoomCallTrack},
    quic,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use serde_json::{json, Value};
use std::{collections::HashMap, slice};
use zeroize::{Zeroize, Zeroizing};

pub const AUTH_ACK: u64 = 0x3f00;
pub const CALL_CONTROL: u64 = 0x3f01;
pub const CALL_EVENT: u64 = 0x3f02;
pub const AUTH_MAGIC: &[u8; 5] = b"SRNQ\x01";
pub const SETUP_STREAM: u64 = 0x2f00;
const MAX_TRACKS: usize = 32;
const MAX_STREAM: usize = 1024 * 1024;
const MAX_DATAGRAM: usize = 992; // Leave space for any HTTP Datagram context ID.
const SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Matches the relay's per-session MoQT request-ID budget; reconnect for a fresh session.
const MAX_REQUEST_IDS: u64 = 1024;
type Result<T> = std::result::Result<T, ()>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum TrackId {
    Direct(CallTrack),
    Room(RoomCallTrack),
}

impl TrackId {
    fn call_id(self) -> [u8; 16] {
        match self {
            Self::Direct(track) => track.call_id,
            Self::Room(track) => track.call_id,
        }
    }
}

struct Track {
    identity: TrackId,
    alias: u64,
    publish: bool,
}

pub struct WebCall {
    device: [u8; 16],
    session: moqt::Draft22Session,
    decoder: moqt::ControlStreamDecoder,
    prefix: Vec<u8>,
    prefix_checked: bool,
    input_bytes: usize,
    output_bytes: usize,
    authenticated: bool,
    next_request: u64,
    pending: HashMap<u64, Track>,
    published: HashMap<u64, (TrackId, u64)>,
    subscribed: HashMap<u64, TrackId>,
}

fn uuid(value: &str) -> Result<[u8; 16]> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') {
        return Err(());
    }
    let mut output = [0; 16];
    let mut hex = bytes
        .iter()
        .enumerate()
        .filter(|(i, _)| ![8, 13, 18, 23].contains(i))
        .map(|(_, b)| (*b as char).to_digit(16).map(|v| v as u8));
    for byte in &mut output {
        *byte = (hex.next().flatten().ok_or(())? << 4) | hex.next().flatten().ok_or(())?;
    }
    if output == [0; 16] {
        return Err(());
    }
    Ok(output)
}
fn integer(value: &Value, field: &str) -> Result<u64> {
    value[field]
        .as_u64()
        .filter(|n| *n > 0 && *n <= SAFE_INTEGER)
        .ok_or(())
}
fn route_direct(
    payload: &[u8],
    group: u64,
    id: u64,
    expected: CallTrack,
    recipient: Option<[u8; 16]>,
) -> Result<()> {
    let (track, fragment) = call_packet::decode_media_object(payload).map_err(|_| ())?;
    let fragment = call_packet::parse_fragment(fragment).map_err(|_| ())?;
    if track.call_id != expected.call_id
        || track.sender_device_id != expected.sender_device_id
        || track.media_kind != expected.media_kind as u8
        || track.membership_epoch != expected.membership_epoch
        || group != expected.membership_epoch
        || fragment.object_id() != Some(id)
        || recipient.is_some_and(|r| fragment.frame_header.get(41..57) != Some(r.as_slice()))
    {
        return Err(());
    }
    Ok(())
}
fn route_room(payload: &[u8], group: u64, id: u64, expected: RoomCallTrack) -> Result<()> {
    let (track, fragment) = call_room_packet::decode_room_media_object(payload).map_err(|_| ())?;
    let fragment = call_room_packet::parse_room_fragment(fragment).map_err(|_| ())?;
    if track.call_id != expected.call_id
        || track.sender_device_id != expected.sender_device_id
        || track.media_kind != expected.media_kind as u8
        || track.codec_profile != expected.codec_profile
        || track.membership_epoch != expected.membership_epoch
        || group != expected.membership_epoch
        || fragment.object_id() != Some(id)
    {
        return Err(());
    }
    Ok(())
}
fn route(
    payload: &[u8],
    group: u64,
    id: u64,
    expected: TrackId,
    recipient: Option<[u8; 16]>,
) -> Result<()> {
    match expected {
        TrackId::Direct(track) => route_direct(payload, group, id, track, recipient),
        TrackId::Room(track) => route_room(payload, group, id, track),
    }
}

impl WebCall {
    fn new(device: [u8; 16]) -> Result<Self> {
        if device == [0; 16] {
            return Err(());
        }
        Ok(Self {
            device,
            session: moqt::Draft22Session::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN)
                .map_err(|_| ())?,
            decoder: moqt::ControlStreamDecoder::new(),
            prefix: Vec::new(),
            prefix_checked: false,
            input_bytes: 0,
            output_bytes: 0,
            authenticated: false,
            next_request: 1,
            pending: HashMap::new(),
            published: HashMap::new(),
            subscribed: HashMap::new(),
        })
    }
    fn setup(&mut self, ticket: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.output_bytes != 0 || ticket.len() != 43 {
            return Err(());
        }
        let token = Zeroizing::new(B64.decode(ticket).map_err(|_| ())?);
        if token.len() != 32 {
            return Err(());
        }
        let mut setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .map_err(|_| ())?,
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, ticket.to_vec())
                .map_err(|_| ())?,
        ])
        .map_err(|_| ())?;
        let wire = self.session.send_setup(&setup).map(Zeroizing::new);
        if let moqt::SetupValue::Bytes(bytes) = &mut setup.options[1].value {
            bytes.zeroize();
        }
        let wire = wire.map_err(|_| ())?;
        let mut prefix = [0; 8];
        let n = quic::encode_varint(SETUP_STREAM, &mut prefix).map_err(|_| ())?;
        let mut output = Zeroizing::new(prefix[..n].to_vec());
        output.extend_from_slice(&wire);
        self.output_bytes = output.len();
        Ok(output)
    }
    fn receive_control(&mut self, mut chunk: &[u8]) -> Result<Vec<Value>> {
        if chunk.len() > 8192 || self.input_bytes + chunk.len() > MAX_STREAM {
            return Err(());
        }
        self.input_bytes += chunk.len();
        if !self.prefix_checked {
            let mut consumed = false;
            for (index, byte) in chunk.iter().enumerate() {
                self.prefix.push(*byte);
                match quic::decode_varint(&self.prefix) {
                    Ok((SETUP_STREAM, _)) => {
                        chunk = &chunk[index + 1..];
                        consumed = true;
                        self.prefix_checked = true;
                        break;
                    }
                    Err(quic::VarIntError::Truncated { .. }) => {}
                    _ => return Err(()),
                }
            }
            if !consumed {
                return Ok(Vec::new());
            }
            self.prefix.clear();
        }
        self.decoder.push(chunk).map_err(|_| ())?;
        let mut events = Vec::new();
        while let Some(message) = self.decoder.pop().map_err(|_| ())? {
            match self.session.receive(message).map_err(|_| ())? {
                None | Some(moqt::SessionEvent::PeerSetup(_)) => {}
                Some(moqt::SessionEvent::Control(message)) if !self.authenticated => {
                    if message.message_type != AUTH_ACK
                        || self.session.phase() != moqt::SessionPhase::Established
                        || message.body.strip_prefix(AUTH_MAGIC.as_slice())
                            != Some(self.device.as_slice())
                    {
                        return Err(());
                    }
                    self.authenticated = true;
                }
                Some(moqt::SessionEvent::Control(message))
                    if matches!(message.message_type, CALL_EVENT | CALL_CONTROL) =>
                {
                    events.push(json!({"kind":"control","message_type":message.message_type,"body_b64":B64.encode(message.body)}));
                }
                // Live Serein signed controls arrive inside a routed hub event, not as raw transport controls.
                _ => return Err(()),
            }
            if events.len() > 64 {
                return Err(());
            }
        }
        Ok(events)
    }
    fn control(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        if !self.authenticated
            || bytes.len() > 45 * 1024
            || self.output_bytes.saturating_add(bytes.len()) > MAX_STREAM
        {
            return Err(());
        }
        let control = SignedCallControl::decode(bytes).map_err(|_| ())?;
        if control.sender_device_id() != &self.device {
            return Err(());
        }
        let wire = moqt::encode_control_message(CALL_CONTROL, bytes).map_err(|_| ())?;
        if self.output_bytes + wire.len() > MAX_STREAM {
            return Err(());
        }
        self.output_bytes += wire.len();
        Ok(wire)
    }
    fn request(&mut self, config: &Value) -> Result<Value> {
        if !self.authenticated
            || self.pending.len() >= MAX_TRACKS
            || self.next_request > MAX_REQUEST_IDS
        {
            return Err(());
        }
        let request_id = self.next_request;
        let publish = match config["operation"].as_str() {
            Some("publish") => true,
            Some("subscribe") => false,
            _ => return Err(()),
        };
        let device = uuid(config["track_device_id"].as_str().ok_or(())?)?;
        if (device == self.device) != publish {
            return Err(());
        }
        let kind = match config["media_kind"].as_str() {
            Some("audio") => CallMediaKind::Audio,
            Some("video") => CallMediaKind::Video,
            _ => return Err(()),
        };
        let call_id = uuid(config["call_id"].as_str().ok_or(())?)?;
        let epoch = integer(config, "membership_epoch")?;
        let is_room = match config.get("namespace").and_then(Value::as_str) {
            Some("rooms") => true,
            Some("calls") | None => false,
            Some(_) => return Err(()),
        };
        let (identity, name) = if is_room {
            let profile = u16::try_from(integer(config, "codec_profile")?).map_err(|_| ())?;
            let track =
                RoomCallTrack::new(call_id, epoch, device, kind, profile).map_err(|_| ())?;
            (
                TrackId::Room(track),
                track.to_full_track_name().map_err(|_| ())?,
            )
        } else {
            let track = CallTrack::new(call_id, epoch, device, kind).map_err(|_| ())?;
            (
                TrackId::Direct(track),
                track.to_full_track_name().map_err(|_| ())?,
            )
        };
        let alias = if publish {
            integer(config, "track_alias")?
        } else {
            if !config["track_alias"].is_null() {
                return Err(());
            }
            0
        };
        if (publish && (self.published.len() >= MAX_TRACKS || self.published.contains_key(&alias)))
            || (!publish
                && (self.subscribed.len() >= MAX_TRACKS
                    || self.subscribed.values().any(|t| *t == identity)))
            || self.pending.values().any(|p| {
                p.publish == publish
                    && if publish {
                        p.alias == alias
                    } else {
                        p.identity == identity
                    }
            })
        {
            return Err(());
        }
        let encoded = if publish {
            moqt::PublishMessage {
                request_id,
                track: name,
                track_alias: alias,
                parameters: vec![],
                properties: vec![],
            }
            .encode()
        } else {
            moqt::SubscribeMessage {
                request_id,
                track: name,
                parameters: vec![],
            }
            .encode()
        };
        let wire = encoded.map_err(|_| ())?;
        self.next_request += 1;
        self.pending.insert(
            request_id,
            Track {
                identity,
                alias,
                publish,
            },
        );
        Ok(json!({"request_stream_id":request_id,"wire_b64":B64.encode(wire)}))
    }
    fn response(&mut self, id: u64, bytes: &[u8]) -> Result<Value> {
        if !self.authenticated || bytes.len() > 8192 {
            return Err(());
        }
        // A bounded response to a track cleared at call teardown may arrive late.
        let Some(track) = self.pending.remove(&id) else {
            return Ok(Value::Null);
        };
        let kind = if track.publish {
            moqt::RequestKind::Publish
        } else {
            moqt::RequestKind::Subscribe
        };
        Ok(
            match moqt::RequestResponse::decode_for(kind, bytes).map_err(|_| ())? {
                moqt::RequestResponse::Error(e) => {
                    json!({"kind":"request_error","stream_id":id,"error_code":e.error_code,"retry_interval":e.retry_interval,"reason":e.reason})
                }
                moqt::RequestResponse::PublishOk(_) => {
                    if self.published.len() >= MAX_TRACKS
                        || self.published.contains_key(&track.alias)
                    {
                        return Err(());
                    }
                    self.published.insert(track.alias, (track.identity, 0));
                    json!({"kind":"publish_ok","stream_id":id,"track_alias":track.alias})
                }
                moqt::RequestResponse::SubscribeOk(ok) => {
                    if ok.track_alias == 0
                        || ok.track_alias > SAFE_INTEGER
                        || self.subscribed.len() >= MAX_TRACKS
                        || self.subscribed.contains_key(&ok.track_alias)
                    {
                        return Err(());
                    }
                    self.subscribed.insert(ok.track_alias, track.identity);
                    json!({"kind":"subscribe_ok","stream_id":id,"track_alias":ok.track_alias})
                }
            },
        )
    }
    fn object(&mut self, alias: u64, group: u64, id: u64, payload: &[u8]) -> Result<Vec<u8>> {
        if !self.authenticated || id > SAFE_INTEGER {
            return Err(());
        }
        let (track, previous) = self.published.get_mut(&alias).ok_or(())?;
        if id <= *previous {
            return Err(());
        }
        route(payload, group, id, *track, None)?;
        let wire = ObjectDatagram {
            track_alias: alias,
            group_id: group,
            object_id: Some(id),
            priority: None,
            properties: None,
            end_of_group: false,
            status: None,
            payload: payload.to_vec(),
        }
        .encode()
        .map_err(|_| ())?;
        if wire.len() > MAX_DATAGRAM {
            return Err(());
        }
        *previous = id;
        Ok(wire)
    }
    fn receive_object(&self, wire: &[u8]) -> Option<Value> {
        if !self.authenticated || wire.len() > MAX_DATAGRAM {
            return None;
        }
        let object = ObjectDatagram::decode(wire).ok()?;
        // Relay subscription counters start at zero, independent of publisher counters.
        let id = object.object_id.filter(|n| *n <= SAFE_INTEGER)?;
        let track = *self.subscribed.get(&object.track_alias)?;
        if object.status.is_some() || object.end_of_group || object.properties.is_some() {
            return None;
        }
        route(
            &object.payload,
            object.group_id,
            id,
            track,
            Some(self.device),
        )
        .ok()?;
        // The shared encrypted media reassembler and authenticated frame replay window
        // remain authoritative; unverified objects never commit the frame replay window.
        Some(match track {
            TrackId::Direct(_) => {
                json!({"kind":"object","namespace":"calls","track_alias":object.track_alias,"group_id":object.group_id,"object_id":id,"payload_b64":B64.encode(object.payload)})
            }
            TrackId::Room(room) => {
                json!({"kind":"object","namespace":"rooms","media_kind":room.media_kind as u8,"codec_profile":room.codec_profile,"track_alias":object.track_alias,"group_id":object.group_id,"object_id":id,"payload_b64":B64.encode(object.payload)})
            }
        })
    }
    fn clear(&mut self, call: [u8; 16]) {
        self.pending
            .retain(|_, track| track.identity.call_id() != call);
        self.published
            .retain(|_, (track, _)| track.call_id() != call);
        self.subscribed.retain(|_, track| track.call_id() != call);
    }
}

/// # Safety
/// `device` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_web_call_new(device: *const [u8; 16]) -> *mut WebCall {
    let Some(device) = (unsafe { device.as_ref() }) else {
        return std::ptr::null_mut();
    };
    WebCall::new(*device)
        .map(|session| Box::into_raw(Box::new(session)))
        .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `handle` must be a live, exclusively borrowed session. Input/output buffers
/// must be valid and must not alias each other or the session. A negative result
/// is terminal for this session, except -2: a refused outbound media object
/// (for example, a late frame after its track was cleared) leaves it usable.
/// Output length is returned without a terminator.
#[no_mangle]
pub unsafe extern "C" fn serein_web_call_step(
    handle: *mut WebCall,
    op: u32,
    a: u64,
    b: u64,
    c: u64,
    input: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    let Some(session) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    if input.is_null() || out.is_null() || len == 0 || len > 45 * 1024 {
        return -1;
    }
    let input = unsafe { slice::from_raw_parts(input, len) };
    if op == 6 {
        let Ok(wire) = session.object(a, b, c, input) else {
            return -2;
        };
        if wire.len() > capacity {
            return -2;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(wire.as_ptr(), out, wire.len());
        }
        return wire.len() as i32;
    }
    let result: Result<Zeroizing<Vec<u8>>> = (|| {
        Ok(match op {
            1 => session.setup(input)?,
            2 => {
                let events = session.receive_control(input)?;
                let authenticated = session.authenticated;
                Zeroizing::new(
                    serde_json::to_vec(&json!({"events": events, "authenticated": authenticated}))
                        .map_err(|_| ())?,
                )
            }
            3 => Zeroizing::new(session.control(input)?),
            4 if len <= 1024 => {
                let request: Value = serde_json::from_slice(input).map_err(|_| ())?;
                let reply = session.request(&request)?;
                Zeroizing::new(serde_json::to_vec(&reply).map_err(|_| ())?)
            }
            5 => {
                let reply = session.response(a, input)?;
                Zeroizing::new(serde_json::to_vec(&reply).map_err(|_| ())?)
            }
            7 => {
                let reply = session.receive_object(input);
                Zeroizing::new(serde_json::to_vec(&reply).map_err(|_| ())?)
            }
            8 => {
                session.clear(input.try_into().map_err(|_| ())?);
                Zeroizing::new(Vec::new())
            }
            _ => return Err(()),
        })
    })();
    let Ok(result) = result else {
        return -1;
    };
    if result.len() > capacity {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len());
    }
    result.len() as i32
}

/// # Safety
/// `handle` must be null or a live session with no other active users.
#[no_mangle]
pub unsafe extern "C" fn serein_web_call_free(handle: *mut WebCall) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_setup_and_ack_binds_the_exact_device() {
        fn receive(device: [u8; 16]) -> bool {
            let mut client = WebCall::new(device).unwrap();
            assert!(client.setup(B64.encode([1; 32]).as_bytes()).is_ok());
            let mut prefix = [0; 8];
            let size = quic::encode_varint(SETUP_STREAM, &mut prefix).unwrap();
            for byte in &prefix[..size] {
                client.receive_control(slice::from_ref(byte)).unwrap();
            }
            let setup = moqt::SetupMessage::new(vec![]).unwrap().encode().unwrap();
            client.receive_control(&setup).unwrap();
            assert!(!client.authenticated);
            let mut ack = AUTH_MAGIC.to_vec();
            ack.extend_from_slice(&[7; 16]);
            let result =
                client.receive_control(&moqt::encode_control_message(AUTH_ACK, &ack).unwrap());
            result.is_ok() && client.authenticated
        }
        assert!(receive([7; 16]));
        assert!(!receive([8; 16]));
    }

    fn authenticated(device: [u8; 16]) -> WebCall {
        let mut client = WebCall::new(device).unwrap();
        client.setup(B64.encode([1; 32]).as_bytes()).unwrap();
        let mut wire = [0; 8];
        let size = quic::encode_varint(SETUP_STREAM, &mut wire).unwrap();
        client.receive_control(&wire[..size]).unwrap();
        client
            .receive_control(&moqt::SetupMessage::new(vec![]).unwrap().encode().unwrap())
            .unwrap();
        let mut ack = AUTH_MAGIC.to_vec();
        ack.extend_from_slice(&device);
        client
            .receive_control(&moqt::encode_control_message(AUTH_ACK, &ack).unwrap())
            .unwrap();
        assert!(client.authenticated);
        client
    }

    #[test]
    fn track_requests_bind_ownership_and_refuse_unauthenticated_or_duplicate_use() {
        let own = "07070707-0707-4707-8707-070707070707";
        let peer = "08080808-0808-4808-8808-080808080808";
        let call = "09090909-0909-4909-8909-090909090909";
        let request = |op: &str, device: &str, alias: Option<u64>| {
            let mut value = json!({"operation":op,"call_id":call,"membership_epoch":1,"track_device_id":device,"media_kind":"audio"});
            if let Some(alias) = alias {
                value["track_alias"] = json!(alias);
            }
            value
        };
        // UUID version/variant bits mean the textual identifier is not [7; 16].
        let own_bytes = uuid(own).unwrap();
        let mut fresh = WebCall::new(own_bytes).unwrap();
        assert!(
            fresh.request(&request("publish", own, Some(1))).is_err(),
            "no request before device admission"
        );
        let mut client = authenticated(own_bytes);
        assert!(
            client.request(&request("publish", peer, Some(1))).is_err(),
            "cannot publish another device's track"
        );
        assert!(
            client.request(&request("subscribe", own, None)).is_err(),
            "cannot subscribe to its own track"
        );
        assert!(
            client
                .request(&request("subscribe", peer, Some(3)))
                .is_err(),
            "subscriber never picks an alias"
        );
        assert!(client.request(&request("publish", own, Some(1))).is_ok());
        assert!(
            client.request(&request("publish", own, Some(1))).is_err(),
            "duplicate pending alias"
        );
        assert!(client.request(&request("subscribe", peer, None)).is_ok());
        assert!(
            client.request(&request("subscribe", peer, None)).is_err(),
            "duplicate pending subscription"
        );
        assert_eq!(
            client.response(99, &[0]).unwrap(),
            Value::Null,
            "unknown stream is a late, ignored response"
        );
        assert!(
            client.object(1, 1, 1, &[0; 120]).is_err(),
            "no media before PUBLISH_OK"
        );
        client.clear(uuid(call).unwrap());
        assert!(client.pending.is_empty());
    }

    #[test]
    fn room_track_requests_enforce_namespace_profile_and_clear() {
        let own = "07070707-0707-4707-8707-070707070707";
        let peer = "08080808-0808-4808-8808-080808080808";
        let call = "09090909-0909-4909-8909-090909090909";
        let own_bytes = uuid(own).unwrap();
        let mut client = authenticated(own_bytes);
        let bad_profile = json!({
            "operation": "publish", "namespace": "rooms", "call_id": call,
            "membership_epoch": 3, "track_device_id": own, "media_kind": "audio",
            "codec_profile": 9, "track_alias": 10
        });
        assert!(client.request(&bad_profile).is_err());
        let bad_ns = json!({
            "operation": "publish", "namespace": "other", "call_id": call,
            "membership_epoch": 3, "track_device_id": own, "media_kind": "audio",
            "codec_profile": 2, "track_alias": 10
        });
        assert!(client.request(&bad_ns).is_err());
        let pub_req = json!({
            "operation": "publish", "namespace": "rooms", "call_id": call,
            "membership_epoch": 3, "track_device_id": own, "media_kind": "audio",
            "codec_profile": 2, "track_alias": 10
        });
        let sub_req = json!({
            "operation": "subscribe", "namespace": "rooms", "call_id": call,
            "membership_epoch": 3, "track_device_id": peer, "media_kind": "audio",
            "codec_profile": 2
        });
        assert!(client.request(&pub_req).is_ok());
        assert!(
            client.request(&pub_req).is_err(),
            "duplicate room publish alias"
        );
        assert!(client.request(&sub_req).is_ok());
        assert!(
            client.request(&sub_req).is_err(),
            "duplicate room subscription"
        );
        client.clear(uuid(call).unwrap());
        assert!(client.pending.is_empty());
        assert!(client.published.is_empty());
        assert!(client.subscribed.is_empty());
    }
}
