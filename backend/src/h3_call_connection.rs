//! Experimental single-session HTTP/3 + WebTransport call connection driver.
//!
//! The opt-in h3 UDP socket feeds authenticated QUIC frames and sends the output.
//! This driver intentionally supports one explicitly negotiated draft-02 session,
//! not later draft profiles. Transport admission is not endpoint media readiness.
use crate::{
    quic_server::{QuicServerCommand, QuicServerEvent},
    webtransport_session::{BridgeAction, BridgeError, WebTransportCallBridge},
};
use serein_core::quic::{decode_varint, Frame, VarIntError};
use serein_quic_transport::{
    h3_connect::{headers_frame, ConnectError, ConnectRequest},
    h3_control::{H3ControlConnection, H3ControlError},
    quic_transport::{StreamReassembler, StreamReassemblyError},
};
use std::{collections::HashMap, net::SocketAddr};

const DRAFT02: u64 = 0x2b60_3742;
const H3_DATAGRAM: u64 = 0x33;
const ENABLE_CONNECT: u64 = 0x08;
const MAX_UNI_STREAMS: usize = 16;
const MAX_UNI_BYTES: u64 = 1024 * 1024;
// QUIC permits streams to arrive in either order. Buffer only a bounded single
// prospective CONNECT until the peer's control stream supplies SETTINGS.
const MAX_EARLY_CONNECT_FRAMES: usize = 64;
const MAX_EARLY_CONNECT_BYTES: usize = 16 * 1024;
const MAX_CONNECT_OFFSET: u64 = 32 * 1024;
const MAX_CAPSULE_BYTES: usize = 4 + 1024; // error code + UTF-8 close reason
const MAX_SESSION_DATA_BYTES: usize = MAX_CAPSULE_BYTES + 16; // capsule varint headers
const CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;
const DRAIN_WEBTRANSPORT_SESSION: u64 = 0x78ae;

#[derive(Debug)]
pub enum H3CallError {
    WrongState,
    InvalidFrame,
    TooManyStreams,
    TooLarge,
    Settings,
    Control(H3ControlError),
    Connect(ConnectError),
    Bridge(BridgeError),
    Reassembly(StreamReassemblyError),
}
#[derive(Debug)]
pub enum H3CallOutput {
    Send(Frame),
    Event(QuicServerEvent),
}
struct PeerUni {
    reassembly: StreamReassembler,
    kind: Option<u64>,
    prefix: Vec<u8>,
    offset: u64,
}

/// Exactly one client-initiated CONNECT per connection, with no WT flow-control
/// extension. Construct only for an already authenticated QUIC h3 transport.
pub struct H3CallConnection {
    id: Vec<u8>,
    peer: SocketAddr,
    authority: String,
    origin: String,
    path: String,
    control: H3ControlConnection,
    streams: HashMap<u64, PeerUni>,
    request: Option<ConnectRequest>,
    connect_reassembly: StreamReassembler,
    connect_id: Option<u64>,
    early_connect: Vec<(u64, u64, bool, Vec<u8>)>,
    early_connect_bytes: usize,
    bridge: Option<WebTransportCallBridge>,
    peer_datagrams: bool,
    data_frames: Vec<u8>,
    capsules: Vec<u8>,
    started: bool,
    failed: bool,
}
impl H3CallConnection {
    /// `peer_datagrams` must come from authenticated QUIC transport parameters.
    /// Origin must be an operator allowlisted, exact HTTPS origin. The H3 owner
    /// must independently bind its certificate to Serein's existing identity pin.
    pub fn new(
        id: Vec<u8>,
        peer: SocketAddr,
        authority: String,
        path: String,
        origin: String,
        peer_datagrams: bool,
    ) -> Result<Self, H3CallError> {
        if id.is_empty()
            || id.len() > 20
            || !peer_datagrams
            || authority.is_empty()
            || !path.starts_with('/')
            || !origin.starts_with("https://")
        {
            return Err(H3CallError::Settings);
        }
        Ok(Self {
            id,
            peer,
            authority,
            path,
            origin,
            control: H3ControlConnection::new(false),
            streams: HashMap::new(),
            request: None,
            connect_reassembly: StreamReassembler::new(),
            connect_id: None,
            early_connect: Vec::new(),
            early_connect_bytes: 0,
            bridge: None,
            peer_datagrams,
            data_frames: Vec::new(),
            capsules: Vec::new(),
            started: false,
            failed: false,
        })
    }
    /// Send the three mandatory HTTP/3 critical streams for this profile.
    pub fn start(&mut self) -> Result<Vec<Frame>, H3CallError> {
        if self.started || self.failed {
            return Err(H3CallError::WrongState);
        }
        let frames = self
            .control
            .start_with_settings(&[(ENABLE_CONNECT, 1), (H3_DATAGRAM, 1), (DRAFT02, 1)])
            .map_err(H3CallError::Control)?;
        self.started = true;
        Ok(frames.into())
    }
    fn peer_settings_valid(&self) -> bool {
        let Some(settings) = self.control.settings() else {
            return false;
        };
        self.peer_datagrams
            && settings.iter().any(|&(k, v)| k == H3_DATAGRAM && v == 1)
            && settings
                .iter()
                .all(|&(k, v)| !matches!(k, ENABLE_CONNECT | H3_DATAGRAM | DRAFT02) || v <= 1)
    }
    pub fn receive(&mut self, frame: Frame) -> Result<Vec<H3CallOutput>, H3CallError> {
        if !self.started || self.failed {
            return Err(H3CallError::WrongState);
        }
        let result = self.receive_inner(frame);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn receive_inner(&mut self, frame: Frame) -> Result<Vec<H3CallOutput>, H3CallError> {
        match frame {
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } if stream_id & 3 == 2 => self.receive_uni(stream_id, offset, fin, &data),
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } if stream_id & 3 == 0 => self.receive_bidi(stream_id, offset, fin, &data),
            Frame::ResetStream { stream_id, .. } if Some(stream_id) == self.connect_id => {
                // QUIC has already checked the reset's final size. A reset of
                // the CONNECT stream ends this session just like FIN or CLOSE.
                Ok(self.close().map(H3CallOutput::Event).into_iter().collect())
            }
            Frame::ResetStream {
                stream_id,
                application_error_code,
                final_size,
            } => {
                // A reset on a non-CONNECT stream (for example an aborted uni
                // media stream or peer-cancelled request) must not tear down the
                // whole WebTransport call session.
                tracing::debug!(
                    stream_id,
                    application_error_code,
                    final_size,
                    "WebTransport ignored ResetStream on non-CONNECT stream"
                );
                Ok(Vec::new())
            }
            Frame::StopSending {
                stream_id,
                application_error_code,
            } => {
                tracing::debug!(
                    stream_id,
                    application_error_code,
                    "WebTransport received StopSending"
                );
                Ok(Vec::new())
            }
            Frame::Padding
            | Frame::Ping
            | Frame::NewConnectionId { .. }
            | Frame::RetireConnectionId(_)
            | Frame::DataBlocked(_) => {
                // Normal RFC 9000 connection-level frames forwarded by QuicEndpoint.
                Ok(Vec::new())
            }
            Frame::Datagram(data) => {
                // Datagrams never create session state or cross device admission.
                // Drop instead of queuing or turning loss/reordering into a control failure.
                let Some(bridge) = self.bridge.as_ref() else {
                    return Ok(Vec::new());
                };
                Ok(bridge
                    .receive_datagram(&data)
                    .ok()
                    .map(H3CallOutput::Event)
                    .into_iter()
                    .collect())
            }
            other => {
                tracing::warn!(
                    frame = frame_kind_name(&other),
                    "WebTransport H3 rejected unexpected frame"
                );
                Err(H3CallError::InvalidFrame)
            }
        }
    }
    fn receive_uni(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<H3CallOutput>, H3CallError> {
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|n| n > MAX_UNI_BYTES)
        {
            return Err(H3CallError::TooLarge);
        }
        if !self.streams.contains_key(&id) && self.streams.len() >= MAX_UNI_STREAMS {
            return Err(H3CallError::TooManyStreams);
        }
        let stream = self.streams.entry(id).or_insert_with(|| PeerUni {
            reassembly: StreamReassembler::new(),
            kind: None,
            prefix: Vec::new(),
            offset: 0,
        });
        let mut bytes = stream
            .reassembly
            .insert(offset, data, fin)
            .map_err(H3CallError::Reassembly)?;
        if stream.kind.is_none() {
            stream.prefix.extend_from_slice(&bytes);
            match decode_varint(&stream.prefix) {
                Ok((kind, _)) => {
                    stream.kind = Some(kind);
                    bytes = std::mem::take(&mut stream.prefix);
                }
                Err(VarIntError::Truncated { .. }) if !stream.reassembly.is_finished() => {
                    return Ok(Vec::new())
                }
                Err(error) => {
                    tracing::warn!(?error, stream_id = id, "WebTransport uni stream type varint invalid");
                    return Err(H3CallError::InvalidFrame);
                }
            }
        }
        let kind = stream.kind.ok_or(H3CallError::InvalidFrame)?;
        let start = stream.offset;
        stream.offset = stream
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or(H3CallError::TooLarge)?;
        let ended = stream.reassembly.is_finished();
        if kind == 0x54 {
            let bridge = self.bridge.as_mut().ok_or(H3CallError::WrongState)?;
            return Ok(bridge
                .receive_peer_stream(id, start, ended, &bytes)
                .map_err(H3CallError::Bridge)?
                .map(H3CallOutput::Event)
                .into_iter()
                .collect());
        }
        self.control
            .receive(id, start, ended, &bytes)
            .map_err(H3CallError::Control)?;
        if self.control.settings().is_some() {
            if !self.peer_settings_valid() {
                return Err(H3CallError::Settings);
            }
            let pending = std::mem::take(&mut self.early_connect);
            self.early_connect_bytes = 0;
            let mut output = Vec::new();
            for (stream, offset, fin, data) in pending {
                output.extend(self.receive_bidi(stream, offset, fin, &data)?);
            }
            return Ok(output);
        }
        Ok(Vec::new())
    }
    fn receive_bidi(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<H3CallOutput>, H3CallError> {
        if self.bridge.is_some() {
            if Some(id) == self.connect_id {
                if offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > MAX_CONNECT_OFFSET)
                {
                    return Err(H3CallError::TooLarge);
                }
                // Duplicate request bytes are normal QUIC retransmissions.
                let added = self
                    .connect_reassembly
                    .insert(offset, data, fin)
                    .map_err(H3CallError::Reassembly)?;
                let close_capsule = self.receive_session_data(&added)?;
                if close_capsule || self.connect_reassembly.is_finished() {
                    if !close_capsule && (!self.data_frames.is_empty() || !self.capsules.is_empty())
                    {
                        tracing::warn!(
                            stream_id = id,
                            data_frames_len = self.data_frames.len(),
                            capsules_len = self.capsules.len(),
                            "WebTransport CONNECT FIN with incomplete frame/capsule bytes"
                        );
                        return Err(H3CallError::InvalidFrame);
                    }
                    self.failed = true;
                    return Ok(self
                        .bridge
                        .as_mut()
                        .and_then(WebTransportCallBridge::close)
                        .map(H3CallOutput::Event)
                        .into_iter()
                        .collect());
                }
                return Ok(Vec::new());
            }
            let bridge = self.bridge.as_mut().ok_or(H3CallError::WrongState)?;
            return Ok(bridge
                .receive_peer_stream(id, offset, fin, data)
                .map_err(H3CallError::Bridge)?
                .map(H3CallOutput::Event)
                .into_iter()
                .collect());
        }
        if self.control.settings().is_none() {
            if self
                .early_connect
                .first()
                .is_some_and(|entry| entry.0 != id)
                || self.early_connect.len() >= MAX_EARLY_CONNECT_FRAMES
                || offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > MAX_EARLY_CONNECT_BYTES as u64)
                || self
                    .early_connect_bytes
                    .checked_add(data.len())
                    .is_none_or(|n| n > MAX_EARLY_CONNECT_BYTES)
            {
                return Err(H3CallError::TooLarge);
            }
            self.early_connect_bytes += data.len();
            self.early_connect.push((id, offset, fin, data.to_vec()));
            return Ok(Vec::new());
        }
        if !self.peer_settings_valid() {
            return Err(H3CallError::Settings);
        }
        if self.request.is_none() {
            self.connect_id = Some(id);
            self.request = Some(
                ConnectRequest::new(id, &self.authority, &self.path, &self.origin)
                    .map_err(H3CallError::Connect)?,
            );
        }
        if Some(id) != self.connect_id {
            return Err(H3CallError::WrongState);
        }
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > 16 * 1024)
        {
            return Err(H3CallError::TooLarge);
        }
        let old_offset = self.connect_reassembly.delivered_offset();
        let contiguous = self
            .connect_reassembly
            .insert(offset, data, fin)
            .map_err(H3CallError::Reassembly)?;
        let Some(fields) = (match self
            .request
            .as_mut()
            .ok_or(H3CallError::WrongState)?
            .receive(
                id,
                old_offset,
                self.connect_reassembly.is_finished(),
                &contiguous,
            ) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    stream_id = id,
                    old_offset,
                    fin,
                    contig_len = contiguous.len(),
                    first_bytes = ?contiguous.iter().take(16).copied().collect::<Vec<_>>(),
                    "WebTransport CONNECT decode failed"
                );
                return Err(H3CallError::Connect(error));
            }
        }) else {
            return Ok(Vec::new());
        };
        tracing::info!(
            stream_id = id,
            header_names = ?fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            draft02 = ?fields.iter().find(|f| f.name == "sec-webtransport-http3-draft02").map(|f| f.value.as_str()),
            wt_protocols = ?fields.iter().find(|f| f.name == "wt-available-protocols").map(|f| f.value.as_str()),
            "WebTransport CONNECT headers decoded"
        );
        let markers = fields
            .iter()
            .filter(|field| field.name == "sec-webtransport-http3-draft02")
            .collect::<Vec<_>>();
        if markers.len() != 1 || markers[0].value != "1" {
            tracing::warn!(count = markers.len(), "WebTransport rejected: missing/invalid sec-webtransport-http3-draft02");
            return Err(H3CallError::Settings);
        }
        // ALPN h3 does not select a MOQT version. Inspect the entire bounded
        // structured list and select only a protocol actually offered by the peer.
        let offers = fields
            .iter()
            .filter(|field| field.name == "wt-available-protocols")
            .collect::<Vec<_>>();
        if offers.len() != 1
            || !serein_core::quic::webtransport_h3::offers_protocol(&offers[0].value, "moqt-22")
                .unwrap_or(false)
        {
            tracing::warn!(count = offers.len(), offered = ?offers.first().map(|f| f.value.as_str()), "WebTransport rejected: missing moqt-22 in wt-available-protocols");
            return Err(H3CallError::Settings);
        }
        let mut bridge = WebTransportCallBridge::new(self.id.clone(), self.peer, id, 15)
            .map_err(H3CallError::Bridge)?;
        let response = headers_frame(&[
            (":status", "200"),
            ("sec-webtransport-http3-draft", "draft02"),
            ("wt-protocol", "\"moqt-22\""),
        ])
        .map_err(H3CallError::Connect)?;
        let setup = serein_core::quic::moqt::SetupMessage::new(vec![
            serein_core::quic::moqt::SetupOption::integer(
                serein_core::quic::moqt::SETUP_OPTION_MAX_REQUEST_UPDATES,
                8,
            )
            .map_err(|_| H3CallError::InvalidFrame)?,
        ])
        .map_err(|_| H3CallError::InvalidFrame)?;
        let setup_frame = bridge.setup(&setup).map_err(H3CallError::Bridge)?;
        let trailing = self
            .request
            .as_mut()
            .map(ConnectRequest::take_trailing)
            .unwrap_or_default();
        self.bridge = Some(bridge);
        if !trailing.is_empty() {
            tracing::info!(len = trailing.len(), first_bytes = ?trailing.iter().take(16).copied().collect::<Vec<_>>(), "WebTransport CONNECT trailing frame bytes received");
            if self.receive_session_data(&trailing)? {
                self.failed = true;
                return Ok(self
                    .bridge
                    .as_mut()
                    .and_then(WebTransportCallBridge::close)
                    .map(H3CallOutput::Event)
                    .into_iter()
                    .collect());
            }
        }
        Ok(vec![
            H3CallOutput::Send(Frame::Stream {
                stream_id: id,
                offset: 0,
                fin: false,
                data: response,
            }),
            H3CallOutput::Send(setup_frame),
        ])
    }
    fn receive_session_data(&mut self, data: &[u8]) -> Result<bool, H3CallError> {
        fn take_value(bytes: &[u8]) -> Result<Option<(u64, usize)>, H3CallError> {
            match decode_varint(bytes) {
                Ok(value) => Ok(Some(value)),
                Err(VarIntError::Truncated { .. }) => Ok(None),
                Err(_) => Err(H3CallError::InvalidFrame),
            }
        }
        if self.data_frames.len().saturating_add(data.len()) > MAX_CONNECT_OFFSET as usize {
            return Err(H3CallError::TooLarge);
        }
        self.data_frames.extend_from_slice(data);
        loop {
            let Some((kind, a)) = take_value(&self.data_frames)? else {
                break;
            };
            let Some((size, b)) = take_value(&self.data_frames[a..])? else {
                break;
            };
            if size > MAX_SESSION_DATA_BYTES as u64 {
                return Err(H3CallError::TooLarge);
            }
            if kind == 1 || matches!(kind, 3 | 4 | 5 | 7 | 0xd | 0x41) {
                tracing::warn!(frame_kind = kind, size, "WebTransport CONNECT stream received forbidden H3 frame type");
                return Err(H3CallError::InvalidFrame);
            }
            let end = a + b + size as usize;
            if self.data_frames.len() < end {
                break;
            }
            if kind == 0 {
                if self.capsules.len().saturating_add(size as usize) > MAX_CAPSULE_BYTES * 2 + 16 {
                    return Err(H3CallError::TooLarge);
                }
                self.capsules
                    .extend_from_slice(&self.data_frames[a + b..end]);
                loop {
                    let Some((capsule, c)) = take_value(&self.capsules)? else {
                        break;
                    };
                    let Some((len, d)) = take_value(&self.capsules[c..])? else {
                        break;
                    };
                    if len > MAX_CAPSULE_BYTES as u64 {
                        return Err(H3CallError::TooLarge);
                    }
                    let finish = c + d + len as usize;
                    if self.capsules.len() < finish {
                        break;
                    }
                    if capsule == CLOSE_WEBTRANSPORT_SESSION {
                        let body = &self.capsules[c + d..finish];
                        if body.len() < 4 || std::str::from_utf8(&body[4..]).is_err() {
                            tracing::warn!(capsule_len = len, "WebTransport CLOSE capsule malformed");
                            return Err(H3CallError::InvalidFrame);
                        }
                        return Ok(true);
                    }
                    // Drain is advisory. This owner never opens another session or
                    // initiates request streams, so existing media/control may continue.
                    if capsule == DRAIN_WEBTRANSPORT_SESSION && len != 0 {
                        tracing::warn!(capsule_len = len, "WebTransport DRAIN capsule had non-zero length");
                        return Err(H3CallError::InvalidFrame);
                    }
                    self.capsules.drain(..finish);
                }
            }
            self.data_frames.drain(..end);
        }
        Ok(false)
    }

    pub fn request_complete(&self, id: u64) -> bool {
        self.bridge
            .as_ref()
            .is_some_and(|bridge| bridge.request_complete(id))
    }

    pub fn is_closed(&self) -> bool {
        self.failed
    }

    pub fn command(
        &mut self,
        command: QuicServerCommand,
    ) -> Result<Vec<H3CallOutput>, H3CallError> {
        if self.failed {
            return Err(H3CallError::WrongState);
        }
        let bridge = self.bridge.as_mut().ok_or(H3CallError::WrongState)?;
        let action = bridge.apply_command(command).map_err(H3CallError::Bridge)?;
        Ok(match action {
            BridgeAction::Stream(frame) => vec![H3CallOutput::Send(frame)],
            BridgeAction::Datagram(data) => vec![H3CallOutput::Send(Frame::Datagram(data))],
            BridgeAction::Closed(event) => {
                self.failed = true;
                event.map(H3CallOutput::Event).into_iter().collect()
            }
            BridgeAction::None => Vec::new(),
        })
    }
    /// Emit a close event on any connection teardown, even after parser failure.
    pub fn close(&mut self) -> Option<QuicServerEvent> {
        self.failed = true;
        self.bridge.as_mut().and_then(WebTransportCallBridge::close)
    }
}

pub(crate) fn frame_kind_name(frame: &Frame) -> &'static str {
    match frame {
        Frame::Padding => "Padding",
        Frame::Ping => "Ping",
        Frame::Ack { .. } => "Ack",
        Frame::ResetStream { .. } => "ResetStream",
        Frame::StopSending { .. } => "StopSending",
        Frame::Crypto { .. } => "Crypto",
        Frame::NewToken(_) => "NewToken",
        Frame::Stream { .. } => "Stream",
        Frame::MaxData(_) => "MaxData",
        Frame::MaxStreamData { .. } => "MaxStreamData",
        Frame::MaxStreams { .. } => "MaxStreams",
        Frame::DataBlocked(_) => "DataBlocked",
        Frame::StreamDataBlocked { .. } => "StreamDataBlocked",
        Frame::StreamsBlocked { .. } => "StreamsBlocked",
        Frame::NewConnectionId { .. } => "NewConnectionId",
        Frame::RetireConnectionId(_) => "RetireConnectionId",
        Frame::PathChallenge(_) => "PathChallenge",
        Frame::PathResponse(_) => "PathResponse",
        Frame::ConnectionClose { .. } => "ConnectionClose",
        Frame::HandshakeDone => "HandshakeDone",
        Frame::Datagram(_) => "Datagram",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serein_core::quic::{moqt, moqt_datagram, webtransport_datagram, EndpointRole};
    use serein_quic_transport::{
        h3_control::H3ControlConnection, webtransport_moq::WebTransportMoq,
    };
    use uuid::Uuid;

    fn new_server() -> H3CallConnection {
        H3CallConnection::new(
            vec![9; 8],
            "127.0.0.1:4444".parse().unwrap(),
            "relay.example:443".into(),
            "/call".into(),
            "https://chat.example".into(),
            true,
        )
        .unwrap()
    }
    fn settings(server: &mut H3CallConnection) {
        let mut client = H3ControlConnection::new(true);
        for frame in client
            .start_with_settings(&[(DRAFT02, 1), (H3_DATAGRAM, 1)])
            .unwrap()
        {
            server.receive(frame).unwrap();
        }
    }
    fn connect() -> Frame {
        let data = headers_frame(&[
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "relay.example:443"),
            (":path", "/call"),
            ("origin", "https://chat.example"),
            ("sec-webtransport-http3-draft02", "1"),
            ("wt-available-protocols", "\"moqt-22\""),
        ])
        .unwrap();
        Frame::Stream {
            stream_id: 0,
            offset: 0,
            fin: false,
            data,
        }
    }
    fn object() -> moqt_datagram::ObjectDatagram {
        moqt_datagram::ObjectDatagram {
            track_alias: 1,
            group_id: 2,
            object_id: None,
            priority: None,
            properties: None,
            end_of_group: false,
            status: None,
            payload: vec![1, 2, 3],
        }
    }
    #[test]
    fn settings_connect_moqt_authentication_and_datagram_reach_existing_dispatch_interface() {
        let mut server = new_server();
        server.start().unwrap();
        settings(&mut server);
        let request = connect();
        let results = server.receive(request.clone()).unwrap();
        assert_eq!(results.len(), 2);
        assert!(
            server.receive(request).unwrap().is_empty(),
            "retransmitted CONNECT headers are idempotent"
        );
        let mut client = WebTransportMoq::new(EndpointRole::Client, 0, true).unwrap();
        client.bind_local_control(14).unwrap();
        let server_setup = match &results[1] {
            H3CallOutput::Send(f) => f.clone(),
            _ => panic!(),
        };
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = server_setup
        else {
            panic!()
        };
        assert!(!client
            .receive_peer(stream_id, offset, fin, &data)
            .unwrap()
            .is_empty());
        let setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .unwrap(),
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, vec![b'A'; 43])
                .unwrap(),
        ])
        .unwrap();
        let frame = client.send_setup(&setup).unwrap();
        // Split the two-byte WT stream type across independent QUIC frames.
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = frame
        else {
            panic!()
        };
        assert!(server
            .receive(Frame::Stream {
                stream_id,
                offset,
                fin: false,
                data: data[..1].to_vec()
            })
            .unwrap()
            .is_empty());
        let events = server
            .receive(Frame::Stream {
                stream_id,
                offset: offset + 1,
                fin,
                data: data[1..].to_vec(),
            })
            .unwrap();
        let [H3CallOutput::Event(event)] = events.as_slice() else {
            panic!()
        };
        assert!(event.ticket_only);
        assert!(event.authenticated_device_id.is_none());
        let user = Uuid::new_v4();
        let device = Uuid::new_v4();
        let output = server
            .command(QuicServerCommand::Authenticate {
                connection_id: vec![9; 8],
                user_id: user,
                device_id: device,
            })
            .unwrap();
        assert!(matches!(
            &output[..],
            [H3CallOutput::Send(Frame::Stream { .. })]
        ));
        let datagram = webtransport_datagram::encode(0, &object().encode().unwrap()).unwrap();
        let output = server.receive(Frame::Datagram(datagram)).unwrap();
        let [H3CallOutput::Event(event)] = output.as_slice() else {
            panic!()
        };
        assert_eq!(event.authenticated_user_id, Some(user));
        assert_eq!(event.object_datagrams, vec![object()]);
        let output = server
            .receive(Frame::ResetStream {
                stream_id: 0,
                application_error_code: 0,
                final_size: 0,
            })
            .unwrap();
        let [H3CallOutput::Event(closed)] = output.as_slice() else {
            panic!()
        };
        assert_eq!(closed.authenticated_device_id, Some(device));
        assert!(closed.connection_closed);
        assert!(
            server.close().is_none(),
            "close notification is emitted only once"
        );
    }
    #[test]
    fn ignores_benign_quic_transport_frames_and_non_connect_reset() {
        let mut server = new_server();
        server.start().unwrap();
        assert!(server.receive(settings()).unwrap().is_empty());
        assert_eq!(server.receive(connect()).unwrap().len(), 2);
        // Normal RFC 9000 connection-level frames and non-CONNECT resets/StopSending
        // must not tear down an established WebTransport call session.
        assert!(server
            .receive(Frame::NewConnectionId {
                sequence: 1,
                retire_prior_to: 0,
                connection_id: vec![1, 2, 3, 4],
                stateless_reset_token: [7; 16],
            })
            .unwrap()
            .is_empty());
        assert!(server.receive(Frame::RetireConnectionId(0)).unwrap().is_empty());
        assert!(server.receive(Frame::DataBlocked(1024)).unwrap().is_empty());
        assert!(server
            .receive(Frame::StopSending {
                stream_id: 2,
                application_error_code: 0,
            })
            .unwrap()
            .is_empty());
        assert!(server
            .receive(Frame::ResetStream {
                stream_id: 2,
                application_error_code: 0,
                final_size: 0,
            })
            .unwrap()
            .is_empty());
        assert!(!server.is_closed());
        // Resetting the CONNECT stream itself still closes the session.
        server
            .receive(Frame::ResetStream {
                stream_id: 0,
                application_error_code: 0,
                final_size: 0,
            })
            .unwrap();
        assert!(server.is_closed());
    }
    #[test]
    fn reordered_connect_waits_for_valid_settings_and_is_bounded() {
        let mut server = new_server();
        server.start().unwrap();
        let Frame::Stream {
            stream_id, data, ..
        } = connect()
        else {
            panic!()
        };
        let split = data.len() / 2;
        assert!(server
            .receive(Frame::Stream {
                stream_id,
                offset: split as u64,
                fin: false,
                data: data[split..].to_vec()
            })
            .unwrap()
            .is_empty());
        assert!(server
            .receive(Frame::Stream {
                stream_id,
                offset: 0,
                fin: false,
                data: data[..split].to_vec()
            })
            .unwrap()
            .is_empty());
        assert!(server.bridge.is_none());
        let mut client = H3ControlConnection::new(true);
        let frames = client
            .start_with_settings(&[(DRAFT02, 1), (H3_DATAGRAM, 1)])
            .unwrap();
        let output = server.receive(frames[0].clone()).unwrap();
        assert_eq!(output.len(), 2);
        assert!(server.bridge.is_some());
        let mut excessive = new_server();
        excessive.start().unwrap();
        for _ in 0..MAX_EARLY_CONNECT_FRAMES {
            assert!(excessive
                .receive(Frame::Stream {
                    stream_id: 0,
                    offset: 0,
                    fin: false,
                    data: Vec::new()
                })
                .unwrap()
                .is_empty());
        }
        assert!(matches!(
            excessive.receive(connect()),
            Err(H3CallError::TooLarge)
        ));
        let mut bad = new_server();
        bad.start().unwrap();
        bad.receive(connect()).unwrap();
        let mut peer = H3ControlConnection::new(true);
        let frames = peer.start_with_settings(&[(DRAFT02, 1)]).unwrap();
        assert!(matches!(
            bad.receive(frames[0].clone()),
            Err(H3CallError::Settings)
        ));
        assert!(bad.bridge.is_none());
    }
    #[test]
    fn refuses_missing_or_downgraded_moqt_protocol_offer() {
        for offer in [None, Some("\"moqt-18\""), Some("moqt-22")] {
            let mut server = new_server();
            server.start().unwrap();
            settings(&mut server);
            let mut fields = vec![
                (":method", "CONNECT"),
                (":protocol", "webtransport"),
                (":scheme", "https"),
                (":authority", "relay.example:443"),
                (":path", "/call"),
                ("origin", "https://chat.example"),
                ("sec-webtransport-http3-draft02", "1"),
            ];
            if let Some(value) = offer {
                fields.push(("wt-available-protocols", value));
            }
            let frame = Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: headers_frame(&fields).unwrap(),
            };
            assert!(matches!(server.receive(frame), Err(H3CallError::Settings)));
        }
    }
    #[test]
    fn rejects_missing_settings_and_wrong_origin_and_drops_unauthenticated_media() {
        let mut no_settings = new_server();
        no_settings.start().unwrap();
        assert!(no_settings.receive(connect()).unwrap().is_empty());
        assert!(no_settings.bridge.is_none());
        let mut wrong = new_server();
        wrong.start().unwrap();
        settings(&mut wrong);
        let mut fields = vec![
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "relay.example:443"),
            (":path", "/call"),
            ("origin", "https://evil.example"),
        ];
        fields.push(("sec-webtransport-http3-draft02", "1"));
        let data = headers_frame(&fields).unwrap();
        assert!(matches!(
            wrong.receive(Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data
            }),
            Err(H3CallError::Connect(_))
        ));
        let mut unauth = new_server();
        unauth.start().unwrap();
        settings(&mut unauth);
        unauth.receive(connect()).unwrap();
        let data = webtransport_datagram::encode(0, &object().encode().unwrap()).unwrap();
        assert!(unauth.receive(Frame::Datagram(data)).unwrap().is_empty());
        assert!(!unauth.is_closed());
    }

    #[test]
    fn drain_does_not_close_but_a_complete_close_capsule_does() {
        use serein_core::quic::encode_varint;

        fn capsule(kind: u64, body: &[u8]) -> Vec<u8> {
            let mut payload = Vec::new();
            let mut scratch = [0; 8];
            for value in [kind, body.len() as u64] {
                let width = encode_varint(value, &mut scratch).unwrap();
                payload.extend_from_slice(&scratch[..width]);
            }
            payload.extend_from_slice(body);
            let mut frame = vec![0]; // H3 DATA
            let width = encode_varint(payload.len() as u64, &mut scratch).unwrap();
            frame.extend_from_slice(&scratch[..width]);
            frame.extend_from_slice(&payload);
            frame
        }
        let mut server = new_server();
        server.start().unwrap();
        settings(&mut server);
        let request = connect();
        let Frame::Stream {
            data: ref headers, ..
        } = request
        else {
            panic!()
        };
        let offset = headers.len() as u64;
        server.receive(request).unwrap();
        let drain = capsule(DRAIN_WEBTRANSPORT_SESSION, &[]);
        let close = capsule(CLOSE_WEBTRANSPORT_SESSION, &[0; 4]);
        let close_offset = offset + drain.len() as u64;
        assert!(server
            .receive(Frame::Stream {
                stream_id: 0,
                offset,
                fin: false,
                data: drain
            })
            .unwrap()
            .is_empty());
        assert!(!server.is_closed());
        assert!(server
            .receive(Frame::Stream {
                stream_id: 0,
                offset: close_offset + 1,
                fin: false,
                data: close[1..].to_vec()
            })
            .unwrap()
            .is_empty());
        assert!(!server.is_closed());
        assert!(server
            .receive(Frame::Stream {
                stream_id: 0,
                offset: close_offset,
                fin: false,
                data: close[..1].to_vec()
            })
            .unwrap()
            .is_empty());
        assert!(server.is_closed());
    }
    #[tokio::test]
    async fn encrypted_h3_connect_and_moqt_setup_cross_real_local_udp() {
        use base64::Engine as _;
        use rustls::{
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
            RootCertStore,
        };
        use serein_quic_transport::quic_endpoint::QuicHandshakeEndpoint;
        use std::{sync::Arc, time::Duration};
        let cert = CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(include_str!("../tests/fixtures/quic-test-cert.der.b64").trim())
                .unwrap(),
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(include_str!("../tests/fixtures/quic-test-key.der.b64").trim())
                .unwrap(),
        ));
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let mut cc = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cc.alpn_protocols = vec![b"h3".to_vec()];
        let mut sc = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        sc.alpn_protocols = vec![b"h3".to_vec()];
        let dcid = vec![3; 8];
        let cid = vec![1; 8];
        let sid = vec![2; 8];
        let mut client = QuicHandshakeEndpoint::client_h3(
            Arc::new(cc),
            ServerName::try_from("localhost".to_owned()).unwrap(),
            dcid.clone(),
            cid.clone(),
        )
        .unwrap();
        let mut server = QuicHandshakeEndpoint::server_h3(Arc::new(sc), dcid, cid, sid).unwrap();
        let cs = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cs.connect(ss.local_addr().unwrap()).await.unwrap();
        ss.connect(cs.local_addr().unwrap()).await.unwrap();
        async fn read_pending(
            socket: &tokio::net::UdpSocket,
            endpoint: &mut QuicHandshakeEndpoint,
            other: &tokio::net::UdpSocket,
        ) {
            let mut buffer = [0; 65536];
            loop {
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(5), socket.recv(&mut buffer)).await
                else {
                    break;
                };
                let result = endpoint.receive_datagram(&buffer[..n]).unwrap();
                for packet in result.outbound {
                    other.send(&packet).await.unwrap();
                }
            }
        }
        for packet in client.start().unwrap() {
            cs.send(&packet).await.unwrap();
        }
        for _ in 0..30 {
            read_pending(&ss, &mut server, &ss).await;
            read_pending(&cs, &mut client, &cs).await;
            if client.is_ready() && server.is_ready() {
                break;
            }
        }
        assert!(client.is_ready() && server.is_ready());
        async fn wire(
            src: &tokio::net::UdpSocket,
            dst: &tokio::net::UdpSocket,
            from: &mut QuicHandshakeEndpoint,
            to: &mut QuicHandshakeEndpoint,
            frame: Frame,
        ) -> Vec<Frame> {
            let mut collected = Vec::new();
            for packet in from.send_application_frames(&[frame]).unwrap() {
                src.send(&packet).await.unwrap();
                let mut buffer = [0; 65536];
                loop {
                    let n = tokio::time::timeout(Duration::from_secs(1), dst.recv(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                    let frames = to
                        .receive_datagram(&buffer[..n])
                        .unwrap()
                        .application_frames;
                    if !frames.is_empty() {
                        collected.extend(frames);
                        break;
                    }
                }
            }
            collected
        }
        let mut driver = new_server();
        let server_frames = driver.start().unwrap();
        let mut client_control = H3ControlConnection::new(true);
        for frame in server_frames {
            for f in wire(&ss, &cs, &mut server, &mut client, frame).await {
                if let Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                } = f
                {
                    client_control
                        .receive(stream_id, offset, fin, &data)
                        .unwrap();
                }
            }
        }
        assert!(client_control.settings().is_some());
        for frame in client_control
            .start_with_settings(&[(DRAFT02, 1), (H3_DATAGRAM, 1)])
            .unwrap()
        {
            for f in wire(&cs, &ss, &mut client, &mut server, frame).await {
                driver.receive(f).unwrap();
            }
        }
        let mut replies = Vec::new();
        for f in wire(&cs, &ss, &mut client, &mut server, connect()).await {
            replies.extend(driver.receive(f).unwrap());
        }
        let mut carrier = WebTransportMoq::new(EndpointRole::Client, 0, true).unwrap();
        carrier.bind_local_control(14).unwrap();
        for response in replies {
            if let H3CallOutput::Send(frame) = response {
                for f in wire(&ss, &cs, &mut server, &mut client, frame).await {
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = f
                    {
                        if stream_id == 15 {
                            carrier.receive_peer(stream_id, offset, fin, &data).unwrap();
                        }
                    }
                }
            }
        }
        let setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .unwrap(),
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, vec![b'A'; 43])
                .unwrap(),
        ])
        .unwrap();
        let mut got_setup = false;
        for f in wire(
            &cs,
            &ss,
            &mut client,
            &mut server,
            carrier.send_setup(&setup).unwrap(),
        )
        .await
        {
            for output in driver.receive(f).unwrap() {
                if let H3CallOutput::Event(event) = output {
                    got_setup = event.ticket_only && event.moqt_established;
                }
            }
        }
        assert!(got_setup);
        // Simulate the trusted dispatcher decision only; this test does not
        // connect to PostgreSQL or prove one-use ticket validation.
        let user = Uuid::new_v4();
        let device = Uuid::new_v4();
        for output in driver
            .command(QuicServerCommand::Authenticate {
                connection_id: vec![9; 8],
                user_id: user,
                device_id: device,
            })
            .unwrap()
        {
            if let H3CallOutput::Send(frame) = output {
                for frame in wire(&ss, &cs, &mut server, &mut client, frame).await {
                    if let Frame::Stream {
                        stream_id,
                        offset,
                        fin,
                        data,
                    } = frame
                    {
                        assert!(!carrier
                            .receive_peer(stream_id, offset, fin, &data)
                            .unwrap()
                            .is_empty());
                    }
                }
            }
        }
        let data = webtransport_datagram::encode(0, &object().encode().unwrap()).unwrap();
        let mut delivered = false;
        for frame in wire(&cs, &ss, &mut client, &mut server, Frame::Datagram(data)).await {
            for output in driver.receive(frame).unwrap() {
                if let H3CallOutput::Event(event) = output {
                    delivered = event.authenticated_device_id == Some(device)
                        && event.object_datagrams == vec![object()];
                }
            }
        }
        assert!(delivered);
    }
}
