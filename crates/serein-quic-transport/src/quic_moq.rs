//! Partial MOQT draft-22 native-QUIC session adapter.
//! It handles SETUP/control streams, bounded first-message SUBSCRIBE/PUBLISH
//! streams, and one bounded response per request stream. Authenticated call
//! track authorization and object relay remain incomplete application stages.
use crate::quic_transport::{StreamReassembler, StreamReassemblyError};
use serein_core::quic::{self, moqt, Frame};
use std::collections::{HashMap, HashSet};

/// Draft-22 stream type that begins each endpoint's unidirectional SETUP stream.
pub const MOQT_SETUP_STREAM_TYPE: u64 = 0x2f00;
pub const CLIENT_CONTROL_STREAM_ID: u64 = 2;
pub const SERVER_CONTROL_STREAM_ID: u64 = 3;
pub const MAX_MOQT_REQUEST_STREAMS_PER_SESSION: usize = 16;
/// A finished request stream is retired but stays in `local_request_ids` so a duplicate request ID
/// is still refused. A long call outlives any small fixed budget of those, so the ID budget is a
/// multiple of them; the live-request budget above is the real concurrency limit.
pub const MAX_MOQT_REQUEST_IDS_PER_SESSION: usize = MAX_MOQT_REQUEST_STREAMS_PER_SESSION * 64;
/// How many finished request streams keep a tombstone so a late QUIC retransmission of their
/// response is still recognised as a duplicate instead of an unexpected stream.
pub const MAX_RETIRED_REQUEST_STREAMS: usize = 64;
pub const MAX_MOQT_REQUEST_STREAM_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub enum MoqtAdapterError {
    Protocol(moqt::MoqtError),
    Stream(StreamReassemblyError),
    WrongControlStream,
    WrongStreamType,
    ControlStreamClosed,
    StreamEnded,
    RequestStreamLimit,
    InvalidRequestStream,
    DuplicateRequestId,
    DuplicateResponse,
    UnexpectedResponse,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MoqtRequest {
    Subscribe(moqt::SubscribeMessage),
    Publish(moqt::PublishMessage),
}

impl MoqtRequest {
    pub fn request_id(&self) -> u64 {
        match self {
            Self::Subscribe(message) => message.request_id,
            Self::Publish(message) => message.request_id,
        }
    }

    pub fn kind(&self) -> moqt::RequestKind {
        match self {
            Self::Subscribe(_) => moqt::RequestKind::Subscribe,
            Self::Publish(_) => moqt::RequestKind::Publish,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MoqtAdapterEvent {
    Session(moqt::SessionEvent),
    Request {
        stream_id: u64,
        request: MoqtRequest,
    },
    RequestResponse {
        stream_id: u64,
        response: moqt::RequestResponse,
    },
}

struct IncomingRequestStream {
    reassembler: StreamReassembler,
    decoder: moqt::ControlStreamDecoder,
    request: Option<MoqtRequest>,
    response_sent: bool,
    response_fin_sent: bool,
    /// Set once this side has answered and ended the stream. Like a retired outgoing stream it is
    /// kept (for idempotent reassembly of retransmissions) but stops counting against the live
    /// request-stream budget.
    retired: bool,
}

struct OutgoingRequestStream {
    reassembler: StreamReassembler,
    decoder: moqt::ControlStreamDecoder,
    request: MoqtRequest,
    response_seen: bool,
    /// Set once the response has been received and the stream has ended. A finished stream keeps
    /// its reassembler so a QUIC retransmission of already-delivered bytes stays idempotent, but it
    /// no longer counts against the live request-stream budget.
    retired: bool,
}

pub struct MoqtControlAdapter {
    role: moqt::EndpointRole,
    session: moqt::Draft22Session,
    decoder: moqt::ControlStreamDecoder,
    incoming: StreamReassembler,
    incoming_requests: HashMap<u64, IncomingRequestStream>,
    outgoing_requests: HashMap<u64, OutgoingRequestStream>,
    outgoing_request_offsets: HashMap<u64, u64>,
    retired_request_streams: std::collections::VecDeque<u64>,
    request_ids: HashSet<u64>,
    local_request_ids: HashSet<u64>,
    incoming_stream_type: Vec<u8>,
    incoming_stream_type_checked: bool,
    outgoing_offset: u64,
    ended: bool,
}

impl MoqtControlAdapter {
    pub fn new(role: moqt::EndpointRole, negotiated_alpn: &[u8]) -> Result<Self, MoqtAdapterError> {
        Ok(Self {
            role,
            session: moqt::Draft22Session::new(role, negotiated_alpn)
                .map_err(MoqtAdapterError::Protocol)?,
            decoder: moqt::ControlStreamDecoder::new(),
            incoming: StreamReassembler::new(),
            incoming_requests: HashMap::new(),
            outgoing_requests: HashMap::new(),
            outgoing_request_offsets: HashMap::new(),
            retired_request_streams: std::collections::VecDeque::new(),
            request_ids: HashSet::new(),
            local_request_ids: HashSet::new(),
            incoming_stream_type: Vec::new(),
            incoming_stream_type_checked: false,
            outgoing_offset: 0,
            ended: false,
        })
    }

    pub fn phase(&self) -> moqt::SessionPhase {
        self.session.phase()
    }

    pub fn local_control_stream_id(&self) -> u64 {
        match self.role {
            moqt::EndpointRole::Client => CLIENT_CONTROL_STREAM_ID,
            moqt::EndpointRole::Server => SERVER_CONTROL_STREAM_ID,
        }
    }

    pub fn peer_control_stream_id(&self) -> u64 {
        match self.role {
            moqt::EndpointRole::Client => SERVER_CONTROL_STREAM_ID,
            moqt::EndpointRole::Server => CLIENT_CONTROL_STREAM_ID,
        }
    }

    pub fn is_peer_control_stream(&self, stream_id: u64) -> bool {
        stream_id == self.peer_control_stream_id()
    }

    pub fn send_setup(&mut self, setup: &moqt::SetupMessage) -> Result<Frame, MoqtAdapterError> {
        let wire = self
            .session
            .send_setup(setup)
            .map_err(MoqtAdapterError::Protocol)?;
        self.encode_stream_frame(wire)
    }

    pub fn send_goaway(
        &mut self,
        message: &moqt::GoAwayMessage,
    ) -> Result<Frame, MoqtAdapterError> {
        let wire = self
            .session
            .send_goaway(message)
            .map_err(MoqtAdapterError::Protocol)?;
        self.encode_stream_frame(wire)
    }

    /// Send an established MOQT control message (including the private Serein
    /// call-control extension types once dispatched by the authenticated hub).
    pub fn send_control(
        &mut self,
        message_type: u64,
        body: &[u8],
    ) -> Result<Frame, MoqtAdapterError> {
        if !matches!(
            self.session.phase(),
            moqt::SessionPhase::Established | moqt::SessionPhase::Draining
        ) {
            return Err(MoqtAdapterError::Protocol(moqt::MoqtError::SetupRequired));
        }
        if message_type == moqt::SETUP_MESSAGE_TYPE || message_type == moqt::GOAWAY_MESSAGE_TYPE {
            return Err(MoqtAdapterError::Protocol(moqt::MoqtError::InvalidGoAway));
        }
        let wire =
            moqt::encode_control_message(message_type, body).map_err(MoqtAdapterError::Protocol)?;
        self.encode_stream_frame(wire)
    }

    /// Initiate one bounded draft-22 SUBSCRIBE/PUBLISH on a locally initiated
    /// QUIC bidirectional stream. This only constructs stream state; the caller
    /// still performs request authorization and handles the response event.
    pub fn send_request(
        &mut self,
        stream_id: u64,
        request: MoqtRequest,
        fin: bool,
    ) -> Result<Frame, MoqtAdapterError> {
        if self.session.phase() != moqt::SessionPhase::Established {
            return Err(MoqtAdapterError::Protocol(moqt::MoqtError::SetupRequired));
        }
        if !self.is_local_bidirectional_request_stream(stream_id)
            || self
                .outgoing_requests
                .values()
                .filter(|stream| !stream.retired)
                .count()
                >= MAX_MOQT_REQUEST_STREAMS_PER_SESSION
            || self.outgoing_requests.contains_key(&stream_id)
        {
            return Err(MoqtAdapterError::InvalidRequestStream);
        }
        if self.local_request_ids.len() >= MAX_MOQT_REQUEST_IDS_PER_SESSION {
            return Err(MoqtAdapterError::RequestStreamLimit);
        }
        if self.local_request_ids.contains(&request.request_id()) {
            return Err(MoqtAdapterError::DuplicateRequestId);
        }
        let wire = match &request {
            MoqtRequest::Subscribe(message) => message.encode(),
            MoqtRequest::Publish(message) => message.encode(),
        }
        .map_err(MoqtAdapterError::Protocol)?;
        if wire.len() > MAX_MOQT_REQUEST_STREAM_BYTES {
            return Err(MoqtAdapterError::RequestStreamLimit);
        }
        self.local_request_ids.insert(request.request_id());
        self.outgoing_requests.insert(
            stream_id,
            OutgoingRequestStream {
                reassembler: StreamReassembler::new(),
                decoder: moqt::ControlStreamDecoder::new(),
                request,
                response_seen: false,
                retired: false,
            },
        );
        self.outgoing_request_offsets
            .insert(stream_id, wire.len() as u64);
        Ok(Frame::Stream {
            stream_id,
            offset: 0,
            fin,
            data: wire,
        })
    }

    /// Send the one initial response for a previously received request. The
    /// response kind is checked against SUBSCRIBE vs PUBLISH and stream offsets
    /// are retained for exact continuation accounting.
    pub fn send_request_response(
        &mut self,
        stream_id: u64,
        response: moqt::RequestResponse,
        fin: bool,
    ) -> Result<Frame, MoqtAdapterError> {
        let request_stream = self
            .incoming_requests
            .get_mut(&stream_id)
            .ok_or(MoqtAdapterError::UnexpectedResponse)?;
        let request = request_stream
            .request
            .as_ref()
            .ok_or(MoqtAdapterError::UnexpectedResponse)?;
        if request_stream.response_sent || request_stream.response_fin_sent {
            return Err(MoqtAdapterError::DuplicateResponse);
        }
        let wire = response
            .encode_for(request.kind())
            .map_err(MoqtAdapterError::Protocol)?;
        let offset = *self.outgoing_request_offsets.get(&stream_id).unwrap_or(&0);
        let end = offset
            .checked_add(wire.len() as u64)
            .filter(|value| *value <= MAX_MOQT_REQUEST_STREAM_BYTES as u64)
            .ok_or(MoqtAdapterError::RequestStreamLimit)?;
        self.outgoing_request_offsets.insert(stream_id, end);
        request_stream.response_sent = true;
        request_stream.response_fin_sent = fin;
        // The answer ends the stream from this side; the request slot is free again, while the
        // stream itself stays known so a retransmission of its request bytes is still idempotent.
        request_stream.retired = fin;
        Ok(Frame::Stream {
            stream_id,
            offset,
            fin,
            data: wire,
        })
    }

    /// A peer-initiated request is complete only when all input through FIN is
    /// reassembled and our response direction has also ended. A FIN observed
    /// out of order alone is not sufficient to recycle QUIC stream credit.
    pub fn incoming_request_complete(&self, stream_id: u64) -> bool {
        self.incoming_requests
            .get(&stream_id)
            .is_some_and(|stream| stream.reassembler.is_finished() && stream.response_fin_sent)
    }

    /// Receive authenticated QUIC STREAM data on either the peer's control
    /// stream or a peer-initiated bidirectional request stream. Validates the
    /// control stream type prefix and reassembles bounded SUBSCRIBE/PUBLISH
    /// request bodies before emitting typed events.
    pub fn receive_stream(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, MoqtAdapterError> {
        if self.ended {
            return Err(MoqtAdapterError::StreamEnded);
        }
        if !self.is_peer_control_stream(stream_id) {
            if self.is_peer_bidirectional_request_stream(stream_id) {
                return self.receive_request_stream(stream_id, offset, fin, data);
            }
            if self.is_local_bidirectional_request_stream(stream_id) {
                return self.receive_request_response(stream_id, offset, fin, data);
            }
            return Err(MoqtAdapterError::WrongControlStream);
        }
        let contiguous = self
            .incoming
            .insert(offset, data, fin)
            .map_err(MoqtAdapterError::Stream)?;
        if !contiguous.is_empty() {
            if self.incoming_stream_type_checked {
                self.decoder
                    .push(&contiguous)
                    .map_err(MoqtAdapterError::Protocol)?;
            } else {
                self.incoming_stream_type.extend_from_slice(&contiguous);
                match quic::decode_varint(&self.incoming_stream_type) {
                    Ok((stream_type, consumed)) => {
                        if stream_type != MOQT_SETUP_STREAM_TYPE {
                            self.ended = true;
                            return Err(MoqtAdapterError::WrongStreamType);
                        }
                        self.incoming_stream_type_checked = true;
                        let payload = self.incoming_stream_type[consumed..].to_vec();
                        self.incoming_stream_type.clear();
                        if !payload.is_empty() {
                            self.decoder
                                .push(&payload)
                                .map_err(MoqtAdapterError::Protocol)?;
                        }
                    }
                    Err(quic::VarIntError::Truncated { .. })
                        if self.incoming_stream_type.len() < 8 => {}
                    Err(_) => {
                        self.ended = true;
                        return Err(MoqtAdapterError::WrongStreamType);
                    }
                }
            }
        }

        let mut events = Vec::new();
        while let Some(message) = self.decoder.pop().map_err(MoqtAdapterError::Protocol)? {
            if let Some(event) = self
                .session
                .receive(message)
                .map_err(MoqtAdapterError::Protocol)?
            {
                events.push(MoqtAdapterEvent::Session(event));
            }
        }

        // Draft-22 control streams remain open for the lifetime of the session.
        // A FIN may arrive before a gap closes; reject only once the reassembler
        // confirms the final size is complete.
        if self.incoming.is_finished() {
            self.ended = true;
            let _ = self.session.control_stream_ended();
            return Err(MoqtAdapterError::ControlStreamClosed);
        }
        Ok(events)
    }

    /// Accept one peer-initiated bidirectional request stream after MOQT SETUP.
    /// This stage supports only first-message SUBSCRIBE/PUBLISH decoding; later
    /// request lifecycle messages remain fail-closed until implemented.
    fn receive_request_stream(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, MoqtAdapterError> {
        if self.session.phase() != moqt::SessionPhase::Established {
            return Err(MoqtAdapterError::Protocol(moqt::MoqtError::SetupRequired));
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(MoqtAdapterError::InvalidRequestStream)?;
        if end > MAX_MOQT_REQUEST_STREAM_BYTES as u64 {
            return Err(MoqtAdapterError::RequestStreamLimit);
        }
        if !self.incoming_requests.contains_key(&stream_id) {
            // Only unanswered requests hold a slot: a peer that opens more than the live budget
            // is still refused, but its earlier, completed requests must not accumulate into a
            // refusal of new ones.
            let live = self
                .incoming_requests
                .values()
                .filter(|stream| !stream.retired)
                .count();
            if live >= MAX_MOQT_REQUEST_STREAMS_PER_SESSION {
                return Err(MoqtAdapterError::RequestStreamLimit);
            }
            self.incoming_requests.insert(
                stream_id,
                IncomingRequestStream {
                    reassembler: StreamReassembler::new(),
                    decoder: moqt::ControlStreamDecoder::new(),
                    request: None,
                    response_sent: false,
                    response_fin_sent: false,
                    retired: false,
                },
            );
        }
        let request_stream = self.incoming_requests.get_mut(&stream_id).unwrap();
        let contiguous = request_stream
            .reassembler
            .insert(offset, data, fin)
            .map_err(MoqtAdapterError::Stream)?;
        request_stream
            .decoder
            .push(&contiguous)
            .map_err(MoqtAdapterError::Protocol)?;
        let mut events = Vec::new();
        while let Some(message) = request_stream
            .decoder
            .pop()
            .map_err(MoqtAdapterError::Protocol)?
        {
            if request_stream.request.is_some() {
                return Err(MoqtAdapterError::InvalidRequestStream);
            }
            let request = match message.message_type {
                moqt::SUBSCRIBE_MESSAGE_TYPE => MoqtRequest::Subscribe(
                    moqt::SubscribeMessage::decode(&encode_message_from_parts(&message)?)
                        .map_err(MoqtAdapterError::Protocol)?,
                ),
                moqt::PUBLISH_MESSAGE_TYPE => MoqtRequest::Publish(
                    moqt::PublishMessage::decode(&encode_message_from_parts(&message)?)
                        .map_err(MoqtAdapterError::Protocol)?,
                ),
                _ => {
                    return Err(MoqtAdapterError::Protocol(
                        moqt::MoqtError::UnsupportedMessageType,
                    ))
                }
            };
            if self.request_ids.len() >= MAX_MOQT_REQUEST_IDS_PER_SESSION {
                return Err(MoqtAdapterError::RequestStreamLimit);
            }
            if !self.request_ids.insert(request.request_id()) {
                return Err(MoqtAdapterError::DuplicateRequestId);
            }
            request_stream.request = Some(request.clone());
            events.push(MoqtAdapterEvent::Request { stream_id, request });
        }
        if request_stream.request.is_some() && request_stream.decoder.buffered_bytes() != 0 {
            return Err(MoqtAdapterError::InvalidRequestStream);
        }
        if request_stream.reassembler.is_finished() {
            request_stream
                .decoder
                .finish()
                .map_err(MoqtAdapterError::Protocol)?;
            if request_stream.request.is_none() {
                return Err(MoqtAdapterError::InvalidRequestStream);
            }
        }
        Ok(events)
    }

    fn receive_request_response(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, MoqtAdapterError> {
        if self.session.phase() != moqt::SessionPhase::Established {
            return Err(MoqtAdapterError::Protocol(moqt::MoqtError::SetupRequired));
        }
        let request_stream = self
            .outgoing_requests
            .get_mut(&stream_id)
            .ok_or(MoqtAdapterError::UnexpectedResponse)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(MoqtAdapterError::InvalidRequestStream)?;
        if end > MAX_MOQT_REQUEST_STREAM_BYTES as u64 {
            return Err(MoqtAdapterError::RequestStreamLimit);
        }
        let contiguous = request_stream
            .reassembler
            .insert(offset, data, fin)
            .map_err(MoqtAdapterError::Stream)?;
        request_stream
            .decoder
            .push(&contiguous)
            .map_err(MoqtAdapterError::Protocol)?;
        let mut events = Vec::new();
        while let Some(message) = request_stream
            .decoder
            .pop()
            .map_err(MoqtAdapterError::Protocol)?
        {
            if request_stream.response_seen {
                return Err(MoqtAdapterError::DuplicateResponse);
            }
            let wire = encode_message_from_parts(&message)?;
            let response = moqt::RequestResponse::decode_for(request_stream.request.kind(), &wire)
                .map_err(MoqtAdapterError::Protocol)?;
            request_stream.response_seen = true;
            events.push(MoqtAdapterEvent::RequestResponse {
                stream_id,
                response,
            });
        }
        if request_stream.response_seen && request_stream.decoder.buffered_bytes() != 0 {
            return Err(MoqtAdapterError::InvalidRequestStream);
        }
        if request_stream.reassembler.is_finished() {
            request_stream
                .decoder
                .finish()
                .map_err(MoqtAdapterError::Protocol)?;
            if !request_stream.response_seen {
                return Err(MoqtAdapterError::InvalidRequestStream);
            }
        }
        // A request stream carries exactly one response and QUIC never reuses its identifier, so
        // a stream whose response has been received and ended is finished for good. Retiring it
        // keeps the per-session request-stream budget a budget of *live* requests: a call issues
        // one publish and one subscribe per media kind, and new ones must not be refused once the
        // first few of those have completed.
        let complete = request_stream.response_seen && request_stream.reassembler.is_finished();
        if complete {
            if let Some(stream) = self.outgoing_requests.get_mut(&stream_id) {
                stream.retired = true;
            }
            self.retired_request_streams.push_back(stream_id);
            while self.retired_request_streams.len() > MAX_RETIRED_REQUEST_STREAMS {
                if let Some(oldest) = self.retired_request_streams.pop_front() {
                    self.outgoing_requests.remove(&oldest);
                    self.outgoing_request_offsets.remove(&oldest);
                }
            }
        }
        Ok(events)
    }

    fn is_local_bidirectional_request_stream(&self, stream_id: u64) -> bool {
        let local_initiator_bit = match self.role {
            moqt::EndpointRole::Client => 0,
            moqt::EndpointRole::Server => 1,
        };
        stream_id & 0x03 == local_initiator_bit
    }

    fn is_peer_bidirectional_request_stream(&self, stream_id: u64) -> bool {
        // QUIC stream IDs: bit 0 is initiator, bit 1 is unidirectional.
        // Client-initiated bidi IDs are 0 mod 4, server-initiated are 1 mod 4.
        let peer_initiator_bit = match self.role {
            moqt::EndpointRole::Client => 1,
            moqt::EndpointRole::Server => 0,
        };
        stream_id & 0x03 == peer_initiator_bit
    }

    fn encode_stream_frame(&mut self, data: Vec<u8>) -> Result<Frame, MoqtAdapterError> {
        if self.ended {
            return Err(MoqtAdapterError::StreamEnded);
        }
        let mut wire = Vec::with_capacity(data.len() + 2);
        if self.outgoing_offset == 0 {
            let mut type_bytes = [0u8; 8];
            let type_len = quic::encode_varint(MOQT_SETUP_STREAM_TYPE, &mut type_bytes)
                .map_err(|_| MoqtAdapterError::Protocol(moqt::MoqtError::InvalidVarInt))?;
            wire.extend_from_slice(&type_bytes[..type_len]);
        }
        wire.extend_from_slice(&data);
        let end = self
            .outgoing_offset
            .checked_add(wire.len() as u64)
            .filter(|end| *end <= crate::quic_transport::MAX_QUIC_STREAM_BUFFER_BYTES as u64)
            .ok_or(MoqtAdapterError::Protocol(
                moqt::MoqtError::ControlBufferLimit,
            ))?;
        let frame = Frame::Stream {
            stream_id: self.local_control_stream_id(),
            offset: self.outgoing_offset,
            fin: false,
            data: wire,
        };
        self.outgoing_offset = end;
        Ok(frame)
    }
}

fn encode_message_from_parts(message: &moqt::ControlMessage) -> Result<Vec<u8>, MoqtAdapterError> {
    moqt::encode_control_message(message.message_type, &message.body)
        .map_err(MoqtAdapterError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use moqt::SetupOption;

    fn setup(role: moqt::EndpointRole) -> moqt::SetupMessage {
        let options = match role {
            moqt::EndpointRole::Client => vec![
                SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec()).unwrap(),
                SetupOption::bytes(moqt::SETUP_OPTION_IMPLEMENTATION, b"serein".to_vec()).unwrap(),
            ],
            moqt::EndpointRole::Server => {
                vec![SetupOption::integer(moqt::SETUP_OPTION_MAX_REQUEST_UPDATES, 8).unwrap()]
            }
        };
        moqt::SetupMessage::new(options).unwrap()
    }

    fn wire(frame: Frame) -> (u64, u64, bool, Vec<u8>) {
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = frame
        else {
            panic!("not STREAM")
        };
        (stream_id, offset, fin, data)
    }

    #[test]
    fn bilateral_setup_uses_draft22_unidirectional_streams_and_prefix() {
        let mut client =
            MoqtControlAdapter::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN).unwrap();
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        let c_setup = wire(
            client
                .send_setup(&setup(moqt::EndpointRole::Client))
                .unwrap(),
        );
        let s_setup = wire(
            server
                .send_setup(&setup(moqt::EndpointRole::Server))
                .unwrap(),
        );
        assert_eq!(c_setup.0, CLIENT_CONTROL_STREAM_ID);
        assert_eq!(s_setup.0, SERVER_CONTROL_STREAM_ID);
        assert_eq!(
            quic::decode_varint(&c_setup.3).unwrap().0,
            MOQT_SETUP_STREAM_TYPE
        );
        assert_eq!(
            quic::decode_varint(&s_setup.3).unwrap().0,
            MOQT_SETUP_STREAM_TYPE
        );

        let c_events = server
            .receive_stream(c_setup.0, c_setup.1, c_setup.2, &c_setup.3)
            .unwrap();
        let s_events = client
            .receive_stream(s_setup.0, s_setup.1, s_setup.2, &s_setup.3)
            .unwrap();
        assert!(matches!(
            c_events.as_slice(),
            [MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))]
        ));
        assert!(matches!(
            s_events.as_slice(),
            [MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))]
        ));
        assert_eq!(client.phase(), moqt::SessionPhase::Established);
        assert_eq!(server.phase(), moqt::SessionPhase::Established);

        let outbound = wire(client.send_control(0x40, b"signed call control").unwrap());
        assert_eq!(outbound.0, CLIENT_CONTROL_STREAM_ID);
        let split = outbound.3.len() / 2;
        assert!(server
            .receive_stream(
                outbound.0,
                outbound.1 + split as u64,
                false,
                &outbound.3[split..]
            )
            .unwrap()
            .is_empty());
        let events = server
            .receive_stream(outbound.0, outbound.1, false, &outbound.3[..split])
            .unwrap();
        assert!(
            matches!(events.as_slice(), [MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))] if message.message_type == 0x40 && message.body == b"signed call control")
        );
    }

    fn established_server_adapter() -> MoqtControlAdapter {
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        server
            .send_setup(&setup(moqt::EndpointRole::Server))
            .unwrap();
        let peer = wire(peer_setup_frame());
        server
            .receive_stream(peer.0, peer.1, peer.2, &peer.3)
            .unwrap();
        assert_eq!(server.phase(), moqt::SessionPhase::Established);
        server
    }

    #[test]
    fn request_stream_reassembles_and_emits_typed_subscribe_and_publish() {
        let mut server = established_server_adapter();
        let subscribe = moqt::SubscribeMessage {
            request_id: 11,
            track: moqt::FullTrackName::new(
                vec![b"serein".to_vec(), b"calls".to_vec()],
                b"audio".to_vec(),
            )
            .unwrap(),
            parameters: vec![],
        }
        .encode()
        .unwrap();
        let cut = subscribe.len() / 2;
        assert!(server
            .receive_stream(0, cut as u64, true, &subscribe[cut..])
            .unwrap()
            .is_empty());
        let events = server
            .receive_stream(0, 0, false, &subscribe[..cut])
            .unwrap();
        assert!(
            matches!(events.as_slice(), [MoqtAdapterEvent::Request { stream_id: 0, request: MoqtRequest::Subscribe(message) }] if message.request_id == 11 && message.track.name == b"audio")
        );

        let publish = moqt::PublishMessage {
            request_id: 12,
            track: moqt::FullTrackName::new(
                vec![b"serein".to_vec(), b"calls".to_vec()],
                b"video".to_vec(),
            )
            .unwrap(),
            track_alias: 99,
            parameters: vec![],
            properties: vec![],
        }
        .encode()
        .unwrap();
        let events = server.receive_stream(4, 0, true, &publish).unwrap();
        assert!(
            matches!(events.as_slice(), [MoqtAdapterEvent::Request { stream_id: 4, request: MoqtRequest::Publish(message) }] if message.request_id == 12 && message.track_alias == 99)
        );
    }

    #[test]
    fn completed_request_streams_do_not_exhaust_the_session_request_budget() {
        let mut client =
            MoqtControlAdapter::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN).unwrap();
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        let c_setup = wire(
            client
                .send_setup(&setup(moqt::EndpointRole::Client))
                .unwrap(),
        );
        let s_setup = wire(
            server
                .send_setup(&setup(moqt::EndpointRole::Server))
                .unwrap(),
        );
        server
            .receive_stream(c_setup.0, c_setup.1, c_setup.2, &c_setup.3)
            .unwrap();
        client
            .receive_stream(s_setup.0, s_setup.1, s_setup.2, &s_setup.3)
            .unwrap();

        // A long call issues one publish and one subscribe per media kind, and every group or
        // renegotiation adds more. Each completed request must give its stream slot back, or the
        // session starts refusing real work after the first sixteen of them.
        let rounds = MAX_MOQT_REQUEST_STREAMS_PER_SESSION * 3;
        for round in 0..rounds {
            let stream_id = (round as u64) * 4;
            let request = MoqtRequest::Subscribe(moqt::SubscribeMessage {
                request_id: round as u64,
                track: moqt::FullTrackName::new(vec![b"calls".to_vec()], b"audio".to_vec())
                    .unwrap(),
                parameters: vec![],
            });
            let outbound = wire(
                client
                    .send_request(stream_id, request, true)
                    .unwrap_or_else(|error| panic!("client refused request {round}: {error:?}")),
            );
            let received = server
                .receive_stream(outbound.0, outbound.1, outbound.2, &outbound.3)
                .unwrap_or_else(|error| panic!("server refused request {round}: {error:?}"));
            assert_eq!(
                received.len(),
                1,
                "server accepted request {round} without an event"
            );
            let reply = server
                .send_request_response(
                    stream_id,
                    moqt::RequestResponse::SubscribeOk(moqt::SubscribeOkMessage {
                        track_alias: 1,
                        parameters: vec![],
                        properties: vec![],
                    }),
                    true,
                )
                .unwrap();
            let reply = wire(reply);
            let events = client
                .receive_stream(reply.0, reply.1, reply.2, &reply.3)
                .unwrap();
            assert_eq!(events.len(), 1);
            assert!(matches!(
                events.as_slice(),
                [MoqtAdapterEvent::RequestResponse { stream_id: seen, .. }] if *seen == stream_id
            ));
            // A retransmitted response stays a no-op after the stream has been retired.
            assert!(client
                .receive_stream(reply.0, reply.1, reply.2, &reply.3)
                .unwrap()
                .is_empty());
        }
        assert!(client.outgoing_requests.len() <= MAX_RETIRED_REQUEST_STREAMS + 1);
    }

    #[test]
    fn request_response_round_trip_preserves_stream_direction_offsets_and_fin() {
        let mut client =
            MoqtControlAdapter::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN).unwrap();
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        let c_setup = wire(
            client
                .send_setup(&setup(moqt::EndpointRole::Client))
                .unwrap(),
        );
        let s_setup = wire(
            server
                .send_setup(&setup(moqt::EndpointRole::Server))
                .unwrap(),
        );
        server
            .receive_stream(c_setup.0, c_setup.1, c_setup.2, &c_setup.3)
            .unwrap();
        client
            .receive_stream(s_setup.0, s_setup.1, s_setup.2, &s_setup.3)
            .unwrap();
        assert_eq!(client.phase(), moqt::SessionPhase::Established);
        assert_eq!(server.phase(), moqt::SessionPhase::Established);

        let request = MoqtRequest::Subscribe(moqt::SubscribeMessage {
            request_id: 41,
            track: moqt::FullTrackName::new(vec![b"calls".to_vec()], b"audio".to_vec()).unwrap(),
            parameters: vec![],
        });
        let outbound = wire(client.send_request(0, request, true).unwrap());
        assert_eq!((outbound.0, outbound.1, outbound.2), (0, 0, true));
        let event = server
            .receive_stream(outbound.0, outbound.1, outbound.2, &outbound.3)
            .unwrap();
        assert!(
            matches!(event.as_slice(), [MoqtAdapterEvent::Request { stream_id: 0, request: MoqtRequest::Subscribe(message) }] if message.request_id == 41)
        );

        assert!(matches!(
            server.send_request_response(
                99,
                moqt::RequestResponse::Error(
                    moqt::RequestErrorMessage::new(3, 0, "unknown".into()).unwrap()
                ),
                true
            ),
            Err(MoqtAdapterError::UnexpectedResponse)
        ));
        let response = moqt::RequestResponse::Error(
            moqt::RequestErrorMessage::new(3, 0, "not supported".to_owned()).unwrap(),
        );
        let frame = server
            .send_request_response(0, response.clone(), true)
            .unwrap();
        let returned = wire(frame);
        assert_eq!((returned.0, returned.1, returned.2), (0, 0, true));
        let event = client
            .receive_stream(returned.0, returned.1, returned.2, &returned.3)
            .unwrap();
        assert_eq!(
            event,
            vec![MoqtAdapterEvent::RequestResponse {
                stream_id: 0,
                response
            }]
        );
        // QUIC may retransmit already-delivered bytes at identical offsets;
        // idempotent reassembly must not turn a transport retry into a second
        // logical response event.
        assert!(client
            .receive_stream(returned.0, returned.1, returned.2, &returned.3)
            .unwrap()
            .is_empty());
        assert!(matches!(
            server.send_request_response(
                0,
                moqt::RequestResponse::Error(
                    moqt::RequestErrorMessage::new(3, 0, "again".into()).unwrap()
                ),
                true
            ),
            Err(MoqtAdapterError::DuplicateResponse)
        ));
    }

    #[test]
    fn request_streams_reject_wrong_direction_duplicate_ids_and_unbounded_state() {
        let mut server = established_server_adapter();
        assert!(matches!(
            server.receive_stream(6, 0, false, &[]),
            Err(MoqtAdapterError::WrongControlStream)
        ));
        let request = moqt::SubscribeMessage {
            request_id: 7,
            track: moqt::FullTrackName::new(vec![b"calls".to_vec()], b"audio".to_vec()).unwrap(),
            parameters: vec![],
        }
        .encode()
        .unwrap();
        server.receive_stream(0, 0, true, &request).unwrap();
        assert!(matches!(
            server.receive_stream(4, 0, true, &request),
            Err(MoqtAdapterError::DuplicateRequestId)
        ));
        assert!(matches!(
            server.receive_stream(8, 0, false, &vec![0; MAX_MOQT_REQUEST_STREAM_BYTES + 1]),
            Err(MoqtAdapterError::RequestStreamLimit)
        ));
    }

    #[test]
    fn rejects_wrong_stream_wrong_type_and_nonexact_alpn() {
        assert!(matches!(
            MoqtControlAdapter::new(moqt::EndpointRole::Client, b"moqt"),
            Err(MoqtAdapterError::Protocol(moqt::MoqtError::UnsupportedAlpn))
        ));
        let mut client =
            MoqtControlAdapter::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN).unwrap();
        assert!(matches!(
            client.receive_stream(4, 0, false, &[]),
            Err(MoqtAdapterError::Protocol(moqt::MoqtError::SetupRequired))
        ));
        assert!(matches!(
            client.receive_stream(SERVER_CONTROL_STREAM_ID, 0, false, &[0]),
            Err(MoqtAdapterError::WrongStreamType)
        ));
    }

    #[test]
    fn control_stream_fin_is_a_session_error_even_when_it_fills_a_prior_gap() {
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        let setup_wire = wire(peer_setup_frame());
        let split = setup_wire.3.len() / 2;
        assert!(server
            .receive_stream(
                CLIENT_CONTROL_STREAM_ID,
                split as u64,
                true,
                &setup_wire.3[split..]
            )
            .unwrap()
            .is_empty());
        assert!(matches!(
            server.receive_stream(CLIENT_CONTROL_STREAM_ID, 0, false, &setup_wire.3[..split]),
            Err(MoqtAdapterError::ControlStreamClosed)
        ));
    }

    fn peer_setup_frame() -> Frame {
        let setup = setup(moqt::EndpointRole::Client);
        let mut bytes = [0u8; 8];
        let length = quic::encode_varint(MOQT_SETUP_STREAM_TYPE, &mut bytes).unwrap();
        let mut data = bytes[..length].to_vec();
        data.extend_from_slice(&setup.encode().unwrap());
        Frame::Stream {
            stream_id: CLIENT_CONTROL_STREAM_ID,
            offset: 0,
            fin: false,
            data,
        }
    }
}
