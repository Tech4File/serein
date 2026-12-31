//! MOQT draft-22 control over an already established WebTransport session.
//!
//! This is a transport adapter, not an H3 listener or a security decision.
//! Its owner MUST first validate the H3 draft, origin, pinned Serein server
//! identity, session lifetime and account/device authentication before routing
//! any control or media. An H3 ALPN is not evidence of MOQT version selection.
use crate::{
    quic_moq::{MoqtAdapterError, MoqtAdapterEvent, MoqtControlAdapter, MoqtRequest},
    quic_transport::{StreamReassembler, StreamReassemblyError},
    webtransport_stream_map::{MappingError, WebTransportStreamMap},
};
use serein_core::quic::{moqt, webtransport_h3, EndpointRole, Frame};
use std::collections::{HashMap, HashSet};

const MAX_PENDING_STREAMS: usize = 16;
const MAX_STREAM_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum CarrierError {
    WrongFrame,
    TooManyStreams,
    TooLarge,
    Prefix(webtransport_h3::H3Error),
    Reassembly(StreamReassemblyError),
    Mapping(MappingError),
    Moqt(MoqtAdapterError),
    IncompletePrefix,
    Failed,
}
struct Incoming {
    reassembler: StreamReassembler,
    prefix: Vec<u8>,
    logical: Option<u64>,
    delivered: u64,
}
/// One session's volatile mapping and MOQT state; teardown drops all state.
pub struct WebTransportMoq {
    map: WebTransportStreamMap,
    moqt: MoqtControlAdapter,
    session: u64,
    incoming: HashMap<u64, Incoming>,
    local_requests: HashSet<u64>,
    failed: bool,
}
impl WebTransportMoq {
    /// `draft22_selected` is a caller-supplied application protocol decision;
    /// never infer it from HTTP/3 ALPN or accept untrusted peer data as proof.
    pub fn new(
        role: EndpointRole,
        session: u64,
        draft22_selected: bool,
    ) -> Result<Self, CarrierError> {
        if !draft22_selected {
            return Err(CarrierError::Failed);
        }
        let moq_role = match role {
            EndpointRole::Client => moqt::EndpointRole::Client,
            EndpointRole::Server => moqt::EndpointRole::Server,
        };
        Ok(Self {
            map: WebTransportStreamMap::new(role, session).map_err(CarrierError::Mapping)?,
            moqt: MoqtControlAdapter::new(moq_role, moqt::DRAFT_22_ALPN)
                .map_err(CarrierError::Moqt)?,
            session,
            incoming: HashMap::new(),
            local_requests: HashSet::new(),
            failed: false,
        })
    }
    pub fn bind_local_control(&mut self, physical: u64) -> Result<(), CarrierError> {
        self.map
            .bind_control(physical, true)
            .map_err(CarrierError::Mapping)?;
        Ok(())
    }
    pub fn send_setup(&mut self, setup: &moqt::SetupMessage) -> Result<Frame, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let frame = self.moqt.send_setup(setup).map_err(CarrierError::Moqt)?;
        self.map.outbound(frame).map_err(|e| {
            self.failed = true;
            CarrierError::Mapping(e)
        })
    }
    pub fn send_control(&mut self, kind: u64, body: &[u8]) -> Result<Frame, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let frame = self
            .moqt
            .send_control(kind, body)
            .map_err(CarrierError::Moqt)?;
        self.map.outbound(frame).map_err(|e| {
            self.failed = true;
            CarrierError::Mapping(e)
        })
    }
    /// Start a request on a freshly allocated client/server WT bidi stream.
    pub fn send_request(
        &mut self,
        physical: u64,
        request: MoqtRequest,
    ) -> Result<Frame, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let logical = self
            .map
            .bind_request(physical, true)
            .map_err(CarrierError::Mapping)?;
        let frame = self
            .moqt
            .send_request(logical, request, true)
            .map_err(|e| {
                self.failed = true;
                CarrierError::Moqt(e)
            })?;
        let mapped = self.map.outbound(frame).map_err(|e| {
            self.failed = true;
            CarrierError::Mapping(e)
        })?;
        self.local_requests.insert(physical);
        Ok(mapped)
    }
    /// Respond only after the application has authorized the decoded request.
    pub fn send_response(
        &mut self,
        logical: u64,
        response: moqt::RequestResponse,
    ) -> Result<Frame, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let frame = self
            .moqt
            .send_request_response(logical, response, true)
            .map_err(CarrierError::Moqt)?;
        self.map.outbound(frame).map_err(|e| {
            self.failed = true;
            CarrierError::Mapping(e)
        })
    }
    /// Responses on locally opened bidi streams have no WebTransport prefix.
    pub fn receive_response(
        &mut self,
        physical: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        if !self.local_requests.contains(&physical)
            || offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > MAX_STREAM_BYTES)
        {
            self.failed = true;
            return Err(CarrierError::WrongFrame);
        }
        let result = (|| {
            let Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } = self
                .map
                .inbound(physical, offset, fin, data.to_vec())
                .map_err(CarrierError::Mapping)?
            else {
                return Err(CarrierError::WrongFrame);
            };
            self.moqt
                .receive_stream(stream_id, offset, fin, &data)
                .map_err(CarrierError::Moqt)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    /// Process a peer-initiated WT stream, including fragmented/out-of-order
    /// prefix. Only a single uni control stream is currently accepted. Requests
    /// and their responses remain unauthenticated until the owner authorizes.
    pub fn receive_peer(
        &mut self,
        physical: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let result = self.receive_inner(physical, offset, fin, data);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn receive_inner(
        &mut self,
        physical: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<Vec<MoqtAdapterEvent>, CarrierError> {
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_STREAM_BYTES)
        {
            return Err(CarrierError::TooLarge);
        }
        if !self.incoming.contains_key(&physical)
            && (self.incoming.len() >= crate::quic_moq::MAX_MOQT_REQUEST_IDS_PER_SESSION
                || self
                    .incoming
                    .keys()
                    .filter(|&&id| !self.incoming_request_complete(id))
                    .count()
                    >= MAX_PENDING_STREAMS)
        {
            return Err(CarrierError::TooManyStreams);
        }
        let stream = self.incoming.entry(physical).or_insert_with(|| Incoming {
            reassembler: StreamReassembler::new(),
            prefix: Vec::new(),
            logical: None,
            delivered: 0,
        });
        let mut bytes = stream
            .reassembler
            .insert(offset, data, fin)
            .map_err(CarrierError::Reassembly)?;
        let bidi = physical & 2 == 0;
        if stream.logical.is_none() {
            stream.prefix.extend_from_slice(&bytes);
            let Some(n) = webtransport_h3::decode_stream_prefix(&stream.prefix, self.session, bidi)
                .map_err(CarrierError::Prefix)?
            else {
                if stream.reassembler.is_finished() {
                    return Err(CarrierError::IncompletePrefix);
                }
                return Ok(Vec::new());
            };
            bytes = stream.prefix[n..].to_vec();
            stream.prefix.clear();
            let logical = if bidi {
                self.map.bind_request(physical, false)
            } else {
                self.map.bind_control(physical, false)
            }
            .map_err(CarrierError::Mapping)?;
            stream.logical = Some(logical);
        }
        let logical = stream.logical.ok_or(CarrierError::Failed)?;
        let delivered = stream.delivered;
        stream.delivered = delivered
            .checked_add(bytes.len() as u64)
            .ok_or(CarrierError::TooLarge)?;
        if bytes.is_empty()
            && stream.reassembler.is_finished()
            && self.moqt.incoming_request_complete(logical)
        {
            return Ok(Vec::new()); // late retransmission of a retired request
        }
        self.moqt
            .receive_stream(logical, delivered, stream.reassembler.is_finished(), &bytes)
            .map_err(CarrierError::Moqt)
    }
    pub fn incoming_request_complete(&self, physical: u64) -> bool {
        self.map
            .logical_stream(physical)
            .is_some_and(|logical| self.moqt.incoming_request_complete(logical))
    }

    pub fn phase(&self) -> moqt::SessionPhase {
        self.moqt.phase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn deliver(to: &mut WebTransportMoq, frame: Frame) -> Vec<MoqtAdapterEvent> {
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = frame
        else {
            panic!()
        };
        let split = data.len() / 2;
        assert!(to
            .receive_peer(stream_id, offset + split as u64, fin, &data[split..])
            .unwrap()
            .is_empty());
        to.receive_peer(stream_id, offset, false, &data[..split])
            .unwrap()
    }
    #[test]
    fn real_moqt_setup_and_controls_cross_fragmented_session_bound_streams() {
        let mut client = WebTransportMoq::new(EndpointRole::Client, 4, true).unwrap();
        let mut server = WebTransportMoq::new(EndpointRole::Server, 4, true).unwrap();
        client.bind_local_control(14).unwrap();
        server.bind_local_control(15).unwrap();
        let setup = moqt::SetupMessage::new(vec![]).unwrap();
        let c = client.send_setup(&setup).unwrap();
        let s = server.send_setup(&setup).unwrap();
        assert!(!deliver(&mut server, c).is_empty());
        assert!(!deliver(&mut client, s).is_empty());
        assert_eq!(client.phase(), moqt::SessionPhase::Established);
        assert_eq!(server.phase(), moqt::SessionPhase::Established);
        let events = deliver(
            &mut server,
            client.send_control(0x3f01, b"signed-control").unwrap(),
        );
        assert!(events.iter().any(|e| matches!(e, MoqtAdapterEvent::Session(moqt::SessionEvent::Control(m)) if m.body == b"signed-control")));
        let request = MoqtRequest::Subscribe(moqt::SubscribeMessage {
            request_id: 41,
            track: moqt::FullTrackName::new(vec![b"calls".to_vec()], b"audio".to_vec()).unwrap(),
            parameters: vec![],
        });
        let event = deliver(&mut server, client.send_request(8, request).unwrap());
        let [MoqtAdapterEvent::Request { stream_id, .. }] = event.as_slice() else {
            panic!()
        };
        let response = moqt::RequestResponse::Error(
            moqt::RequestErrorMessage::new(3, 0, "not authorized".to_string()).unwrap(),
        );
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = server.send_response(*stream_id, response.clone()).unwrap()
        else {
            panic!()
        };
        let event = client
            .receive_response(stream_id, offset, fin, &data)
            .unwrap();
        assert!(
            matches!(event.as_slice(), [MoqtAdapterEvent::RequestResponse { response: r, .. }] if *r == response)
        );
    }
    #[test]
    fn rejects_wrong_session_and_poisoned_carrier() {
        let mut server = WebTransportMoq::new(EndpointRole::Server, 4, true).unwrap();
        let prefix = webtransport_h3::encode_stream_prefix(8, false).unwrap();
        assert!(matches!(
            server.receive_peer(14, 0, false, &prefix),
            Err(CarrierError::Prefix(_))
        ));
        assert!(matches!(
            server.receive_peer(14, 0, false, &prefix),
            Err(CarrierError::Failed)
        ));
        assert!(WebTransportMoq::new(EndpointRole::Server, 4, false).is_err());
    }
}
