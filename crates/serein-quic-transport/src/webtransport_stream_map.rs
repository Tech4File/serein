//! Mapping between WebTransport stream IDs and the existing MOQT codec's
//! logical stream IDs. HTTP/3 consumes QUIC stream IDs, so a browser stream's
//! actual ID cannot be used as the MOQT adapter's native-QUIC stream ID.
//!
//! This module is transport plumbing only. It must be created per established,
//! authorized WebTransport session *after* CONNECT/origin/session validation.
//! The HTTP/3 layer must first reassemble and validate each WebTransport stream
//! preamble and must subtract its bytes from incoming offsets. No listener,
//! account authentication, server identity binding, or browser API is here.
use serein_core::quic::{self, EndpointRole, Frame};
use std::collections::HashMap;

const MAX_SESSION_STREAMS: usize = 1026; // 2 control streams + bounded request history

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingError {
    InvalidStream,
    WrongInitiator,
    DuplicateStream,
    UnknownStream,
    Capacity,
    OffsetOverflow,
    WrongFrame,
    ControlAlreadyBound,
}

#[derive(Clone, Copy)]
struct Mapping {
    physical: u64,
    logical: u64,
    prefix_len: u64,
}

/// Bind actual QUIC stream IDs to local logical MOQT stream IDs. Bindings never
/// get reused during a session, even after FIN, preventing late retransmissions
/// from being steered to a new request. Teardown drops the entire mapping.
pub struct WebTransportStreamMap {
    role: EndpointRole,
    connect_stream: u64,
    by_physical: HashMap<u64, Mapping>,
    by_logical: HashMap<u64, Mapping>,
    next_local_request: u64,
    next_peer_request: u64,
}

impl WebTransportStreamMap {
    pub fn new(role: EndpointRole, connect_stream: u64) -> Result<Self, MappingError> {
        if connect_stream > quic::MAX_VARINT || connect_stream & 3 != 0 {
            return Err(MappingError::InvalidStream);
        }
        let client = matches!(role, EndpointRole::Client);
        Ok(Self {
            role,
            connect_stream,
            by_physical: HashMap::new(),
            by_logical: HashMap::new(),
            next_local_request: if client { 0 } else { 1 },
            next_peer_request: if client { 1 } else { 0 },
        })
    }

    /// Bind a control stream after the caller has identified its MOQT SETUP
    /// stream type. The stream must be unidirectional and owned by the named side.
    pub fn bind_control(&mut self, physical: u64, local: bool) -> Result<u64, MappingError> {
        self.check_direction(physical, local, true)?;
        let is_client = matches!(self.role, EndpointRole::Client) == local;
        let logical = if is_client { 2 } else { 3 };
        if self.by_logical.contains_key(&logical) {
            return Err(MappingError::ControlAlreadyBound);
        }
        self.bind(physical, logical, false)?;
        Ok(logical)
    }

    /// Bind a bidi request stream. Local logical IDs are allocated per initiator,
    /// independent of physical numbering and interleaved HTTP/3 streams.
    pub fn bind_request(&mut self, physical: u64, local: bool) -> Result<u64, MappingError> {
        self.check_direction(physical, local, false)?;
        let logical = if local {
            self.next_local_request
        } else {
            self.next_peer_request
        };
        self.bind(physical, logical, true)?;
        if local {
            self.next_local_request = logical.checked_add(4).ok_or(MappingError::OffsetOverflow)?;
        } else {
            self.next_peer_request = logical.checked_add(4).ok_or(MappingError::OffsetOverflow)?;
        }
        Ok(logical)
    }

    fn check_direction(&self, physical: u64, local: bool, uni: bool) -> Result<(), MappingError> {
        if physical > quic::MAX_VARINT || physical == self.connect_stream {
            return Err(MappingError::InvalidStream);
        }
        let client_initiated = matches!(self.role, EndpointRole::Client) == local;
        let expected = (if client_initiated { 0 } else { 1 }) | (if uni { 2 } else { 0 });
        if physical & 3 != expected {
            return Err(MappingError::WrongInitiator);
        }
        Ok(())
    }

    fn bind(&mut self, physical: u64, logical: u64, bidi: bool) -> Result<(), MappingError> {
        if self.by_physical.len() >= MAX_SESSION_STREAMS {
            return Err(MappingError::Capacity);
        }
        if self.by_physical.contains_key(&physical) || self.by_logical.contains_key(&logical) {
            return Err(MappingError::DuplicateStream);
        }
        let prefix = Self::prefix(self.connect_stream, bidi)?;
        let mapping = Mapping {
            physical,
            logical,
            prefix_len: prefix.len() as u64,
        };
        self.by_physical.insert(physical, mapping);
        self.by_logical.insert(logical, mapping);
        Ok(())
    }

    fn prefix(connect: u64, bidi: bool) -> Result<Vec<u8>, MappingError> {
        let mut bytes = Vec::with_capacity(16);
        let mut scratch = [0; 8];
        for value in [if bidi { 0x41 } else { 0x54 }, connect] {
            let n = quic::encode_varint(value, &mut scratch)
                .map_err(|_| MappingError::InvalidStream)?;
            bytes.extend_from_slice(&scratch[..n]);
        }
        Ok(bytes)
    }

    /// Translate an adapter-produced STREAM into a WebTransport stream frame.
    /// Include the preamble on the first frame only; QUIC retains/retransmits it.
    pub fn outbound(&self, frame: Frame) -> Result<Frame, MappingError> {
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            mut data,
        } = frame
        else {
            return Err(MappingError::WrongFrame);
        };
        let map = self
            .by_logical
            .get(&stream_id)
            .ok_or(MappingError::UnknownStream)?;
        let locally_initiated =
            (map.physical & 1 == 0) == matches!(self.role, EndpointRole::Client);
        if stream_id & 2 != 0 && !locally_initiated {
            return Err(MappingError::WrongInitiator);
        }
        // On a bidirectional stream only the initiator's send direction carries
        // the WebTransport preamble; a response begins at offset zero without it.
        let physical_offset = if !locally_initiated {
            offset
        } else if offset == 0 {
            let mut prefix = Self::prefix(self.connect_stream, stream_id & 2 == 0)?;
            prefix.append(&mut data);
            data = prefix;
            0
        } else {
            offset
                .checked_add(map.prefix_len)
                .ok_or(MappingError::OffsetOverflow)?
        };
        Ok(Frame::Stream {
            stream_id: map.physical,
            offset: physical_offset,
            fin,
            data,
        })
    }

    pub(crate) fn logical_stream(&self, physical: u64) -> Option<u64> {
        self.by_physical.get(&physical).map(|entry| entry.logical)
    }

    /// Translate bytes after the HTTP/3 layer has authenticated the session,
    /// reassembled/stripped the preamble, and normalized the stream offset.
    pub fn inbound(
        &self,
        physical: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    ) -> Result<Frame, MappingError> {
        let map = self
            .by_physical
            .get(&physical)
            .ok_or(MappingError::UnknownStream)?;
        Ok(Frame::Stream {
            stream_id: map.logical,
            offset,
            fin,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_control_and_requests_despite_http3_stream_id_gaps() {
        let mut client = WebTransportStreamMap::new(EndpointRole::Client, 4).unwrap();
        let mut server = WebTransportStreamMap::new(EndpointRole::Server, 4).unwrap();
        assert_eq!(client.bind_control(14, true), Ok(2));
        assert_eq!(server.bind_control(14, false), Ok(2));
        assert_eq!(server.bind_control(15, true), Ok(3));
        assert_eq!(client.bind_control(15, false), Ok(3));
        let frame = client
            .outbound(Frame::Stream {
                stream_id: 2,
                offset: 0,
                fin: false,
                data: b"setup".to_vec(),
            })
            .unwrap();
        let Frame::Stream {
            stream_id,
            offset,
            data,
            ..
        } = frame
        else {
            panic!()
        };
        assert_eq!((stream_id, offset), (14, 0));
        assert_eq!(&data[..3], &[0x40, 0x54, 4]);
        let Frame::Stream {
            stream_id, data, ..
        } = server.inbound(14, 0, false, data[3..].to_vec()).unwrap()
        else {
            panic!()
        };
        assert_eq!((stream_id, data), (2, b"setup".to_vec()));
        assert_eq!(client.bind_request(20, true), Ok(0));
        assert_eq!(server.bind_request(20, false), Ok(0));
        let frame = client
            .outbound(Frame::Stream {
                stream_id: 0,
                offset: 6,
                fin: true,
                data: vec![1],
            })
            .unwrap();
        assert!(matches!(
            frame,
            Frame::Stream {
                stream_id: 20,
                offset: 9,
                fin: true,
                ..
            }
        ));
        let response = server
            .outbound(Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: true,
                data: b"reply".to_vec(),
            })
            .unwrap();
        assert!(
            matches!(response, Frame::Stream { stream_id: 20, offset: 0, ref data, .. } if data == b"reply")
        );
        assert!(matches!(
            server.outbound(Frame::Stream {
                stream_id: 2,
                offset: 0,
                fin: false,
                data: vec![]
            }),
            Err(MappingError::WrongInitiator)
        ));
        assert_eq!(client.bind_request(28, true), Ok(4));
        assert_eq!(server.bind_request(28, false), Ok(4));
    }
    #[test]
    fn real_moqt_setup_and_control_cross_mapped_webtransport_streams() {
        use crate::quic_moq::{MoqtAdapterEvent, MoqtControlAdapter};
        use serein_core::quic::moqt;
        let mut client =
            MoqtControlAdapter::new(moqt::EndpointRole::Client, moqt::DRAFT_22_ALPN).unwrap();
        let mut server =
            MoqtControlAdapter::new(moqt::EndpointRole::Server, moqt::DRAFT_22_ALPN).unwrap();
        let mut cm = WebTransportStreamMap::new(EndpointRole::Client, 0).unwrap();
        let mut sm = WebTransportStreamMap::new(EndpointRole::Server, 0).unwrap();
        cm.bind_control(10, true).unwrap();
        sm.bind_control(10, false).unwrap();
        sm.bind_control(15, true).unwrap();
        cm.bind_control(15, false).unwrap();
        let client_setup = moqt::SetupMessage::new(vec![moqt::SetupOption::bytes(
            moqt::SETUP_OPTION_PATH,
            b"/serein/calls/v1".to_vec(),
        )
        .unwrap()])
        .unwrap();
        let server_setup = moqt::SetupMessage::new(vec![moqt::SetupOption::integer(
            moqt::SETUP_OPTION_MAX_REQUEST_UPDATES,
            8,
        )
        .unwrap()])
        .unwrap();
        fn transfer(
            sender: &WebTransportStreamMap,
            receiver: &WebTransportStreamMap,
            target: &mut MoqtControlAdapter,
            frame: Frame,
        ) -> Vec<MoqtAdapterEvent> {
            let Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } = sender.outbound(frame).unwrap()
            else {
                panic!()
            };
            let (normalized, payload) = if offset == 0 {
                let (_, a) = quic::decode_varint(&data).unwrap();
                let (_, b) = quic::decode_varint(&data[a..]).unwrap();
                (0, data[a + b..].to_vec())
            } else {
                (offset - 3, data)
            };
            let Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } = receiver
                .inbound(stream_id, normalized, fin, payload)
                .unwrap()
            else {
                panic!()
            };
            target
                .receive_stream(stream_id, offset, fin, &data)
                .unwrap()
        }
        let outbound = client.send_setup(&client_setup).unwrap();
        assert_eq!(transfer(&cm, &sm, &mut server, outbound).len(), 1);
        let outbound = server.send_setup(&server_setup).unwrap();
        assert_eq!(transfer(&sm, &cm, &mut client, outbound).len(), 1);
        assert_eq!(client.phase(), moqt::SessionPhase::Established);
        assert_eq!(server.phase(), moqt::SessionPhase::Established);
        let outbound = client.send_control(0x40, b"signed-call-control").unwrap();
        let events = transfer(&cm, &sm, &mut server, outbound);
        assert!(
            matches!(events.as_slice(), [MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))] if message.body == b"signed-call-control")
        );
    }

    #[test]
    fn rejects_collisions_wrong_initiators_and_unknown_streams() {
        let mut client = WebTransportStreamMap::new(EndpointRole::Client, 0).unwrap();
        assert!(matches!(
            WebTransportStreamMap::new(EndpointRole::Client, 3),
            Err(MappingError::InvalidStream)
        ));
        assert_eq!(
            client.bind_request(0, true),
            Err(MappingError::InvalidStream)
        );
        assert_eq!(
            client.bind_request(9, true),
            Err(MappingError::WrongInitiator)
        );
        client.bind_request(8, true).unwrap();
        assert_eq!(
            client.bind_request(8, true),
            Err(MappingError::DuplicateStream)
        );
        assert!(matches!(
            client.inbound(12, 0, false, vec![]),
            Err(MappingError::UnknownStream)
        ));
        client.bind_control(10, true).unwrap();
        assert_eq!(
            client.bind_control(14, true),
            Err(MappingError::ControlAlreadyBound)
        );
    }
}
