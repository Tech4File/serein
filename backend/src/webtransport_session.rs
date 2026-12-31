//! Adapter from a validated WebTransport session to the existing call dispatcher.
//!
//! This module does NOT accept HTTP/3 or validate TLS, CONNECT, Origin or a
//! ticket. Its owner (`h3_call_connection`, driven by the opt-in `h3` socket in
//! `quic_server`) does so before construction and routes the returned events and
//! trusted commands through the shared dispatcher. Tickets are consumed there.
use crate::quic_server::{QuicServerCommand, QuicServerEvent};
use serein_core::quic::{moqt, moqt_datagram, webtransport_datagram, EndpointRole, Frame};
use serein_quic_transport::{
    quic_moq::MoqtAdapterEvent,
    webtransport_moq::{CarrierError, WebTransportMoq},
};
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Debug)]
pub enum BridgeError {
    InvalidState,
    Protocol(CarrierError),
    Datagram(webtransport_datagram::DatagramError),
    Object(moqt_datagram::ObjectDatagramError),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    AwaitSetup,
    AwaitAuth,
    Authenticated,
    Failed,
    Closed,
}

/// Actions a future socket owner must send on the matching H3/WT session.
#[derive(Debug)]
pub enum BridgeAction {
    Stream(Frame),
    Datagram(Vec<u8>),
    Closed(Option<QuicServerEvent>),
    None,
}

/// An accepted WT session; no call or device identity is implied by creation.
pub struct WebTransportCallBridge {
    id: Vec<u8>,
    peer: SocketAddr,
    session: u64,
    carrier: WebTransportMoq,
    state: State,
    identity: Option<(Uuid, Uuid)>,
}
impl WebTransportCallBridge {
    /// Caller must already have accepted a specifically negotiated WT session;
    /// never construct this from an unvalidated CONNECT request.
    pub fn new(
        id: Vec<u8>,
        peer: SocketAddr,
        session: u64,
        control_stream: u64,
    ) -> Result<Self, BridgeError> {
        if id.is_empty() || id.len() > 20 {
            return Err(BridgeError::InvalidState);
        }
        let mut carrier = WebTransportMoq::new(EndpointRole::Server, session, true)
            .map_err(BridgeError::Protocol)?;
        carrier
            .bind_local_control(control_stream)
            .map_err(BridgeError::Protocol)?;
        Ok(Self {
            id,
            peer,
            session,
            carrier,
            state: State::AwaitSetup,
            identity: None,
        })
    }
    fn event(
        &self,
        events: Vec<MoqtAdapterEvent>,
        objects: Vec<moqt_datagram::ObjectDatagram>,
        closed: bool,
    ) -> QuicServerEvent {
        QuicServerEvent {
            connection_id: self.id.clone(),
            peer: self.peer,
            transport_ready: !closed,
            moqt_established: self.carrier.phase() == moqt::SessionPhase::Established,
            ticket_only: true,
            authenticated_user_id: self.identity.map(|v| v.0),
            authenticated_device_id: self.identity.map(|v| v.1),
            moqt_events: events,
            object_datagrams: objects,
            application_frames: Vec::new(),
            connection_closed: closed,
        }
    }
    /// Emit server MOQT setup; this is not a device authentication acknowledgement.
    pub fn setup(&mut self, setup: &moqt::SetupMessage) -> Result<Frame, BridgeError> {
        if self.state != State::AwaitSetup {
            return Err(BridgeError::InvalidState);
        }
        self.carrier
            .send_setup(setup)
            .map_err(BridgeError::Protocol)
    }
    /// Caller sends this event to the existing dispatcher; only PeerSetup may
    /// cross before trusted authentication. No call state or media is accepted.
    pub fn receive_peer_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        bytes: &[u8],
    ) -> Result<Option<QuicServerEvent>, BridgeError> {
        if !matches!(self.state, State::AwaitSetup | State::Authenticated) {
            return Err(BridgeError::InvalidState);
        }
        let events = match self.carrier.receive_peer(id, offset, fin, bytes) {
            Ok(v) => v,
            Err(e) => {
                self.state = State::Failed;
                return Err(BridgeError::Protocol(e));
            }
        };
        if events.is_empty() {
            return Ok(None);
        }
        if self.state == State::AwaitSetup {
            if events.len() != 1
                || !matches!(
                    &events[0],
                    MoqtAdapterEvent::Session(moqt::SessionEvent::PeerSetup(_))
                )
            {
                self.state = State::Failed;
                return Err(BridgeError::InvalidState);
            }
            self.state = State::AwaitAuth;
        } else if events.iter().any(|event| {
            !matches!(
                event,
                MoqtAdapterEvent::Request { .. }
                    | MoqtAdapterEvent::Session(moqt::SessionEvent::Control(_))
            )
        }) {
            self.state = State::Failed;
            return Err(BridgeError::InvalidState);
        }
        Ok(Some(self.event(events, Vec::new(), false)))
    }
    /// Trusted dispatcher only: call after consuming a one-use device ticket and
    /// rechecking its backing login session. Never derive IDs from peer fields.
    pub fn authenticate(&mut self, user: Uuid, device: Uuid) -> Result<Frame, BridgeError> {
        if self.state != State::AwaitAuth
            || self.carrier.phase() != moqt::SessionPhase::Established
            || user.is_nil()
            || device.is_nil()
        {
            return Err(BridgeError::InvalidState);
        }
        // Match native QUIC's authenticated-device acknowledgement exactly.
        // The UUID is supplied by the trusted dispatcher after ticket validation,
        // not by the unauthenticated peer.
        let mut acknowledgement =
            Vec::with_capacity(crate::quic_client::SEREIN_AUTH_ACCEPTED_MAGIC.len() + 16);
        acknowledgement.extend_from_slice(crate::quic_client::SEREIN_AUTH_ACCEPTED_MAGIC);
        acknowledgement.extend_from_slice(device.as_bytes());
        let frame = self
            .carrier
            .send_control(
                crate::quic_client::SEREIN_AUTHENTICATED_CONTROL_TYPE,
                &acknowledgement,
            )
            .map_err(BridgeError::Protocol)?;
        self.identity = Some((user, device));
        self.state = State::Authenticated;
        Ok(frame)
    }
    /// The dispatcher must still authorize the exact call, epoch and track.
    pub fn receive_datagram(&self, bytes: &[u8]) -> Result<QuicServerEvent, BridgeError> {
        if self.state != State::Authenticated {
            return Err(BridgeError::InvalidState);
        }
        let payload =
            webtransport_datagram::decode(self.session, bytes).map_err(BridgeError::Datagram)?;
        let object = moqt_datagram::ObjectDatagram::decode(payload).map_err(BridgeError::Object)?;
        Ok(self.event(Vec::new(), vec![object], false))
    }
    pub fn send_object(
        &self,
        object: &moqt_datagram::ObjectDatagram,
    ) -> Result<Vec<u8>, BridgeError> {
        if self.state != State::Authenticated {
            return Err(BridgeError::InvalidState);
        }
        let payload = object.encode().map_err(BridgeError::Object)?;
        webtransport_datagram::encode(self.session, &payload).map_err(BridgeError::Datagram)
    }
    pub fn send_control(&mut self, kind: u64, body: &[u8]) -> Result<Frame, BridgeError> {
        if self.state != State::Authenticated
            || kind == crate::quic_client::SEREIN_AUTHENTICATED_CONTROL_TYPE
        {
            return Err(BridgeError::InvalidState);
        }
        self.carrier
            .send_control(kind, body)
            .map_err(BridgeError::Protocol)
    }
    pub fn send_response(
        &mut self,
        logical: u64,
        response: moqt::RequestResponse,
    ) -> Result<Frame, BridgeError> {
        if self.state != State::Authenticated {
            return Err(BridgeError::InvalidState);
        }
        self.carrier
            .send_response(logical, response)
            .map_err(BridgeError::Protocol)
    }
    /// Consume exactly the trusted command types used by the native QUIC
    /// dispatcher. A network peer must never invoke or synthesize commands.
    pub fn apply_command(
        &mut self,
        command: QuicServerCommand,
    ) -> Result<BridgeAction, BridgeError> {
        match command {
            QuicServerCommand::Authenticate {
                connection_id,
                user_id,
                device_id,
            } if connection_id == self.id => {
                Ok(BridgeAction::Stream(self.authenticate(user_id, device_id)?))
            }
            QuicServerCommand::SendControl {
                connection_id,
                message_type,
                body,
            } if connection_id == self.id => Ok(BridgeAction::Stream(
                self.send_control(message_type, &body)?,
            )),
            QuicServerCommand::SendObjectDatagram {
                connection_id,
                object,
            } if connection_id == self.id => Ok(BridgeAction::Datagram(self.send_object(&object)?)),
            QuicServerCommand::SendRequestResponse {
                connection_id,
                stream_id,
                response,
            } if connection_id == self.id => Ok(BridgeAction::Stream(
                self.send_response(stream_id, response)?,
            )),
            QuicServerCommand::ConnectionIdentity {
                connection_id,
                response,
            } if connection_id == self.id => {
                let _ = response.send(self.identity.filter(|_| self.state == State::Authenticated));
                Ok(BridgeAction::None)
            }
            QuicServerCommand::Close { connection_id } if connection_id == self.id => {
                Ok(BridgeAction::Closed(self.close()))
            }
            QuicServerCommand::RevokeDevice { device_id } => {
                if self.identity.is_some_and(|(_, device)| device == device_id) {
                    Ok(BridgeAction::Closed(self.close()))
                } else {
                    Ok(BridgeAction::None)
                }
            }
            QuicServerCommand::RevokeAll => Ok(BridgeAction::Closed(self.close())),
            _ => Err(BridgeError::InvalidState),
        }
    }
    pub fn request_complete(&self, stream_id: u64) -> bool {
        self.carrier.incoming_request_complete(stream_id)
    }

    /// Emit one close event for an authenticated connection, allowing the
    /// existing dispatcher to start its reconnect grace and remove media state.
    pub fn close(&mut self) -> Option<QuicServerEvent> {
        if self.state == State::Closed {
            return None;
        }
        let event = self
            .identity
            .map(|_| self.event(Vec::new(), Vec::new(), true));
        self.state = State::Closed;
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serein_quic_transport::webtransport_moq::WebTransportMoq;
    fn split_frame(frame: Frame) -> (u64, u64, bool, Vec<u8>) {
        let Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } = frame
        else {
            panic!("stream required")
        };
        (stream_id, offset, fin, data)
    }
    fn deliver_peer(bridge: &mut WebTransportCallBridge, frame: Frame) -> Option<QuicServerEvent> {
        let (id, offset, fin, data) = split_frame(frame);
        bridge.receive_peer_stream(id, offset, fin, &data).unwrap()
    }
    fn deliver_client(client: &mut WebTransportMoq, frame: Frame) -> Vec<MoqtAdapterEvent> {
        let (id, offset, fin, data) = split_frame(frame);
        client.receive_peer(id, offset, fin, &data).unwrap()
    }
    fn sample_object() -> moqt_datagram::ObjectDatagram {
        moqt_datagram::ObjectDatagram {
            track_alias: 4,
            group_id: 1,
            object_id: None,
            priority: None,
            properties: None,
            end_of_group: false,
            status: None,
            payload: vec![9, 8, 7],
        }
    }
    #[test]
    fn sends_existing_dispatcher_events_only_after_trusted_authentication() {
        let mut client = WebTransportMoq::new(EndpointRole::Client, 4, true).unwrap();
        client.bind_local_control(14).unwrap();
        let mut bridge =
            WebTransportCallBridge::new(vec![1; 8], "127.0.0.1:4433".parse().unwrap(), 4, 15)
                .unwrap();
        assert!(matches!(
            bridge.send_object(&sample_object()),
            Err(BridgeError::InvalidState)
        ));
        assert!(matches!(
            bridge.authenticate(Uuid::new_v4(), Uuid::new_v4()),
            Err(BridgeError::InvalidState)
        ));
        let server_setup = bridge
            .setup(&moqt::SetupMessage::new(vec![]).unwrap())
            .unwrap();
        let setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .unwrap(),
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, vec![b'A'; 43])
                .unwrap(),
        ])
        .unwrap();
        let mut event = deliver_peer(&mut bridge, client.send_setup(&setup).unwrap()).unwrap();
        assert!(event.authenticated_device_id.is_none());
        assert!(event.ticket_only);
        assert!(crate::take_quic_setup_session_token(&mut event)
            .unwrap()
            .is_some());
        assert!(!deliver_client(&mut client, server_setup).is_empty());
        assert!(matches!(
            bridge.receive_datagram(&[0]),
            Err(BridgeError::InvalidState)
        ));
        let user = Uuid::new_v4();
        let device = Uuid::new_v4();
        let BridgeAction::Stream(acknowledgment) = bridge
            .apply_command(QuicServerCommand::Authenticate {
                connection_id: vec![1; 8],
                user_id: user,
                device_id: device,
            })
            .unwrap()
        else {
            panic!()
        };
        let received = deliver_client(&mut client, acknowledgment);
        let expected = [
            crate::quic_client::SEREIN_AUTH_ACCEPTED_MAGIC.as_slice(),
            device.as_bytes(),
        ]
        .concat();
        assert!(received.iter().any(|event| matches!(event,
            MoqtAdapterEvent::Session(moqt::SessionEvent::Control(message))
                if message.message_type == crate::quic_client::SEREIN_AUTHENTICATED_CONTROL_TYPE
                    && message.body == expected)));
        let control = client
            .send_control(
                crate::quic_client::SEREIN_CALL_CONTROL_MOQT_TYPE,
                b"signed-control",
            )
            .unwrap();
        let event = deliver_peer(&mut bridge, control).unwrap();
        assert_eq!(event.authenticated_user_id, Some(user));
        assert_eq!(event.authenticated_device_id, Some(device));
        assert_eq!(event.moqt_events.len(), 1);
        let BridgeAction::Datagram(wire) = bridge
            .apply_command(QuicServerCommand::SendObjectDatagram {
                connection_id: vec![1; 8],
                object: sample_object(),
            })
            .unwrap()
        else {
            panic!()
        };
        let event = bridge.receive_datagram(&wire).unwrap();
        assert_eq!(event.object_datagrams, vec![sample_object()]);
        let wrong_session =
            webtransport_datagram::encode(8, &sample_object().encode().unwrap()).unwrap();
        assert!(matches!(
            bridge.receive_datagram(&wrong_session),
            Err(BridgeError::Datagram(_))
        ));
        let BridgeAction::Closed(Some(ended)) = bridge
            .apply_command(QuicServerCommand::RevokeDevice { device_id: device })
            .unwrap()
        else {
            panic!()
        };
        assert!(ended.connection_closed);
        assert_eq!(ended.authenticated_device_id, Some(device));
        assert!(bridge.close().is_none());
        assert!(matches!(
            bridge.send_control(10, b"x"),
            Err(BridgeError::InvalidState)
        ));
    }
    #[test]
    fn setup_and_control_pipelined_before_auth_are_rejected() {
        let mut client = WebTransportMoq::new(EndpointRole::Client, 0, true).unwrap();
        client.bind_local_control(14).unwrap();
        let mut bridge =
            WebTransportCallBridge::new(vec![1; 8], "127.0.0.1:1".parse().unwrap(), 0, 15).unwrap();
        let server_setup = bridge
            .setup(&moqt::SetupMessage::new(vec![]).unwrap())
            .unwrap();
        let _ = deliver_peer(
            &mut bridge,
            client
                .send_setup(&moqt::SetupMessage::new(vec![]).unwrap())
                .unwrap(),
        )
        .unwrap();
        let _ = deliver_client(&mut client, server_setup);
        let frame = client.send_control(0x3f01, b"unauthenticated").unwrap();
        let (id, offset, fin, bytes) = split_frame(frame);
        assert!(matches!(
            bridge.receive_peer_stream(id, offset, fin, &bytes),
            Err(BridgeError::InvalidState)
        ));
        assert!(bridge.close().is_none());
    }

    #[test]
    fn send_control_rejects_internal_authenticated_control_type() {
        let mut client = WebTransportMoq::new(EndpointRole::Client, 0, true).unwrap();
        client.bind_local_control(14).unwrap();
        let mut bridge =
            WebTransportCallBridge::new(vec![2; 8], "127.0.0.1:1".parse().unwrap(), 0, 15).unwrap();
        let server_setup = bridge
            .setup(&moqt::SetupMessage::new(vec![]).unwrap())
            .unwrap();
        let setup = moqt::SetupMessage::new(vec![
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_PATH, b"/serein/calls/v1".to_vec())
                .unwrap(),
            moqt::SetupOption::bytes(moqt::SETUP_OPTION_AUTHORIZATION_TOKEN, vec![b'B'; 43])
                .unwrap(),
        ])
        .unwrap();
        let _ = deliver_peer(&mut bridge, client.send_setup(&setup).unwrap()).unwrap();
        let _ = deliver_client(&mut client, server_setup);
        let _ = bridge
            .apply_command(QuicServerCommand::Authenticate {
                connection_id: vec![2; 8],
                user_id: Uuid::new_v4(),
                device_id: Uuid::new_v4(),
            })
            .unwrap();
        assert!(matches!(
            bridge.send_control(
                crate::quic_client::SEREIN_AUTHENTICATED_CONTROL_TYPE,
                b"forged-auth-ack",
            ),
            Err(BridgeError::InvalidState)
        ));
        assert!(bridge.send_control(0x3f02, b"ok").is_ok());
        assert!(
            bridge.close().is_some(),
            "authenticated close must emit cleanup event"
        );
        assert!(
            bridge.close().is_none(),
            "cleanup event is emitted only once"
        );
    }
}
