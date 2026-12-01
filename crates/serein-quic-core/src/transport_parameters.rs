//! Bounded QUIC v1 transport-parameter codec and validation (RFC 9000).
//!
//! Unknown parameters are retained as opaque bytes, but duplicate IDs and
//! malformed encodings fail closed. Role-specific connection-ID parameters are
//! checked before values are returned to a connection state machine.

use crate::{decode_varint, encode_varint, varint_width, VarIntError};

pub const MAX_TRANSPORT_PARAMETERS_BYTES: usize = 16 * 1024;
pub const MAX_TRANSPORT_PARAMETERS: usize = 64;
pub const MAX_QUIC_CID_LEN: usize = 20;
pub const MAX_QUIC_UDP_PAYLOAD: u64 = 65_527;
pub const MAX_ACK_DELAY_EXPONENT: u64 = 20;
pub const MAX_ACK_DELAY: u64 = (1 << 14) - 1;
pub const MIN_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;

pub const TP_ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
pub const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
pub const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
pub const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
pub const TP_INITIAL_MAX_DATA: u64 = 0x04;
pub const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
pub const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
pub const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
pub const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
pub const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
pub const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
pub const TP_MAX_ACK_DELAY: u64 = 0x0b;
pub const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
pub const TP_PREFERRED_ADDRESS: u64 = 0x0d;
pub const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
pub const TP_INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
pub const TP_RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
pub const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRole {
    Client,
    Server,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportParameter {
    pub id: u64,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportParameterError {
    VarInt(VarIntError),
    Truncated,
    TooLarge,
    TooManyParameters,
    DuplicateId(u64),
    InvalidValue(u64),
    ForbiddenForRole(u64),
    MissingInitialSourceConnectionId,
}

impl From<VarIntError> for TransportParameterError {
    fn from(value: VarIntError) -> Self {
        Self::VarInt(value)
    }
}
impl core::fmt::Display for TransportParameterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::VarInt(error) => error.fmt(f),
            Self::Truncated => f.write_str("truncated QUIC transport parameter"),
            Self::TooLarge => f.write_str("QUIC transport parameter block exceeds its byte limit"),
            Self::TooManyParameters => f.write_str("too many QUIC transport parameters"),
            Self::DuplicateId(id) => write!(f, "duplicate QUIC transport parameter {id:#x}"),
            Self::InvalidValue(id) => write!(f, "invalid QUIC transport parameter value {id:#x}"),
            Self::ForbiddenForRole(id) => write!(
                f,
                "QUIC transport parameter {id:#x} is forbidden for this endpoint role"
            ),
            Self::MissingInitialSourceConnectionId => {
                f.write_str("initial_source_connection_id is required")
            }
        }
    }
}
impl std::error::Error for TransportParameterError {}

/// Decode a TLS QUIC transport-parameter extension body and apply RFC bounds.
pub fn decode_transport_parameters(
    input: &[u8],
    role: EndpointRole,
) -> Result<Vec<TransportParameter>, TransportParameterError> {
    if input.len() > MAX_TRANSPORT_PARAMETERS_BYTES {
        return Err(TransportParameterError::TooLarge);
    }
    let mut cursor = 0usize;
    let mut parameters = Vec::new();
    while cursor < input.len() {
        if parameters.len() >= MAX_TRANSPORT_PARAMETERS {
            return Err(TransportParameterError::TooManyParameters);
        }
        let (id, id_width) = decode_varint(
            input
                .get(cursor..)
                .ok_or(TransportParameterError::Truncated)?,
        )?;
        cursor = cursor
            .checked_add(id_width)
            .ok_or(TransportParameterError::Truncated)?;
        let (length, length_width) = decode_varint(
            input
                .get(cursor..)
                .ok_or(TransportParameterError::Truncated)?,
        )?;
        cursor = cursor
            .checked_add(length_width)
            .ok_or(TransportParameterError::Truncated)?;
        let length = usize::try_from(length).map_err(|_| TransportParameterError::TooLarge)?;
        let end = cursor
            .checked_add(length)
            .ok_or(TransportParameterError::TooLarge)?;
        let value = input
            .get(cursor..end)
            .ok_or(TransportParameterError::Truncated)?
            .to_vec();
        cursor = end;
        if parameters
            .iter()
            .any(|parameter: &TransportParameter| parameter.id == id)
        {
            return Err(TransportParameterError::DuplicateId(id));
        }
        validate_parameter(id, &value, role)?;
        parameters.push(TransportParameter { id, value });
    }
    if !parameters
        .iter()
        .any(|parameter| parameter.id == TP_INITIAL_SOURCE_CONNECTION_ID)
    {
        return Err(TransportParameterError::MissingInitialSourceConnectionId);
    }
    Ok(parameters)
}

/// Bind transport-parameter connection IDs to the values from the authenticated
/// packet/TLS handshake context. Pass `None` when no Retry packet was used.
pub fn validate_connection_id_bindings(
    parameters: &[TransportParameter],
    expected_initial_source_connection_id: &[u8],
    expected_original_destination_connection_id: Option<&[u8]>,
    expected_retry_source_connection_id: Option<&[u8]>,
) -> Result<(), TransportParameterError> {
    for (id, expected) in [
        (
            TP_INITIAL_SOURCE_CONNECTION_ID,
            Some(expected_initial_source_connection_id),
        ),
        (
            TP_ORIGINAL_DESTINATION_CONNECTION_ID,
            expected_original_destination_connection_id,
        ),
        (
            TP_RETRY_SOURCE_CONNECTION_ID,
            expected_retry_source_connection_id,
        ),
    ] {
        let actual = parameters
            .iter()
            .find(|parameter| parameter.id == id)
            .map(|parameter| parameter.value.as_slice());
        if actual != expected {
            return Err(TransportParameterError::InvalidValue(id));
        }
    }
    Ok(())
}

/// Encode a validated parameter set using shortest-form QUIC varints.
pub fn encode_transport_parameters(
    parameters: &[TransportParameter],
    role: EndpointRole,
) -> Result<Vec<u8>, TransportParameterError> {
    if parameters.len() > MAX_TRANSPORT_PARAMETERS {
        return Err(TransportParameterError::TooManyParameters);
    }
    let mut output = Vec::new();
    for (index, parameter) in parameters.iter().enumerate() {
        if parameters[..index]
            .iter()
            .any(|prior| prior.id == parameter.id)
        {
            return Err(TransportParameterError::DuplicateId(parameter.id));
        }
        validate_parameter(parameter.id, &parameter.value, role)?;
        append_varint(&mut output, parameter.id)?;
        append_varint(&mut output, parameter.value.len() as u64)?;
        output.extend_from_slice(&parameter.value);
        if output.len() > MAX_TRANSPORT_PARAMETERS_BYTES {
            return Err(TransportParameterError::TooLarge);
        }
    }
    if !parameters
        .iter()
        .any(|parameter| parameter.id == TP_INITIAL_SOURCE_CONNECTION_ID)
    {
        return Err(TransportParameterError::MissingInitialSourceConnectionId);
    }
    Ok(output)
}

fn validate_parameter(
    id: u64,
    value: &[u8],
    role: EndpointRole,
) -> Result<(), TransportParameterError> {
    if role == EndpointRole::Client
        && matches!(
            id,
            TP_ORIGINAL_DESTINATION_CONNECTION_ID
                | TP_STATELESS_RESET_TOKEN
                | TP_PREFERRED_ADDRESS
                | TP_RETRY_SOURCE_CONNECTION_ID
        )
    {
        return Err(TransportParameterError::ForbiddenForRole(id));
    }
    match id {
        TP_ORIGINAL_DESTINATION_CONNECTION_ID
        | TP_INITIAL_SOURCE_CONNECTION_ID
        | TP_RETRY_SOURCE_CONNECTION_ID => {
            if value.len() > MAX_QUIC_CID_LEN {
                return Err(TransportParameterError::InvalidValue(id));
            }
        }
        TP_STATELESS_RESET_TOKEN => {
            if role != EndpointRole::Server || value.len() != 16 {
                return Err(TransportParameterError::InvalidValue(id));
            }
        }
        TP_PREFERRED_ADDRESS => validate_preferred_address(id, value)?,
        TP_DISABLE_ACTIVE_MIGRATION => {
            if !value.is_empty() {
                return Err(TransportParameterError::InvalidValue(id));
            }
        }
        TP_MAX_IDLE_TIMEOUT
        | TP_INITIAL_MAX_DATA
        | TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL
        | TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE
        | TP_INITIAL_MAX_STREAM_DATA_UNI
        | TP_INITIAL_MAX_STREAMS_BIDI
        | TP_INITIAL_MAX_STREAMS_UNI
        | TP_ACK_DELAY_EXPONENT
        | TP_MAX_ACK_DELAY
        | TP_MAX_UDP_PAYLOAD_SIZE
        | TP_ACTIVE_CONNECTION_ID_LIMIT
        | TP_MAX_DATAGRAM_FRAME_SIZE => {
            let integer = decode_parameter_integer(id, value)?;
            match id {
                TP_MAX_UDP_PAYLOAD_SIZE if !(1200..=MAX_QUIC_UDP_PAYLOAD).contains(&integer) => {
                    return Err(TransportParameterError::InvalidValue(id))
                }
                TP_ACK_DELAY_EXPONENT if integer > MAX_ACK_DELAY_EXPONENT => {
                    return Err(TransportParameterError::InvalidValue(id))
                }
                TP_MAX_ACK_DELAY if integer > MAX_ACK_DELAY => {
                    return Err(TransportParameterError::InvalidValue(id))
                }
                TP_ACTIVE_CONNECTION_ID_LIMIT if integer < MIN_ACTIVE_CONNECTION_ID_LIMIT => {
                    return Err(TransportParameterError::InvalidValue(id))
                }
                TP_INITIAL_MAX_STREAMS_BIDI | TP_INITIAL_MAX_STREAMS_UNI if integer > (1 << 60) => {
                    return Err(TransportParameterError::InvalidValue(id))
                }
                _ => {}
            }
        }
        // Extension parameters are opaque, but remain bounded by the extension
        // body's global limit and are still subject to duplicate-ID rejection.
        _ => {}
    }
    Ok(())
}

fn decode_parameter_integer(id: u64, value: &[u8]) -> Result<u64, TransportParameterError> {
    let (integer, used) =
        decode_varint(value).map_err(|_| TransportParameterError::InvalidValue(id))?;
    if used != value.len() {
        return Err(TransportParameterError::InvalidValue(id));
    }
    Ok(integer)
}

fn validate_preferred_address(id: u64, value: &[u8]) -> Result<(), TransportParameterError> {
    if value.len() < 41 {
        return Err(TransportParameterError::InvalidValue(id));
    }
    let cid_length = usize::from(value[24]);
    if cid_length > MAX_QUIC_CID_LEN || value.len() != 41 + cid_length {
        return Err(TransportParameterError::InvalidValue(id));
    }
    Ok(())
}

fn append_varint(output: &mut Vec<u8>, value: u64) -> Result<(), VarIntError> {
    let width = varint_width(value)?;
    let start = output.len();
    output.resize(
        start
            .checked_add(width)
            .ok_or(VarIntError::ValueOutOfRange)?,
        0,
    );
    encode_varint(value, &mut output[start..])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(value: &[u8]) -> TransportParameter {
        TransportParameter {
            id: TP_INITIAL_SOURCE_CONNECTION_ID,
            value: value.to_vec(),
        }
    }
    fn integer(id: u64, value: u64) -> TransportParameter {
        let mut encoded = [0; 8];
        let length = encode_varint(value, &mut encoded).unwrap();
        TransportParameter {
            id,
            value: encoded[..length].to_vec(),
        }
    }

    #[test]
    fn transport_parameters_round_trip_role_and_bounds() {
        let client = vec![
            cid(&[1, 2, 3]),
            integer(TP_MAX_UDP_PAYLOAD_SIZE, 1200),
            integer(TP_INITIAL_MAX_DATA, 1 << 20),
            TransportParameter {
                id: 0x173e,
                value: vec![0xa5, 0x5a],
            },
        ];
        let encoded = encode_transport_parameters(&client, EndpointRole::Client).unwrap();
        assert_eq!(
            decode_transport_parameters(&encoded, EndpointRole::Client).unwrap(),
            client
        );
        assert_eq!(
            decode_transport_parameters(&encoded, EndpointRole::Server).unwrap(),
            client
        );
        assert_eq!(
            validate_connection_id_bindings(&client, &[1, 2, 3], None, None),
            Ok(())
        );
        assert_eq!(
            validate_connection_id_bindings(&client, &[1, 2, 4], None, None),
            Err(TransportParameterError::InvalidValue(
                TP_INITIAL_SOURCE_CONNECTION_ID
            ))
        );

        let server = vec![
            cid(&[9]),
            TransportParameter {
                id: TP_STATELESS_RESET_TOKEN,
                value: vec![7; 16],
            },
            integer(TP_ACTIVE_CONNECTION_ID_LIMIT, 2),
        ];
        assert_eq!(
            decode_transport_parameters(
                &encode_transport_parameters(&server, EndpointRole::Server).unwrap(),
                EndpointRole::Server
            )
            .unwrap(),
            server
        );
        assert_eq!(
            encode_transport_parameters(&server, EndpointRole::Client),
            Err(TransportParameterError::ForbiddenForRole(
                TP_STATELESS_RESET_TOKEN
            ))
        );
    }

    #[test]
    fn transport_parameters_reject_duplicates_truncation_and_invalid_known_values() {
        let duplicate = [0x0f, 0, 0x0f, 0];
        assert_eq!(
            decode_transport_parameters(&duplicate, EndpointRole::Client),
            Err(TransportParameterError::DuplicateId(
                TP_INITIAL_SOURCE_CONNECTION_ID
            ))
        );
        assert_eq!(
            decode_transport_parameters(&[0x0f, 3, 1], EndpointRole::Client),
            Err(TransportParameterError::Truncated)
        );
        assert_eq!(
            decode_transport_parameters(&[0x0f, 0, 0x03, 1, 0x04], EndpointRole::Client),
            Err(TransportParameterError::InvalidValue(
                TP_MAX_UDP_PAYLOAD_SIZE
            ))
        );
        assert_eq!(
            decode_transport_parameters(&[0x0f, 0, 0x0e, 1, 1], EndpointRole::Client),
            Err(TransportParameterError::InvalidValue(
                TP_ACTIVE_CONNECTION_ID_LIMIT
            ))
        );
        assert_eq!(
            decode_transport_parameters(&[0x0f, 0, 0x0c, 1, 0], EndpointRole::Client),
            Err(TransportParameterError::InvalidValue(
                TP_DISABLE_ACTIVE_MIGRATION
            ))
        );
        assert_eq!(
            decode_transport_parameters(&[], EndpointRole::Client),
            Err(TransportParameterError::MissingInitialSourceConnectionId)
        );
    }

    #[test]
    fn transport_parameters_enforce_role_and_block_limits() {
        let server_only = [0x0f, 0, 0x00, 0];
        assert_eq!(
            decode_transport_parameters(&server_only, EndpointRole::Client),
            Err(TransportParameterError::ForbiddenForRole(
                TP_ORIGINAL_DESTINATION_CONNECTION_ID
            ))
        );
        assert_eq!(
            decode_transport_parameters(
                &vec![0; MAX_TRANSPORT_PARAMETERS_BYTES + 1],
                EndpointRole::Client
            ),
            Err(TransportParameterError::TooLarge)
        );
        let too_many = (0..=MAX_TRANSPORT_PARAMETERS)
            .map(|id| TransportParameter {
                id: 0x100 + id as u64,
                value: vec![],
            })
            .chain([cid(&[])])
            .collect::<Vec<_>>();
        assert_eq!(
            encode_transport_parameters(&too_many, EndpointRole::Client),
            Err(TransportParameterError::TooManyParameters)
        );
    }
}
