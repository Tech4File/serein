//! First-party MOQT draft-22 message codecs and bounded session primitives.
//!
//! This wire layer implements MOQT `vi64`, common control framing, SETUP,
//! GOAWAY, SUBSCRIBE and PUBLISH codecs, and a bounded Track Alias registry.
//! It does not create QUIC or WebTransport request streams, negotiate TLS,
//! authorize calls/tracks, or relay media.
//! Unknown SETUP options are preserved (including duplicates) as required for
//! forward compatibility. Known single-instance options are duplicate-checked.

use std::collections::{HashMap, VecDeque};

pub const DRAFT_NUMBER: u64 = 22;
pub const MAX_MOQT_VARINT: u64 = u64::MAX;
/// Draft-specific ALPN. A transport adapter must negotiate this exact value;
/// this codec never silently falls back to another MoQT draft.
pub const DRAFT_22_ALPN: &[u8] = b"moqt-22";
pub const SETUP_MESSAGE_TYPE: u64 = 0x2f00;
pub const GOAWAY_MESSAGE_TYPE: u64 = 0x10;
pub const SUBSCRIBE_MESSAGE_TYPE: u64 = 0x03;
pub const PUBLISH_MESSAGE_TYPE: u64 = 0x1d;
pub const SUBSCRIBE_OK_MESSAGE_TYPE: u64 = 0x04;
pub const REQUEST_ERROR_MESSAGE_TYPE: u64 = 0x05;
pub const REQUEST_OK_MESSAGE_TYPE: u64 = 0x07;
pub const MAX_REQUEST_ERROR_REASON_BYTES: usize = 1024;
pub const MAX_TRACK_NAMESPACE_FIELDS: usize = 32;
pub const MAX_FULL_TRACK_NAME_BYTES: usize = 4096;
pub const MAX_TRACK_PARAMETERS: usize = 256;
pub const MAX_TRACK_ALIASES_PER_SESSION: usize = 256;
pub const MAX_NEW_SESSION_URI_BYTES: usize = 8192;
pub const MAX_MESSAGE_BODY_BYTES: usize = u16::MAX as usize;
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 9 + 2 + MAX_MESSAGE_BODY_BYTES;
pub const MAX_CONTROL_STREAM_BUFFER_BYTES: usize = 1024 * 1024;
pub const MAX_QUEUED_CONTROL_MESSAGES: usize = 64;
/// A 65,535-byte SETUP body can encode at most 32,767 minimum-size options.
pub const MAX_SETUP_OPTIONS: usize = u16::MAX as usize / 2;
pub const MAX_SETUP_OPTION_VALUE_BYTES: usize = u16::MAX as usize;

pub const SETUP_OPTION_PATH: u64 = 0x01;
pub const SETUP_OPTION_AUTHORIZATION_TOKEN: u64 = 0x03;
pub const SETUP_OPTION_MAX_AUTH_TOKEN_CACHE_SIZE: u64 = 0x04;
pub const SETUP_OPTION_AUTHORITY: u64 = 0x05;
pub const SETUP_OPTION_MAX_FILTER_RANGES: u64 = 0x06;
pub const SETUP_OPTION_IMPLEMENTATION: u64 = 0x07;
pub const SETUP_OPTION_MAX_REQUEST_UPDATES: u64 = 0x08;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoqtError {
    Truncated,
    InvalidVarInt,
    UnsupportedMessageType,
    MessageTooLarge,
    LengthMismatch,
    TooManyOptions,
    InvalidOptionValue,
    DuplicateKnownOption,
    OptionTypeOverflow,
    TrailingBytes,
    ControlBufferLimit,
    ControlQueueLimit,
    DecoderFailed,
    UnsupportedAlpn,
    SetupRequired,
    DuplicateLocalSetup,
    DuplicateSetup,
    DuplicateGoAway,
    InvalidGoAway,
    SetupRoleViolation,
    SessionClosed,
    InvalidTrackName,
    InvalidTrackParameters,
    TrackAliasCollision,
    UnknownTrackAlias,
    TrackAliasLimit,
}

impl core::fmt::Display for MoqtError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated MOQT message"),
            Self::InvalidVarInt => f.write_str("invalid MOQT variable-length integer"),
            Self::UnsupportedMessageType => f.write_str("unsupported MOQT message type"),
            Self::MessageTooLarge => f.write_str("MOQT message exceeds the configured bound"),
            Self::LengthMismatch => f.write_str("MOQT message length does not match its body"),
            Self::TooManyOptions => f.write_str("MOQT SETUP option count exceeds the limit"),
            Self::InvalidOptionValue => f.write_str("MOQT SETUP option has the wrong value form"),
            Self::DuplicateKnownOption => {
                f.write_str("duplicate single-instance MOQT SETUP option")
            }
            Self::OptionTypeOverflow => f.write_str("MOQT delta-encoded option type overflow"),
            Self::TrailingBytes => f.write_str("trailing bytes after a complete MOQT message"),
            Self::ControlBufferLimit => f.write_str("MOQT control-stream buffer limit exceeded"),
            Self::ControlQueueLimit => f.write_str("MOQT control-message queue limit exceeded"),
            Self::DecoderFailed => f.write_str("MOQT control-stream decoder is failed closed"),
            Self::UnsupportedAlpn => f.write_str("negotiated ALPN is not the pinned MOQT draft"),
            Self::SetupRequired => f.write_str("MOQT SETUP must be the first control message"),
            Self::DuplicateLocalSetup => f.write_str("local MOQT SETUP was already sent"),
            Self::DuplicateSetup => f.write_str("peer sent more than one MOQT SETUP"),
            Self::DuplicateGoAway => f.write_str("peer sent more than one MOQT GOAWAY"),
            Self::InvalidGoAway => {
                f.write_str("MOQT GOAWAY is invalid for this endpoint role or encoding")
            }
            Self::SetupRoleViolation => {
                f.write_str("MOQT SETUP option is invalid for this endpoint role")
            }
            Self::SessionClosed => f.write_str("MOQT control session is closed"),
            Self::InvalidTrackName => f.write_str("invalid or oversized MOQT full track name"),
            Self::InvalidTrackParameters => {
                f.write_str("invalid or oversized MOQT track parameters")
            }
            Self::TrackAliasCollision => {
                f.write_str("MOQT track alias is already bound to another track")
            }
            Self::UnknownTrackAlias => {
                f.write_str("MOQT object references an unregistered track alias")
            }
            Self::TrackAliasLimit => f.write_str("MOQT session track-alias limit exceeded"),
        }
    }
}

impl std::error::Error for MoqtError {}

/// A draft-22 Key-Value-Pair value. Even option types carry an integer value;
/// odd option types carry a length-prefixed byte string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetupValue {
    Integer(u64),
    Bytes(Vec<u8>),
}

/// A SETUP option. `option_type` is the absolute option type after decoding
/// draft-22 delta encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupOption {
    pub option_type: u64,
    pub value: SetupValue,
}

impl SetupOption {
    pub fn integer(option_type: u64, value: u64) -> Result<Self, MoqtError> {
        if option_type > MAX_MOQT_VARINT || option_type & 1 != 0 || value > MAX_MOQT_VARINT {
            return Err(MoqtError::InvalidOptionValue);
        }
        Ok(Self {
            option_type,
            value: SetupValue::Integer(value),
        })
    }

    pub fn bytes(option_type: u64, value: impl Into<Vec<u8>>) -> Result<Self, MoqtError> {
        let value = value.into();
        if option_type > MAX_MOQT_VARINT
            || option_type & 1 == 0
            || value.len() > MAX_SETUP_OPTION_VALUE_BYTES
        {
            return Err(MoqtError::InvalidOptionValue);
        }
        Ok(Self {
            option_type,
            value: SetupValue::Bytes(value),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupMessage {
    pub options: Vec<SetupOption>,
}

impl SetupMessage {
    pub fn new(options: Vec<SetupOption>) -> Result<Self, MoqtError> {
        let value = Self { options };
        value.validate()?;
        Ok(value)
    }

    /// Serialize one complete draft-22 SETUP control message. Message Length is
    /// the draft's fixed 16-bit network-order field; option values use the
    /// draft's delta-encoded Key-Value-Pair representation.
    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        self.validate()?;
        let mut body = Vec::new();
        let mut previous_type = 0_u64;
        for option in &self.options {
            if option.option_type < previous_type {
                return Err(MoqtError::InvalidOptionValue);
            }
            let delta = option.option_type - previous_type;
            append_varint(&mut body, delta)?;
            match (&option.value, option.option_type & 1) {
                (SetupValue::Integer(value), 0) => append_varint(&mut body, *value)?,
                (SetupValue::Bytes(bytes), 1) if bytes.len() <= MAX_SETUP_OPTION_VALUE_BYTES => {
                    append_varint(&mut body, bytes.len() as u64)?;
                    body.extend_from_slice(bytes);
                }
                _ => return Err(MoqtError::InvalidOptionValue),
            }
            previous_type = option.option_type;
            if body.len() > MAX_MESSAGE_BODY_BYTES {
                return Err(MoqtError::MessageTooLarge);
            }
        }
        let mut out = Vec::with_capacity(3 + body.len() + 2);
        append_varint(&mut out, SETUP_MESSAGE_TYPE)?;
        let length = u16::try_from(body.len()).map_err(|_| MoqtError::MessageTooLarge)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode exactly one SETUP message from a complete control-stream chunk.
    /// Unknown options are kept intact; duplicate unknown options are allowed.
    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (message_type, type_len) = read_varint(input)?;
        if message_type != SETUP_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        if input.len() < type_len + 2 {
            return Err(MoqtError::Truncated);
        }
        let body_len = u16::from_be_bytes([input[type_len], input[type_len + 1]]) as usize;
        if body_len > MAX_MESSAGE_BODY_BYTES {
            return Err(MoqtError::MessageTooLarge);
        }
        let body_start = type_len + 2;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or(MoqtError::MessageTooLarge)?;
        if input.len() < body_end {
            return Err(MoqtError::Truncated);
        }
        if input.len() != body_end {
            return Err(MoqtError::TrailingBytes);
        }
        Self::decode_body(&input[body_start..body_end])
    }

    /// Decode the option sequence after the common control-message envelope
    /// has already been checked by `ControlStreamDecoder`.
    pub fn decode_body(body: &[u8]) -> Result<Self, MoqtError> {
        if body.len() > MAX_MESSAGE_BODY_BYTES {
            return Err(MoqtError::MessageTooLarge);
        }
        let mut offset = 0;
        let mut previous_type = 0_u64;
        let mut options = Vec::new();
        while offset < body.len() {
            if options.len() >= MAX_SETUP_OPTIONS {
                return Err(MoqtError::TooManyOptions);
            }
            let (delta, used) = read_varint(&body[offset..])?;
            offset += used;
            let option_type = previous_type
                .checked_add(delta)
                .ok_or(MoqtError::OptionTypeOverflow)?;
            if option_type > MAX_MOQT_VARINT {
                return Err(MoqtError::OptionTypeOverflow);
            }
            let value = if option_type & 1 == 0 {
                let (value, used) = read_varint(&body[offset..])?;
                offset += used;
                SetupValue::Integer(value)
            } else {
                let (length, used) = read_varint(&body[offset..])?;
                offset += used;
                let length = usize::try_from(length).map_err(|_| MoqtError::MessageTooLarge)?;
                if length > MAX_SETUP_OPTION_VALUE_BYTES {
                    return Err(MoqtError::MessageTooLarge);
                }
                let end = offset
                    .checked_add(length)
                    .ok_or(MoqtError::MessageTooLarge)?;
                if end > body.len() {
                    return Err(MoqtError::Truncated);
                }
                let bytes = body[offset..end].to_vec();
                offset = end;
                SetupValue::Bytes(bytes)
            };
            options.push(SetupOption { option_type, value });
            previous_type = option_type;
        }
        Self::new(options)
    }

    fn validate(&self) -> Result<(), MoqtError> {
        if self.options.len() > MAX_SETUP_OPTIONS {
            return Err(MoqtError::TooManyOptions);
        }
        let mut previous_type = None;
        for option in &self.options {
            if option.option_type > MAX_MOQT_VARINT {
                return Err(MoqtError::InvalidOptionValue);
            }
            if let Some(previous) = previous_type {
                if option.option_type < previous {
                    return Err(MoqtError::InvalidOptionValue);
                }
            }
            match (&option.value, option.option_type & 1) {
                (SetupValue::Integer(value), 0) if *value <= MAX_MOQT_VARINT => {}
                (SetupValue::Bytes(value), 1) if value.len() <= MAX_SETUP_OPTION_VALUE_BYTES => {}
                _ => return Err(MoqtError::InvalidOptionValue),
            }
            previous_type = Some(option.option_type);
        }
        // Draft-22 option 0x03 explicitly permits one or more auth tokens.
        // Other recognized options are single-instance. Unknown duplicates are
        // preserved because receivers MUST allow them for forward compatibility.
        for (index, option) in self.options.iter().enumerate() {
            if is_known_single_instance(option.option_type)
                && self.options[index + 1..]
                    .iter()
                    .any(|other| other.option_type == option.option_type)
            {
                return Err(MoqtError::DuplicateKnownOption);
            }
        }
        Ok(())
    }
}

fn is_known_single_instance(option_type: u64) -> bool {
    matches!(
        option_type,
        SETUP_OPTION_PATH
            | SETUP_OPTION_MAX_AUTH_TOKEN_CACHE_SIZE
            | SETUP_OPTION_AUTHORITY
            | SETUP_OPTION_MAX_FILTER_RANGES
            | SETUP_OPTION_IMPLEMENTATION
            | SETUP_OPTION_MAX_REQUEST_UPDATES
    )
}

/// Draft-22 graceful session-drain message. URI bytes are preserved exactly;
/// application policy must validate and authorize any migration target before
/// opening a replacement connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoAwayMessage {
    pub new_session_uri: Vec<u8>,
    pub timeout_ms: u64,
}

impl GoAwayMessage {
    pub fn new(new_session_uri: Vec<u8>, timeout_ms: u64) -> Result<Self, MoqtError> {
        if new_session_uri.len() > MAX_NEW_SESSION_URI_BYTES
            || new_session_uri.iter().any(|byte| !byte.is_ascii_graphic())
            || timeout_ms > MAX_MOQT_VARINT
        {
            return Err(MoqtError::InvalidGoAway);
        }
        Ok(Self {
            new_session_uri,
            timeout_ms,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        let checked = Self::new(self.new_session_uri.clone(), self.timeout_ms)?;
        let mut body = Vec::new();
        append_varint(&mut body, checked.new_session_uri.len() as u64)?;
        body.extend_from_slice(&checked.new_session_uri);
        append_varint(&mut body, checked.timeout_ms)?;
        encode_control_message(GOAWAY_MESSAGE_TYPE, &body)
    }

    pub fn decode_body(body: &[u8]) -> Result<Self, MoqtError> {
        let (uri_len, used) = read_varint(body)?;
        let uri_len = usize::try_from(uri_len).map_err(|_| MoqtError::InvalidGoAway)?;
        if uri_len > MAX_NEW_SESSION_URI_BYTES {
            return Err(MoqtError::InvalidGoAway);
        }
        let uri_end = used.checked_add(uri_len).ok_or(MoqtError::InvalidGoAway)?;
        if uri_end > body.len() {
            return Err(MoqtError::Truncated);
        }
        let (timeout_ms, timeout_len) = read_varint(&body[uri_end..])?;
        if uri_end + timeout_len != body.len() {
            return Err(MoqtError::TrailingBytes);
        }
        Self::new(body[used..uri_end].to_vec(), timeout_ms)
    }
}

/// A complete draft-22 Full Track Name. Namespace fields are opaque bytes;
/// applications must apply their own canonical naming and authorization rules.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FullTrackName {
    pub namespace: Vec<Vec<u8>>,
    pub name: Vec<u8>,
}

impl FullTrackName {
    pub fn new(namespace: Vec<Vec<u8>>, name: Vec<u8>) -> Result<Self, MoqtError> {
        let value = Self { namespace, name };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), MoqtError> {
        if self.namespace.len() > MAX_TRACK_NAMESPACE_FIELDS
            || self.namespace.iter().any(Vec::is_empty)
        {
            return Err(MoqtError::InvalidTrackName);
        }
        let full_len = self
            .namespace
            .iter()
            .try_fold(self.name.len(), |sum, field| sum.checked_add(field.len()))
            .ok_or(MoqtError::InvalidTrackName)?;
        if full_len > MAX_FULL_TRACK_NAME_BYTES {
            return Err(MoqtError::InvalidTrackName);
        }
        Ok(())
    }
}

/// Draft-22 Key-Value-Pair used for request parameters and track properties.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrackValue {
    Integer(u64),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackParameter {
    pub parameter_type: u64,
    pub value: TrackValue,
}

impl TrackParameter {
    pub fn integer(parameter_type: u64, value: u64) -> Result<Self, MoqtError> {
        if parameter_type > MAX_MOQT_VARINT || value > MAX_MOQT_VARINT || parameter_type & 1 != 0 {
            return Err(MoqtError::InvalidTrackParameters);
        }
        Ok(Self {
            parameter_type,
            value: TrackValue::Integer(value),
        })
    }

    pub fn bytes(parameter_type: u64, value: impl Into<Vec<u8>>) -> Result<Self, MoqtError> {
        let value = value.into();
        if parameter_type > MAX_MOQT_VARINT
            || parameter_type & 1 == 0
            || value.len() > MAX_SETUP_OPTION_VALUE_BYTES
        {
            return Err(MoqtError::InvalidTrackParameters);
        }
        Ok(Self {
            parameter_type,
            value: TrackValue::Bytes(value),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscribeMessage {
    pub request_id: u64,
    pub track: FullTrackName,
    pub parameters: Vec<TrackParameter>,
}

impl SubscribeMessage {
    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        validate_track_parameters(&self.parameters)?;
        if self.request_id > MAX_MOQT_VARINT {
            return Err(MoqtError::InvalidTrackParameters);
        }
        let mut body = Vec::new();
        append_varint(&mut body, self.request_id)?;
        encode_full_track_name(&self.track, &mut body)?;
        encode_track_parameters(&self.parameters, &mut body)?;
        encode_control_message(SUBSCRIBE_MESSAGE_TYPE, &body)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, body) = decode_control_message(input)?;
        if kind != SUBSCRIBE_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        let mut offset = 0;
        let request_id = read_varint_at(body, &mut offset)?;
        let track = decode_full_track_name(body, &mut offset)?;
        let parameters = decode_track_parameters(body, &mut offset, None)?;
        if offset != body.len() {
            return Err(MoqtError::TrailingBytes);
        }
        Ok(Self {
            request_id,
            track,
            parameters,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishMessage {
    pub request_id: u64,
    pub track: FullTrackName,
    pub track_alias: u64,
    pub parameters: Vec<TrackParameter>,
    pub properties: Vec<TrackParameter>,
}

impl PublishMessage {
    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        validate_track_parameters(&self.parameters)?;
        validate_track_parameters(&self.properties)?;
        if self.request_id > MAX_MOQT_VARINT || self.track_alias > MAX_MOQT_VARINT {
            return Err(MoqtError::InvalidTrackParameters);
        }
        let mut body = Vec::new();
        append_varint(&mut body, self.request_id)?;
        encode_full_track_name(&self.track, &mut body)?;
        append_varint(&mut body, self.track_alias)?;
        encode_track_parameters(&self.parameters, &mut body)?;
        encode_track_parameter_values(&self.properties, &mut body)?;
        encode_control_message(PUBLISH_MESSAGE_TYPE, &body)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, body) = decode_control_message(input)?;
        if kind != PUBLISH_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        let mut offset = 0;
        let request_id = read_varint_at(body, &mut offset)?;
        let track = decode_full_track_name(body, &mut offset)?;
        let track_alias = read_varint_at(body, &mut offset)?;
        let parameters = decode_track_parameters(body, &mut offset, None)?;
        let properties = decode_track_parameters(body, &mut offset, Some(MAX_TRACK_PARAMETERS))?;
        Ok(Self {
            request_id,
            track,
            track_alias,
            parameters,
            properties,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    Subscribe,
    Publish,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscribeOkMessage {
    pub track_alias: u64,
    pub parameters: Vec<TrackParameter>,
    pub properties: Vec<TrackParameter>,
}

impl SubscribeOkMessage {
    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        validate_track_parameters(&self.parameters)?;
        validate_track_parameters(&self.properties)?;
        let mut body = Vec::new();
        append_varint(&mut body, self.track_alias)?;
        encode_track_parameters(&self.parameters, &mut body)?;
        encode_track_parameter_values(&self.properties, &mut body)?;
        encode_control_message(SUBSCRIBE_OK_MESSAGE_TYPE, &body)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, body) = decode_control_message(input)?;
        if kind != SUBSCRIBE_OK_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        let mut offset = 0;
        let track_alias = read_varint_at(body, &mut offset)?;
        let parameters = decode_track_parameters(body, &mut offset, None)?;
        let properties = decode_track_parameters(body, &mut offset, Some(MAX_TRACK_PARAMETERS))?;
        Ok(Self {
            track_alias,
            parameters,
            properties,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestOkMessage {
    pub parameters: Vec<TrackParameter>,
    pub properties: Vec<TrackParameter>,
}

impl RequestOkMessage {
    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        validate_track_parameters(&self.parameters)?;
        validate_track_parameters(&self.properties)?;
        let mut body = Vec::new();
        encode_track_parameters(&self.parameters, &mut body)?;
        encode_track_parameter_values(&self.properties, &mut body)?;
        encode_control_message(REQUEST_OK_MESSAGE_TYPE, &body)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, body) = decode_control_message(input)?;
        if kind != REQUEST_OK_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        let mut offset = 0;
        let parameters = decode_track_parameters(body, &mut offset, None)?;
        let properties = decode_track_parameters(body, &mut offset, Some(MAX_TRACK_PARAMETERS))?;
        Ok(Self {
            parameters,
            properties,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestErrorMessage {
    pub error_code: u64,
    /// Draft-22 wire value: minimum retry delay in milliseconds plus one;
    /// zero means the request SHOULD NOT be retried.
    pub retry_interval: u64,
    pub reason: String,
}

impl RequestErrorMessage {
    pub fn new(error_code: u64, retry_interval: u64, reason: String) -> Result<Self, MoqtError> {
        if reason.len() > MAX_REQUEST_ERROR_REASON_BYTES || !reason.is_char_boundary(reason.len()) {
            return Err(MoqtError::InvalidTrackParameters);
        }
        Ok(Self {
            error_code,
            retry_interval,
            reason,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, MoqtError> {
        let checked = Self::new(self.error_code, self.retry_interval, self.reason.clone())?;
        let mut body = Vec::new();
        append_varint(&mut body, checked.error_code)?;
        append_varint(&mut body, checked.retry_interval)?;
        append_varint(&mut body, checked.reason.len() as u64)?;
        body.extend_from_slice(checked.reason.as_bytes());
        encode_control_message(REQUEST_ERROR_MESSAGE_TYPE, &body)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, body) = decode_control_message(input)?;
        if kind != REQUEST_ERROR_MESSAGE_TYPE {
            return Err(MoqtError::UnsupportedMessageType);
        }
        let mut offset = 0;
        let error_code = read_varint_at(body, &mut offset)?;
        let retry_interval = read_varint_at(body, &mut offset)?;
        let reason_len = usize::try_from(read_varint_at(body, &mut offset)?)
            .map_err(|_| MoqtError::InvalidTrackParameters)?;
        if reason_len > MAX_REQUEST_ERROR_REASON_BYTES {
            return Err(MoqtError::InvalidTrackParameters);
        }
        let bytes = take_bytes(body, &mut offset, reason_len)?;
        if offset != body.len() {
            return Err(MoqtError::TrailingBytes);
        }
        let reason = core::str::from_utf8(bytes)
            .map_err(|_| MoqtError::InvalidTrackParameters)?
            .to_owned();
        Self::new(error_code, retry_interval, reason)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestResponse {
    SubscribeOk(SubscribeOkMessage),
    PublishOk(RequestOkMessage),
    Error(RequestErrorMessage),
}

impl RequestResponse {
    pub fn encode_for(&self, request_kind: RequestKind) -> Result<Vec<u8>, MoqtError> {
        match (request_kind, self) {
            (RequestKind::Subscribe, Self::SubscribeOk(message)) => message.encode(),
            (RequestKind::Publish, Self::PublishOk(message)) => message.encode(),
            (_, Self::Error(message)) => message.encode(),
            _ => Err(MoqtError::UnsupportedMessageType),
        }
    }

    pub fn decode_for(request_kind: RequestKind, input: &[u8]) -> Result<Self, MoqtError> {
        let (kind, _) = decode_control_message(input)?;
        if kind == REQUEST_ERROR_MESSAGE_TYPE {
            return Ok(Self::Error(RequestErrorMessage::decode(input)?));
        }
        match (request_kind, kind) {
            (RequestKind::Subscribe, SUBSCRIBE_OK_MESSAGE_TYPE) => {
                Ok(Self::SubscribeOk(SubscribeOkMessage::decode(input)?))
            }
            (RequestKind::Publish, REQUEST_OK_MESSAGE_TYPE) => {
                Ok(Self::PublishOk(RequestOkMessage::decode(input)?))
            }
            _ => Err(MoqtError::UnsupportedMessageType),
        }
    }
}

/// Bounded session-local mapping from publisher-selected aliases to full names.
/// It rejects collisions and unknown aliases; authorization is deliberately
/// separate and must be checked before accepting a PUBLISH or routing objects.
#[derive(Default)]
pub struct TrackAliasRegistry {
    tracks: HashMap<u64, FullTrackName>,
}

impl TrackAliasRegistry {
    pub fn register(&mut self, alias: u64, track: FullTrackName) -> Result<(), MoqtError> {
        track.validate()?;
        if alias > MAX_MOQT_VARINT {
            return Err(MoqtError::InvalidTrackParameters);
        }
        if let Some(existing) = self.tracks.get(&alias) {
            return if existing == &track {
                Ok(())
            } else {
                Err(MoqtError::TrackAliasCollision)
            };
        }
        if self.tracks.len() >= MAX_TRACK_ALIASES_PER_SESSION {
            return Err(MoqtError::TrackAliasLimit);
        }
        self.tracks.insert(alias, track);
        Ok(())
    }

    pub fn resolve(&self, alias: u64) -> Result<&FullTrackName, MoqtError> {
        self.tracks.get(&alias).ok_or(MoqtError::UnknownTrackAlias)
    }

    pub fn remove(&mut self, alias: u64) -> Option<FullTrackName> {
        self.tracks.remove(&alias)
    }

    pub fn len(&self) -> usize {
        self.tracks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.tracks.is_empty()
    }
}

fn encode_full_track_name(track: &FullTrackName, out: &mut Vec<u8>) -> Result<(), MoqtError> {
    track.validate()?;
    append_varint(out, track.namespace.len() as u64)?;
    for field in &track.namespace {
        append_varint(out, field.len() as u64)?;
        out.extend_from_slice(field);
    }
    append_varint(out, track.name.len() as u64)?;
    out.extend_from_slice(&track.name);
    Ok(())
}

fn decode_full_track_name(input: &[u8], offset: &mut usize) -> Result<FullTrackName, MoqtError> {
    let count =
        usize::try_from(read_varint_at(input, offset)?).map_err(|_| MoqtError::InvalidTrackName)?;
    if count > MAX_TRACK_NAMESPACE_FIELDS {
        return Err(MoqtError::InvalidTrackName);
    }
    let mut namespace = Vec::with_capacity(count);
    let mut total = 0usize;
    for _ in 0..count {
        let len = usize::try_from(read_varint_at(input, offset)?)
            .map_err(|_| MoqtError::InvalidTrackName)?;
        if len == 0 {
            return Err(MoqtError::InvalidTrackName);
        }
        total = total.checked_add(len).ok_or(MoqtError::InvalidTrackName)?;
        if total > MAX_FULL_TRACK_NAME_BYTES {
            return Err(MoqtError::InvalidTrackName);
        }
        namespace.push(take_bytes(input, offset, len)?.to_vec());
    }
    let name_len =
        usize::try_from(read_varint_at(input, offset)?).map_err(|_| MoqtError::InvalidTrackName)?;
    total = total
        .checked_add(name_len)
        .ok_or(MoqtError::InvalidTrackName)?;
    if total > MAX_FULL_TRACK_NAME_BYTES {
        return Err(MoqtError::InvalidTrackName);
    }
    let name = take_bytes(input, offset, name_len)?.to_vec();
    FullTrackName::new(namespace, name)
}

fn validate_track_parameters(parameters: &[TrackParameter]) -> Result<(), MoqtError> {
    if parameters.len() > MAX_TRACK_PARAMETERS {
        return Err(MoqtError::InvalidTrackParameters);
    }
    let mut previous = 0u64;
    for (index, parameter) in parameters.iter().enumerate() {
        if parameter.parameter_type > MAX_MOQT_VARINT
            || (index > 0 && parameter.parameter_type < previous)
        {
            return Err(MoqtError::InvalidTrackParameters);
        }
        match (&parameter.value, parameter.parameter_type & 1) {
            (TrackValue::Integer(value), 0) if *value <= MAX_MOQT_VARINT => {}
            (TrackValue::Bytes(bytes), 1) if bytes.len() <= MAX_SETUP_OPTION_VALUE_BYTES => {}
            _ => return Err(MoqtError::InvalidTrackParameters),
        }
        previous = parameter.parameter_type;
    }
    Ok(())
}

fn encode_track_parameters(
    parameters: &[TrackParameter],
    out: &mut Vec<u8>,
) -> Result<(), MoqtError> {
    validate_track_parameters(parameters)?;
    append_varint(out, parameters.len() as u64)?;
    encode_track_parameter_values(parameters, out)
}

fn encode_track_parameter_values(
    parameters: &[TrackParameter],
    out: &mut Vec<u8>,
) -> Result<(), MoqtError> {
    validate_track_parameters(parameters)?;
    let mut previous = 0u64;
    for parameter in parameters {
        append_varint(out, parameter.parameter_type - previous)?;
        match (&parameter.value, parameter.parameter_type & 1) {
            (TrackValue::Integer(value), 0) => append_varint(out, *value)?,
            (TrackValue::Bytes(bytes), 1) => {
                append_varint(out, bytes.len() as u64)?;
                out.extend_from_slice(bytes);
            }
            _ => return Err(MoqtError::InvalidTrackParameters),
        }
        previous = parameter.parameter_type;
    }
    Ok(())
}

fn decode_track_parameters(
    input: &[u8],
    offset: &mut usize,
    expected: Option<usize>,
) -> Result<Vec<TrackParameter>, MoqtError> {
    let count = match expected {
        Some(maximum) => {
            let mut probe = *offset;
            let mut values = Vec::new();
            let mut previous = 0u64;
            while probe < input.len() {
                if values.len() >= maximum {
                    return Err(MoqtError::InvalidTrackParameters);
                }
                let delta = read_varint_at(input, &mut probe)?;
                let kind = previous
                    .checked_add(delta)
                    .ok_or(MoqtError::InvalidTrackParameters)?;
                let value = read_track_value(input, &mut probe, kind)?;
                values.push(TrackParameter {
                    parameter_type: kind,
                    value,
                });
                previous = kind;
            }
            *offset = probe;
            return Ok(values);
        }
        None => usize::try_from(read_varint_at(input, offset)?)
            .map_err(|_| MoqtError::InvalidTrackParameters)?,
    };
    if count > MAX_TRACK_PARAMETERS {
        return Err(MoqtError::InvalidTrackParameters);
    }
    let mut values = Vec::with_capacity(count);
    let mut previous = 0u64;
    for _ in 0..count {
        let delta = read_varint_at(input, offset)?;
        let kind = previous
            .checked_add(delta)
            .ok_or(MoqtError::InvalidTrackParameters)?;
        let value = read_track_value(input, offset, kind)?;
        values.push(TrackParameter {
            parameter_type: kind,
            value,
        });
        previous = kind;
    }
    Ok(values)
}

fn read_track_value(input: &[u8], offset: &mut usize, kind: u64) -> Result<TrackValue, MoqtError> {
    if kind & 1 == 0 {
        return Ok(TrackValue::Integer(read_varint_at(input, offset)?));
    }
    let len = usize::try_from(read_varint_at(input, offset)?)
        .map_err(|_| MoqtError::InvalidTrackParameters)?;
    if len > MAX_SETUP_OPTION_VALUE_BYTES {
        return Err(MoqtError::InvalidTrackParameters);
    }
    Ok(TrackValue::Bytes(take_bytes(input, offset, len)?.to_vec()))
}

fn read_varint_at(input: &[u8], offset: &mut usize) -> Result<u64, MoqtError> {
    let (value, used) = read_varint(input.get(*offset..).ok_or(MoqtError::Truncated)?)?;
    *offset = offset.checked_add(used).ok_or(MoqtError::Truncated)?;
    Ok(value)
}

fn take_bytes<'a>(input: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], MoqtError> {
    let end = offset.checked_add(len).ok_or(MoqtError::Truncated)?;
    let bytes = input.get(*offset..end).ok_or(MoqtError::Truncated)?;
    *offset = end;
    Ok(bytes)
}

/// Encode one draft-22 MOQT control-message envelope using MOQT `vi64` (not QUIC varints).
pub fn encode_control_message(message_type: u64, body: &[u8]) -> Result<Vec<u8>, MoqtError> {
    if body.len() > MAX_MESSAGE_BODY_BYTES {
        return Err(MoqtError::MessageTooLarge);
    }
    let mut wire = Vec::with_capacity(10 + body.len());
    append_varint(&mut wire, message_type)?;
    let length = u16::try_from(body.len()).map_err(|_| MoqtError::MessageTooLarge)?;
    wire.extend_from_slice(&length.to_be_bytes());
    wire.extend_from_slice(body);
    Ok(wire)
}

/// Owned control message emitted by the bounded stream decoder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlMessage {
    pub message_type: u64,
    pub body: Vec<u8>,
    /// Number of bytes consumed from the wire, including any non-minimal MOQT
    /// `vi64` representation accepted by the control-message parser.
    pub wire_len: usize,
}

/// Incremental decoder for the bidirectional MOQT control stream. It handles
/// split headers/bodies and coalesced messages while bounding all queued bytes
/// and the number of ready messages. A malformed complete message poisons the
/// decoder; callers must close the session rather than trying to resynchronize.
pub struct ControlStreamDecoder {
    pending: Vec<u8>,
    ready: VecDeque<ControlMessage>,
    buffered_bytes: usize,
    failed: bool,
}

impl Default for ControlStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlStreamDecoder {
    pub fn new() -> Self {
        Self {
            pending: Vec::new(),
            ready: VecDeque::new(),
            buffered_bytes: 0,
            failed: false,
        }
    }

    /// Append bytes from the control stream. The caller may pass arbitrary
    /// stream fragments; total retained ready+partial data is capped at 1 MiB.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), MoqtError> {
        if self.failed {
            return Err(MoqtError::DecoderFailed);
        }
        if self.buffered_bytes.saturating_add(bytes.len()) > MAX_CONTROL_STREAM_BUFFER_BYTES {
            return Err(MoqtError::ControlBufferLimit);
        }
        self.pending.extend_from_slice(bytes);
        self.buffered_bytes += bytes.len();
        self.pump()
    }

    /// Return the next complete message, if one is available. Call repeatedly
    /// after each push to drain coalesced stream messages.
    pub fn pop(&mut self) -> Result<Option<ControlMessage>, MoqtError> {
        if self.failed {
            return Err(MoqtError::DecoderFailed);
        }
        let message = self.ready.pop_front();
        if let Some(message) = &message {
            self.buffered_bytes -= message.wire_len;
        }
        self.pump()?;
        Ok(message)
    }

    /// Signal an orderly stream end. A partial message at end-of-stream is a
    /// protocol error, not a silently discarded control message.
    pub fn finish(&self) -> Result<(), MoqtError> {
        if self.failed {
            return Err(MoqtError::DecoderFailed);
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(MoqtError::Truncated)
        }
    }

    pub fn queued_messages(&self) -> usize {
        self.ready.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    fn pump(&mut self) -> Result<(), MoqtError> {
        while self.ready.len() < MAX_QUEUED_CONTROL_MESSAGES && !self.pending.is_empty() {
            let Some(message_len) = control_message_length(&self.pending)? else {
                break;
            };
            let (message_type, body) = match decode_control_message(&self.pending[..message_len]) {
                Ok(message) => message,
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            };
            self.ready.push_back(ControlMessage {
                message_type,
                body: body.to_vec(),
                wire_len: message_len,
            });
            self.pending.drain(..message_len);
        }
        Ok(())
    }
}

fn control_message_length(input: &[u8]) -> Result<Option<usize>, MoqtError> {
    let Some(first) = input.first() else {
        return Ok(None);
    };
    let type_width = moqt_varint_width(*first);
    if input.len() < type_width + 2 {
        return Ok(None);
    }
    let body_len = u16::from_be_bytes([input[type_width], input[type_width + 1]]) as usize;
    let total = type_width
        .checked_add(2)
        .and_then(|header| header.checked_add(body_len))
        .ok_or(MoqtError::MessageTooLarge)?;
    if total > MAX_CONTROL_MESSAGE_BYTES {
        return Err(MoqtError::MessageTooLarge);
    }
    if input.len() < total {
        Ok(None)
    } else {
        Ok(Some(total))
    }
}

/// Common MOQT control-message envelope parser. It returns type and body and
/// rejects truncated, oversized, and trailing data before a session dispatches.
pub fn decode_control_message(input: &[u8]) -> Result<(u64, &[u8]), MoqtError> {
    let (message_type, type_len) = read_varint(input)?;
    if input.len() < type_len + 2 {
        return Err(MoqtError::Truncated);
    }
    let length = u16::from_be_bytes([input[type_len], input[type_len + 1]]) as usize;
    if length > MAX_MESSAGE_BODY_BYTES {
        return Err(MoqtError::MessageTooLarge);
    }
    let start = type_len + 2;
    let end = start
        .checked_add(length)
        .ok_or(MoqtError::MessageTooLarge)?;
    if input.len() < end {
        return Err(MoqtError::Truncated);
    }
    if input.len() != end {
        return Err(MoqtError::TrailingBytes);
    }
    Ok((message_type, &input[start..end]))
}

/// The role of this endpoint on one draft-22 MOQT session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPhase {
    AwaitingSetup,
    Established,
    Draining,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionEvent {
    PeerSetup(SetupMessage),
    PeerGoAway(GoAwayMessage),
    Control(ControlMessage),
}

/// Bounded draft-22 control-session handshake/state. This consumes messages
/// from `ControlStreamDecoder`; it is not a QUIC stream or TLS implementation.
pub struct Draft22Session {
    role: EndpointRole,
    phase: SessionPhase,
    local_setup_sent: bool,
    peer_setup_received: bool,
    local_goaway_sent: bool,
    peer_goaway_received: bool,
    pending: VecDeque<ControlMessage>,
    pending_bytes: usize,
}

impl Draft22Session {
    pub fn new(role: EndpointRole, negotiated_alpn: &[u8]) -> Result<Self, MoqtError> {
        if negotiated_alpn != DRAFT_22_ALPN {
            return Err(MoqtError::UnsupportedAlpn);
        }
        Ok(Self {
            role,
            phase: SessionPhase::AwaitingSetup,
            local_setup_sent: false,
            peer_setup_received: false,
            local_goaway_sent: false,
            peer_goaway_received: false,
            pending: VecDeque::new(),
            pending_bytes: 0,
        })
    }

    /// Encode the endpoint's one SETUP message. The caller must send these
    /// bytes on its QUIC unidirectional control stream before using the session.
    pub fn send_setup(&mut self, setup: &SetupMessage) -> Result<Vec<u8>, MoqtError> {
        if self.phase == SessionPhase::Closed {
            return Err(MoqtError::SessionClosed);
        }
        if self.local_setup_sent {
            return Err(MoqtError::DuplicateLocalSetup);
        }
        if self.role == EndpointRole::Server
            && setup
                .options
                .iter()
                .any(|o| o.option_type == SETUP_OPTION_PATH)
        {
            return self.fail(MoqtError::SetupRoleViolation);
        }
        let wire = setup.encode()?;
        self.local_setup_sent = true;
        if self.peer_setup_received {
            self.phase = SessionPhase::Established;
        }
        Ok(wire)
    }

    /// Begin graceful shutdown. A client is forbidden by draft-22 from
    /// directing the server to a different session URI.
    pub fn send_goaway(&mut self, message: &GoAwayMessage) -> Result<Vec<u8>, MoqtError> {
        if self.phase == SessionPhase::Closed {
            return Err(MoqtError::SessionClosed);
        }
        if (self.phase != SessionPhase::Established && self.phase != SessionPhase::Draining)
            || self.local_goaway_sent
        {
            return self.fail(MoqtError::InvalidGoAway);
        }
        if self.role == EndpointRole::Client && !message.new_session_uri.is_empty() {
            return self.fail(MoqtError::InvalidGoAway);
        }
        let wire = message.encode()?;
        self.local_goaway_sent = true;
        self.phase = SessionPhase::Draining;
        Ok(wire)
    }

    /// Consume one complete message emitted by `ControlStreamDecoder`. SETUP
    /// must be first and unique. Pipelined post-SETUP controls are bounded until
    /// local SETUP has been sent; no request is declared established early.
    pub fn receive(&mut self, message: ControlMessage) -> Result<Option<SessionEvent>, MoqtError> {
        if self.phase == SessionPhase::Closed {
            return Err(MoqtError::SessionClosed);
        }
        if !self.peer_setup_received {
            if message.message_type != SETUP_MESSAGE_TYPE {
                return self.fail(MoqtError::SetupRequired);
            }
            let setup = match SetupMessage::decode_body(&message.body) {
                Ok(setup) => setup,
                Err(error) => return self.fail(error),
            };
            if self.role == EndpointRole::Client
                && setup
                    .options
                    .iter()
                    .any(|o| o.option_type == SETUP_OPTION_PATH)
            {
                return self.fail(MoqtError::SetupRoleViolation);
            }
            self.peer_setup_received = true;
            if self.local_setup_sent {
                self.phase = SessionPhase::Established;
            }
            return Ok(Some(SessionEvent::PeerSetup(setup)));
        }
        if message.message_type == SETUP_MESSAGE_TYPE {
            return self.fail(MoqtError::DuplicateSetup);
        }
        if !self.local_setup_sent {
            if self.pending.len() >= MAX_QUEUED_CONTROL_MESSAGES
                || self.pending_bytes.saturating_add(message.wire_len)
                    > MAX_CONTROL_STREAM_BUFFER_BYTES
            {
                return self.fail(MoqtError::ControlQueueLimit);
            }
            self.pending_bytes += message.wire_len;
            self.pending.push_back(message);
            return Ok(None);
        }
        if message.message_type == GOAWAY_MESSAGE_TYPE {
            if self.peer_goaway_received {
                return self.fail(MoqtError::DuplicateGoAway);
            }
            let goaway = match GoAwayMessage::decode_body(&message.body) {
                Ok(value) => value,
                Err(error) => return self.fail(error),
            };
            if self.role == EndpointRole::Server && !goaway.new_session_uri.is_empty() {
                return self.fail(MoqtError::InvalidGoAway);
            }
            self.peer_goaway_received = true;
            self.phase = SessionPhase::Draining;
            return Ok(Some(SessionEvent::PeerGoAway(goaway)));
        }
        if self.phase != SessionPhase::Established && self.phase != SessionPhase::Draining {
            return self.fail(MoqtError::SetupRequired);
        }
        Ok(Some(SessionEvent::Control(message)))
    }

    pub fn pop_pending_control(&mut self) -> Result<Option<ControlMessage>, MoqtError> {
        if self.phase == SessionPhase::Closed {
            return Err(MoqtError::SessionClosed);
        }
        if self.phase != SessionPhase::Established && self.phase != SessionPhase::Draining {
            return Ok(None);
        }
        let message = self.pending.pop_front();
        if let Some(value) = &message {
            self.pending_bytes = self.pending_bytes.saturating_sub(value.wire_len);
        }
        Ok(message)
    }

    pub fn phase(&self) -> SessionPhase {
        self.phase
    }
    /// A control stream is session-lifetime state in MOQT. Unexpected EOF
    /// closes this local state and discards all bounded pending controls.
    pub fn control_stream_ended(&mut self) -> Result<(), MoqtError> {
        self.phase = SessionPhase::Closed;
        self.peer_setup_received = false;
        self.pending.clear();
        self.pending_bytes = 0;
        Err(MoqtError::SessionClosed)
    }

    fn fail<T>(&mut self, error: MoqtError) -> Result<T, MoqtError> {
        self.phase = SessionPhase::Closed;
        self.peer_setup_received = false;
        self.pending.clear();
        self.pending_bytes = 0;
        Err(error)
    }
}

fn append_varint(output: &mut Vec<u8>, value: u64) -> Result<(), MoqtError> {
    let length = if value <= (1_u64 << 7) - 1 {
        1
    } else if value <= (1_u64 << 14) - 1 {
        2
    } else if value <= (1_u64 << 21) - 1 {
        3
    } else if value <= (1_u64 << 28) - 1 {
        4
    } else if value <= (1_u64 << 35) - 1 {
        5
    } else if value <= (1_u64 << 42) - 1 {
        6
    } else if value <= (1_u64 << 49) - 1 {
        7
    } else if value <= (1_u64 << 56) - 1 {
        8
    } else {
        9
    };
    if length == 9 {
        output.push(0xff);
        output.extend_from_slice(&value.to_be_bytes());
        return Ok(());
    }
    let payload_bits = 8 - length;
    let prefix = (((1_u16 << (length - 1)) - 1) << (9 - length)) as u8;
    let mut encoded = vec![0_u8; length];
    for index in 0..length {
        encoded[length - 1 - index] = (value >> (index * 8)) as u8;
    }
    encoded[0] &= (1_u8 << payload_bits) - 1;
    encoded[0] |= prefix;
    output.extend_from_slice(&encoded);
    Ok(())
}

fn moqt_varint_width(first: u8) -> usize {
    if first == 0xff {
        return 9;
    }
    (first.leading_ones() as usize) + 1
}

fn read_varint(input: &[u8]) -> Result<(u64, usize), MoqtError> {
    let first = *input.first().ok_or(MoqtError::Truncated)?;
    let length = moqt_varint_width(first);
    if input.len() < length {
        return Err(MoqtError::Truncated);
    }
    if length == 9 {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&input[1..9]);
        return Ok((u64::from_be_bytes(bytes), 9));
    }
    let payload_bits = 8 - length;
    let mut value = (first & ((1_u8 << payload_bits) - 1)) as u64;
    for byte in &input[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, length))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_setup() -> SetupMessage {
        SetupMessage::new(vec![
            SetupOption::bytes(SETUP_OPTION_PATH, b"/calls/v1?tenant=alpha".to_vec()).unwrap(),
            SetupOption::bytes(
                SETUP_OPTION_AUTHORIZATION_TOKEN,
                b"opaque-device-session".to_vec(),
            )
            .unwrap(),
            SetupOption::bytes(
                SETUP_OPTION_AUTHORIZATION_TOKEN,
                b"opaque-call-capability".to_vec(),
            )
            .unwrap(),
            SetupOption::integer(SETUP_OPTION_MAX_AUTH_TOKEN_CACHE_SIZE, 1024).unwrap(),
            SetupOption::bytes(SETUP_OPTION_AUTHORITY, b"calls.serein.example:443".to_vec())
                .unwrap(),
            SetupOption::integer(SETUP_OPTION_MAX_FILTER_RANGES, 0).unwrap(),
            SetupOption::bytes(SETUP_OPTION_IMPLEMENTATION, b"serein/0.4.49-dev".to_vec()).unwrap(),
            SetupOption::integer(SETUP_OPTION_MAX_REQUEST_UPDATES, 16).unwrap(),
        ])
        .unwrap()
    }

    fn setup_control(setup: &SetupMessage) -> ControlMessage {
        let wire = setup.encode().unwrap();
        let (message_type, body) = decode_control_message(&wire).unwrap();
        ControlMessage {
            message_type,
            body: body.to_vec(),
            wire_len: wire.len(),
        }
    }

    fn opaque_control(message_type: u64, body: &[u8]) -> ControlMessage {
        ControlMessage {
            message_type,
            body: body.to_vec(),
            wire_len: 3 + body.len(),
        }
    }

    #[test]
    fn moqt_vi64_uses_draft22_one_to_nine_byte_encoding_and_full_u64_range() {
        let values = [
            0,
            37,
            127,
            128,
            16_383,
            16_384,
            (1_u64 << 56) - 1,
            1_u64 << 56,
            u64::MAX,
        ];
        for value in values {
            let mut encoded = Vec::new();
            append_varint(&mut encoded, value).unwrap();
            assert_eq!(read_varint(&encoded), Ok((value, encoded.len())));
            assert!(encoded.len() <= 9);
        }
        assert_eq!(
            {
                let mut v = Vec::new();
                append_varint(&mut v, 37).unwrap();
                v
            },
            [0x25]
        );
        assert_eq!(read_varint(&[0x80, 0x25]), Ok((37, 2))); // non-minimal is valid
        let mut maximum = Vec::new();
        append_varint(&mut maximum, u64::MAX).unwrap();
        assert_eq!(
            maximum,
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn draft22_subscribe_round_trips_namespaces_and_delta_parameters() {
        let message = SubscribeMessage {
            request_id: 17,
            track: FullTrackName::new(
                vec![b"calls".to_vec(), b"room-7".to_vec()],
                b"audio-u1".to_vec(),
            )
            .unwrap(),
            parameters: vec![
                TrackParameter::integer(4, 120).unwrap(),
                TrackParameter::bytes(5, b"opaque-token".to_vec()).unwrap(),
            ],
        };
        let wire = message.encode().unwrap();
        assert_eq!(SubscribeMessage::decode(&wire).unwrap(), message);
        assert_eq!(
            decode_control_message(&wire).unwrap().0,
            SUBSCRIBE_MESSAGE_TYPE
        );
    }

    #[test]
    fn draft22_publish_round_trips_track_alias_parameters_and_properties() {
        let message = PublishMessage {
            request_id: 23,
            track: FullTrackName::new(
                vec![b"serein".to_vec(), b"call".to_vec()],
                b"video-device".to_vec(),
            )
            .unwrap(),
            track_alias: 2048,
            parameters: vec![TrackParameter::integer(4, 2).unwrap()],
            properties: vec![TrackParameter::bytes(7, b"opaque-property".to_vec()).unwrap()],
        };
        let wire = message.encode().unwrap();
        assert_eq!(PublishMessage::decode(&wire).unwrap(), message);
        assert_eq!(
            decode_control_message(&wire).unwrap().0,
            PUBLISH_MESSAGE_TYPE
        );
    }

    #[test]
    fn track_name_and_parameter_decoders_reject_malformed_bounds() {
        let mut empty_namespace_field = Vec::new();
        append_varint(&mut empty_namespace_field, SUBSCRIBE_MESSAGE_TYPE).unwrap();
        let mut body = Vec::new();
        append_varint(&mut body, 1).unwrap(); // request id
        append_varint(&mut body, 1).unwrap(); // one namespace field
        append_varint(&mut body, 0).unwrap(); // forbidden empty field
        let header = encode_control_message(SUBSCRIBE_MESSAGE_TYPE, &body).unwrap();
        assert_eq!(
            SubscribeMessage::decode(&header),
            Err(MoqtError::InvalidTrackName)
        );
        assert_eq!(
            SubscribeMessage::decode(&[0x03, 0, 1, 1]),
            Err(MoqtError::Truncated)
        );

        let invalid = SubscribeMessage {
            request_id: 0,
            track: FullTrackName::new(vec![b"ns".to_vec()], b"track".to_vec()).unwrap(),
            parameters: (0..=MAX_TRACK_PARAMETERS)
                .map(|_| TrackParameter::integer(4, 1).unwrap())
                .collect(),
        };
        assert_eq!(invalid.encode(), Err(MoqtError::InvalidTrackParameters));
    }

    #[test]
    fn request_responses_round_trip_and_are_bound_to_request_kind() {
        let subscribe_ok = RequestResponse::SubscribeOk(SubscribeOkMessage {
            track_alias: 0x1_0000,
            parameters: vec![],
            properties: vec![TrackParameter::bytes(7, b"property".to_vec()).unwrap()],
        });
        let wire = subscribe_ok.encode_for(RequestKind::Subscribe).unwrap();
        assert_eq!(
            RequestResponse::decode_for(RequestKind::Subscribe, &wire).unwrap(),
            subscribe_ok
        );
        assert_eq!(
            subscribe_ok.encode_for(RequestKind::Publish),
            Err(MoqtError::UnsupportedMessageType)
        );

        let publish_ok = RequestResponse::PublishOk(RequestOkMessage {
            parameters: vec![],
            properties: vec![],
        });
        let wire = publish_ok.encode_for(RequestKind::Publish).unwrap();
        assert_eq!(
            RequestResponse::decode_for(RequestKind::Publish, &wire).unwrap(),
            publish_ok
        );
        assert_eq!(
            RequestResponse::decode_for(RequestKind::Subscribe, &wire),
            Err(MoqtError::UnsupportedMessageType)
        );

        let rejected = RequestResponse::Error(
            RequestErrorMessage::new(3, 0, "request type not supported".into()).unwrap(),
        );
        let wire = rejected.encode_for(RequestKind::Subscribe).unwrap();
        assert_eq!(
            RequestResponse::decode_for(RequestKind::Subscribe, &wire).unwrap(),
            rejected
        );
        assert!(matches!(
            RequestErrorMessage::new(1, 0, "x".repeat(MAX_REQUEST_ERROR_REASON_BYTES + 1)),
            Err(MoqtError::InvalidTrackParameters)
        ));
    }

    #[test]
    fn track_alias_registry_is_bounded_collision_safe_and_session_local() {
        let name = FullTrackName::new(vec![b"calls".to_vec()], b"audio".to_vec()).unwrap();
        let other = FullTrackName::new(vec![b"calls".to_vec()], b"video".to_vec()).unwrap();
        let mut aliases = TrackAliasRegistry::default();
        assert_eq!(aliases.resolve(9), Err(MoqtError::UnknownTrackAlias));
        aliases.register(9, name.clone()).unwrap();
        aliases.register(9, name.clone()).unwrap(); // idempotent duplicate mapping
        assert_eq!(aliases.resolve(9), Ok(&name));
        assert_eq!(
            aliases.register(9, other),
            Err(MoqtError::TrackAliasCollision)
        );
        for alias in 10..(10 + MAX_TRACK_ALIASES_PER_SESSION as u64 - 1) {
            aliases
                .register(
                    alias,
                    FullTrackName::new(vec![b"calls".to_vec()], alias.to_string().into_bytes())
                        .unwrap(),
                )
                .unwrap();
        }
        assert_eq!(aliases.len(), MAX_TRACK_ALIASES_PER_SESSION);
        assert_eq!(
            aliases.register(1000, name),
            Err(MoqtError::TrackAliasLimit)
        );
        assert!(aliases.remove(9).is_some());
    }

    #[test]
    fn draft22_session_requires_exact_alpn_and_bilateral_setup_before_established() {
        assert!(matches!(
            Draft22Session::new(EndpointRole::Client, b"moqt"),
            Err(MoqtError::UnsupportedAlpn)
        ));
        let client_setup = client_setup();
        let server_setup = SetupMessage::new(vec![SetupOption::integer(
            SETUP_OPTION_MAX_REQUEST_UPDATES,
            8,
        )
        .unwrap()])
        .unwrap();
        let mut client = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        let mut server = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        let client_wire = client.send_setup(&client_setup).unwrap();
        let server_wire = server.send_setup(&server_setup).unwrap();
        assert_eq!(client.phase(), SessionPhase::AwaitingSetup);
        assert_eq!(server.phase(), SessionPhase::AwaitingSetup);
        let (_, server_body) = decode_control_message(&server_wire).unwrap();
        let server_message = ControlMessage {
            message_type: SETUP_MESSAGE_TYPE,
            body: server_body.to_vec(),
            wire_len: server_wire.len(),
        };
        let (_, client_body) = decode_control_message(&client_wire).unwrap();
        let client_message = ControlMessage {
            message_type: SETUP_MESSAGE_TYPE,
            body: client_body.to_vec(),
            wire_len: client_wire.len(),
        };
        assert_eq!(
            client.receive(server_message),
            Ok(Some(SessionEvent::PeerSetup(server_setup)))
        );
        assert_eq!(
            server.receive(client_message),
            Ok(Some(SessionEvent::PeerSetup(client_setup)))
        );
        assert_eq!(client.phase(), SessionPhase::Established);
        assert_eq!(server.phase(), SessionPhase::Established);
        assert_eq!(
            client.receive(opaque_control(0x03, b"request")),
            Ok(Some(SessionEvent::Control(opaque_control(
                0x03, b"request"
            ))))
        );
    }

    #[test]
    fn draft22_goaway_round_trips_exact_wire_and_rejects_malformed_fields() {
        let zero = GoAwayMessage::new(vec![], 0).unwrap();
        assert_eq!(zero.encode().unwrap(), vec![0x10, 0, 2, 0, 0]);
        assert_eq!(
            GoAwayMessage::decode_body(&[0, 0]),
            Ok(GoAwayMessage {
                new_session_uri: vec![],
                timeout_ms: 0
            })
        );
        let migration = GoAwayMessage::new(b"https://edge.example/calls".to_vec(), 2500).unwrap();
        let wire = migration.encode().unwrap();
        let (kind, body) = decode_control_message(&wire).unwrap();
        assert_eq!(kind, GOAWAY_MESSAGE_TYPE);
        assert_eq!(GoAwayMessage::decode_body(body), Ok(migration));
        assert_eq!(
            GoAwayMessage::decode_body(&[2, b'x']),
            Err(MoqtError::Truncated)
        );
        assert_eq!(
            GoAwayMessage::decode_body(&[0, 0, 0]),
            Err(MoqtError::TrailingBytes)
        );
        let mut too_long = Vec::new();
        append_varint(&mut too_long, MAX_NEW_SESSION_URI_BYTES as u64 + 1).unwrap();
        assert_eq!(
            GoAwayMessage::decode_body(&too_long),
            Err(MoqtError::InvalidGoAway)
        );
        assert!(GoAwayMessage::new(vec![b'a'; MAX_NEW_SESSION_URI_BYTES + 1], 0).is_err());
        assert!(GoAwayMessage::new(vec![b'/', 0xff], 0).is_err());
    }

    #[test]
    fn draft22_goaway_drains_sessions_and_enforces_endpoint_role() {
        let setup = SetupMessage::new(vec![]).unwrap();
        let mut client = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        let mut server = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        client.send_setup(&setup).unwrap();
        server.send_setup(&setup).unwrap();
        client.receive(setup_control(&setup)).unwrap();
        server.receive(setup_control(&setup)).unwrap();
        let migration = GoAwayMessage::new(b"https://edge.example/calls".to_vec(), 2500).unwrap();
        let wire = server.send_goaway(&migration).unwrap();
        assert_eq!(server.phase(), SessionPhase::Draining);
        let (kind, body) = decode_control_message(&wire).unwrap();
        assert_eq!(
            client.receive(opaque_control(kind, body)),
            Ok(Some(SessionEvent::PeerGoAway(migration.clone())))
        );
        assert_eq!(client.phase(), SessionPhase::Draining);
        assert_eq!(
            server.send_goaway(&GoAwayMessage::new(vec![], 0).unwrap()),
            Err(MoqtError::InvalidGoAway)
        );

        let mut bad_server = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        bad_server.send_setup(&setup).unwrap();
        bad_server.receive(setup_control(&setup)).unwrap();
        let bad_client_goaway = GoAwayMessage::new(vec![], 10).unwrap().encode().unwrap();
        let (kind, body) = decode_control_message(&bad_client_goaway).unwrap();
        assert_eq!(
            bad_server.receive(opaque_control(kind, body)),
            Ok(Some(SessionEvent::PeerGoAway(
                GoAwayMessage::new(vec![], 10).unwrap()
            )))
        );

        let mut role_violation = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        role_violation.send_setup(&setup).unwrap();
        role_violation.receive(setup_control(&setup)).unwrap();
        let invalid_peer_goaway = migration.encode().unwrap();
        let (kind, body) = decode_control_message(&invalid_peer_goaway).unwrap();
        assert_eq!(
            role_violation.receive(opaque_control(kind, body)),
            Err(MoqtError::InvalidGoAway)
        );
        assert_eq!(role_violation.phase(), SessionPhase::Closed);

        let mut client_role = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        client_role.send_setup(&setup).unwrap();
        client_role.receive(setup_control(&setup)).unwrap();
        assert_eq!(
            client_role.send_goaway(&migration),
            Err(MoqtError::InvalidGoAway)
        );
        assert_eq!(client_role.phase(), SessionPhase::Closed);
    }

    #[test]
    fn draft22_session_bounds_pipelined_controls_until_local_setup_and_drops_them_on_failure() {
        let mut session = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        session.receive(setup_control(&client_setup())).unwrap();
        assert_eq!(session.phase(), SessionPhase::AwaitingSetup);
        for _ in 0..MAX_QUEUED_CONTROL_MESSAGES {
            assert_eq!(session.receive(opaque_control(3, b"x")), Ok(None));
        }
        assert_eq!(session.pending.len(), MAX_QUEUED_CONTROL_MESSAGES);
        assert_eq!(
            session.send_setup(&SetupMessage::new(vec![]).unwrap()),
            Ok(SetupMessage::new(vec![]).unwrap().encode().unwrap())
        );
        assert_eq!(session.phase(), SessionPhase::Established);
        assert_eq!(
            session.pop_pending_control().unwrap().unwrap().message_type,
            3
        );
        assert_eq!(session.pending.len(), MAX_QUEUED_CONTROL_MESSAGES - 1);

        let mut overflow = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        overflow.receive(setup_control(&client_setup())).unwrap();
        for _ in 0..MAX_QUEUED_CONTROL_MESSAGES {
            overflow.receive(opaque_control(3, b"x")).unwrap();
        }
        assert_eq!(
            overflow.receive(opaque_control(3, b"x")),
            Err(MoqtError::ControlQueueLimit)
        );
        assert_eq!(overflow.phase(), SessionPhase::Closed);
        assert_eq!(
            overflow.pop_pending_control(),
            Err(MoqtError::SessionClosed)
        );
    }

    #[test]
    fn draft22_session_rejects_wrong_message_order_duplicate_setup_and_role_invalid_path() {
        let mut out_of_order = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        assert_eq!(
            out_of_order.receive(opaque_control(3, b"bad")),
            Err(MoqtError::SetupRequired)
        );
        assert_eq!(out_of_order.phase(), SessionPhase::Closed);
        let mut malformed = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        assert_eq!(
            malformed.receive(ControlMessage {
                message_type: SETUP_MESSAGE_TYPE,
                body: vec![0xff],
                wire_len: 4,
            }),
            Err(MoqtError::Truncated)
        );
        assert_eq!(malformed.phase(), SessionPhase::Closed);
        let mut duplicate = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        duplicate
            .send_setup(&SetupMessage::new(vec![]).unwrap())
            .unwrap();
        let empty = SetupMessage::new(vec![]).unwrap();
        duplicate.receive(setup_control(&empty)).unwrap();
        assert_eq!(
            duplicate.receive(setup_control(&empty)),
            Err(MoqtError::DuplicateSetup)
        );
        assert_eq!(duplicate.phase(), SessionPhase::Closed);
        let path_setup = SetupMessage::new(vec![SetupOption::bytes(
            SETUP_OPTION_PATH,
            b"/server-path".to_vec(),
        )
        .unwrap()])
        .unwrap();
        let mut server = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        assert_eq!(
            server.send_setup(&path_setup),
            Err(MoqtError::SetupRoleViolation)
        );
        let mut client = Draft22Session::new(EndpointRole::Client, DRAFT_22_ALPN).unwrap();
        client
            .send_setup(&SetupMessage::new(vec![]).unwrap())
            .unwrap();
        assert_eq!(
            client.receive(setup_control(&path_setup)),
            Err(MoqtError::SetupRoleViolation)
        );
    }

    #[test]
    fn draft22_session_control_stream_end_closes_and_discards_pending_state() {
        let mut session = Draft22Session::new(EndpointRole::Server, DRAFT_22_ALPN).unwrap();
        session.receive(setup_control(&client_setup())).unwrap();
        session.receive(opaque_control(3, b"pending")).unwrap();
        assert_eq!(
            session.control_stream_ended(),
            Err(MoqtError::SessionClosed)
        );
        assert_eq!(session.phase(), SessionPhase::Closed);
        assert!(session.pending.is_empty());
        assert_eq!(
            session.receive(opaque_control(3, b"late")),
            Err(MoqtError::SessionClosed)
        );
    }

    #[test]
    fn draft22_setup_round_trips_exact_options_and_known_wire_envelope() {
        let setup = client_setup();
        let bytes = setup.encode().unwrap();
        let (message_type, body) = decode_control_message(&bytes).unwrap();
        assert_eq!(message_type, SETUP_MESSAGE_TYPE);
        assert_eq!(
            u16::from_be_bytes([bytes[2], bytes[3]]) as usize,
            body.len()
        );
        assert_eq!(SetupMessage::decode(&bytes).unwrap(), setup);
        assert_eq!(&bytes[..2], &[0xaf, 0x00]);
        assert_eq!(
            u16::from_be_bytes([bytes[2], bytes[3]]) as usize,
            body.len()
        );
    }

    #[test]
    fn setup_preserves_duplicate_unknown_options_and_rejects_known_duplicates() {
        let unknown = SetupMessage::new(vec![
            SetupOption::integer(0x100, 1).unwrap(),
            SetupOption::integer(0x100, 2).unwrap(),
        ])
        .unwrap();
        assert_eq!(
            SetupMessage::decode(&unknown.encode().unwrap()).unwrap(),
            unknown
        );
        let duplicate = SetupMessage {
            options: vec![
                SetupOption::bytes(SETUP_OPTION_PATH, b"/a".to_vec()).unwrap(),
                SetupOption::bytes(SETUP_OPTION_PATH, b"/b".to_vec()).unwrap(),
            ],
        };
        assert_eq!(duplicate.encode(), Err(MoqtError::DuplicateKnownOption));
    }

    #[test]
    fn setup_rejects_wrong_option_value_parity_and_unsorted_types() {
        assert_eq!(
            SetupOption::integer(SETUP_OPTION_PATH, 3),
            Err(MoqtError::InvalidOptionValue)
        );
        let unsorted = SetupMessage {
            options: vec![
                SetupOption::integer(8, 1).unwrap(),
                SetupOption::integer(4, 1).unwrap(),
            ],
        };
        assert_eq!(unsorted.encode(), Err(MoqtError::InvalidOptionValue));
    }

    #[test]
    fn control_envelope_rejects_truncation_mismatched_length_and_trailing_data() {
        assert_eq!(
            decode_control_message(&[0x03, 0x00]),
            Err(MoqtError::Truncated)
        );
        assert_eq!(
            decode_control_message(&[0x03, 0x00, 0x02, 0xaa]),
            Err(MoqtError::Truncated)
        );
        assert_eq!(
            decode_control_message(&[0x03, 0x00, 0x01, 0xaa, 0xbb]),
            Err(MoqtError::TrailingBytes)
        );
    }

    #[test]
    fn control_stream_decoder_handles_split_and_coalesced_messages() {
        let mut decoder = ControlStreamDecoder::new();
        decoder.push(&[0x03, 0x00]).unwrap();
        assert_eq!(decoder.pop().unwrap(), None);
        assert_eq!(decoder.finish(), Err(MoqtError::Truncated));

        decoder
            .push(&[0x02, 0xaa, 0xbb, 0x04, 0x00, 0x01, 0xcc])
            .unwrap();
        assert_eq!(decoder.queued_messages(), 2);
        let first = decoder.pop().unwrap().unwrap();
        assert_eq!(first.message_type, 3);
        assert_eq!(first.body, [0xaa, 0xbb]);
        assert_eq!(first.wire_len, 5);
        let second = decoder.pop().unwrap().unwrap();
        assert_eq!(second.message_type, 4);
        assert_eq!(second.body, [0xcc]);
        assert_eq!(second.wire_len, 4);
        assert_eq!(decoder.pop().unwrap(), None);
        assert_eq!(decoder.buffered_bytes(), 0);
        assert_eq!(decoder.finish(), Ok(()));
    }

    #[test]
    fn control_stream_decoder_bounds_retained_bytes_and_preserves_nonminimal_wire_len() {
        let mut decoder = ControlStreamDecoder::new();
        let oversized = vec![0; MAX_CONTROL_STREAM_BUFFER_BYTES + 1];
        assert_eq!(decoder.push(&oversized), Err(MoqtError::ControlBufferLimit));
        assert_eq!(decoder.buffered_bytes(), 0);

        // A two-byte non-minimal MOQT vi64 encoding of message type 3 is
        // accepted; wire accounting must still use its actual width.
        decoder.push(&[0x80, 0x03, 0x00, 0x00]).unwrap();
        let message = decoder.pop().unwrap().unwrap();
        assert_eq!(message.message_type, 3);
        assert_eq!(message.wire_len, 4);
        assert_eq!(decoder.buffered_bytes(), 0);

        let wire = encode_control_message(u64::MAX, b"x").unwrap();
        assert_eq!(wire.len(), 12); // nine-byte MOQT vi64 type + 16-bit length + body
        decoder.push(&wire).unwrap();
        let message = decoder.pop().unwrap().unwrap();
        assert_eq!(message.message_type, u64::MAX);
        assert_eq!(message.body, b"x");
    }

    #[test]
    fn setup_rejects_overlong_body_and_too_many_options() {
        let too_many = SetupMessage {
            options: (0..=MAX_SETUP_OPTIONS)
                .map(|_| SetupOption::integer(0, 0).unwrap())
                .collect(),
        };
        assert_eq!(too_many.encode(), Err(MoqtError::TooManyOptions));
        let too_long = SetupMessage::new(vec![SetupOption::bytes(
            1,
            vec![0; MAX_SETUP_OPTION_VALUE_BYTES],
        )
        .unwrap()])
        .unwrap();
        assert_eq!(too_long.encode(), Err(MoqtError::MessageTooLarge));
    }
}
