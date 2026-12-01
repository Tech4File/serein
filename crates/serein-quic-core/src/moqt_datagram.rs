//! MOQT draft-22 OBJECT_DATAGRAM wire codec.
//!
//! This module only encodes/decodes one OBJECT_DATAGRAM value inside an
//! already-authenticated QUIC DATAGRAM frame. It does not implement MOQT
//! subscriptions, aliases, tracks, routing, congestion control, or call media.
//! Object properties remain opaque to this codec; their enclosing length is
//! validated so a relay can preserve them without interpreting application
//! metadata. Datagram-size policy is left to the negotiated transport layer.

use crate::{decode_varint, encode_varint, MAX_VARINT};

pub const OBJECT_DATAGRAM_MAX_BYTES: usize = 65_535;
const PROPERTIES_BIT: u64 = 0x01;
const END_OF_GROUP_BIT: u64 = 0x02;
const ZERO_OBJECT_ID_BIT: u64 = 0x04;
const DEFAULT_PRIORITY_BIT: u64 = 0x08;
const STATUS_BIT: u64 = 0x20;
const ALLOWED_FLAGS: u64 =
    PROPERTIES_BIT | END_OF_GROUP_BIT | ZERO_OBJECT_ID_BIT | DEFAULT_PRIORITY_BIT | STATUS_BIT;
pub const OBJECT_STATUS_NORMAL: u64 = 0;
pub const OBJECT_STATUS_END_OF_GROUP: u64 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectDatagramError {
    Truncated,
    InvalidVarInt,
    InvalidFlags,
    UnsupportedStatus,
    InvalidObject,
    TooLarge,
}

impl core::fmt::Display for ObjectDatagramError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated MOQT OBJECT_DATAGRAM"),
            Self::InvalidVarInt => f.write_str("invalid varint in MOQT OBJECT_DATAGRAM"),
            Self::InvalidFlags => f.write_str("reserved or unknown OBJECT_DATAGRAM flag"),
            Self::UnsupportedStatus => f.write_str("unsupported MOQT Object Status"),
            Self::InvalidObject => f.write_str("inconsistent MOQT OBJECT_DATAGRAM fields"),
            Self::TooLarge => f.write_str("MOQT OBJECT_DATAGRAM exceeds codec bound"),
        }
    }
}

impl std::error::Error for ObjectDatagramError {}

/// One decoded/encodable MOQT draft-22 OBJECT_DATAGRAM.
///
/// `object_id: None` selects ZERO_OBJECT_ID and means object ID zero;
/// `priority: None` selects DEFAULT_PRIORITY. A status object has no payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectDatagram {
    pub track_alias: u64,
    pub group_id: u64,
    pub object_id: Option<u64>,
    pub priority: Option<u8>,
    /// Raw encoded Object Properties bytes, excluding their length varint.
    pub properties: Option<Vec<u8>>,
    pub end_of_group: bool,
    pub status: Option<u64>,
    pub payload: Vec<u8>,
}

impl ObjectDatagram {
    pub fn encode(&self) -> Result<Vec<u8>, ObjectDatagramError> {
        self.validate()?;
        let mut flags = 0;
        if self.properties.is_some() {
            flags |= PROPERTIES_BIT;
        }
        if self.end_of_group {
            flags |= END_OF_GROUP_BIT;
        }
        if self.object_id.is_none() {
            flags |= ZERO_OBJECT_ID_BIT;
        }
        if self.priority.is_none() {
            flags |= DEFAULT_PRIORITY_BIT;
        }
        if self.status.is_some() {
            flags |= STATUS_BIT;
        }

        let mut out = Vec::with_capacity(32 + self.payload.len());
        push_varint(&mut out, flags)?;
        push_varint(&mut out, self.track_alias)?;
        push_varint(&mut out, self.group_id)?;
        if let Some(object_id) = self.object_id {
            push_varint(&mut out, object_id)?;
        }
        if let Some(priority) = self.priority {
            out.push(priority);
        }
        if let Some(properties) = &self.properties {
            push_varint(&mut out, properties.len() as u64)?;
            out.extend_from_slice(properties);
        }
        if let Some(status) = self.status {
            push_varint(&mut out, status)?;
        } else {
            out.extend_from_slice(&self.payload);
        }
        if out.len() > OBJECT_DATAGRAM_MAX_BYTES {
            return Err(ObjectDatagramError::TooLarge);
        }
        Ok(out)
    }

    /// Decode exactly one OBJECT_DATAGRAM from a QUIC DATAGRAM payload.
    pub fn decode(input: &[u8]) -> Result<Self, ObjectDatagramError> {
        if input.len() > OBJECT_DATAGRAM_MAX_BYTES {
            return Err(ObjectDatagramError::TooLarge);
        }
        let mut cursor = 0;
        let flags = take_varint(input, &mut cursor)?;
        if flags & !ALLOWED_FLAGS != 0 {
            return Err(ObjectDatagramError::InvalidFlags);
        }
        let track_alias = take_varint(input, &mut cursor)?;
        let group_id = take_varint(input, &mut cursor)?;
        let object_id = if flags & ZERO_OBJECT_ID_BIT != 0 {
            None
        } else {
            Some(take_varint(input, &mut cursor)?)
        };
        let priority = if flags & DEFAULT_PRIORITY_BIT != 0 {
            None
        } else {
            let value = *input.get(cursor).ok_or(ObjectDatagramError::Truncated)?;
            cursor += 1;
            Some(value)
        };
        let properties = if flags & PROPERTIES_BIT != 0 {
            let length = usize::try_from(take_varint(input, &mut cursor)?)
                .map_err(|_| ObjectDatagramError::TooLarge)?;
            let end = cursor
                .checked_add(length)
                .ok_or(ObjectDatagramError::TooLarge)?;
            let bytes = input
                .get(cursor..end)
                .ok_or(ObjectDatagramError::Truncated)?
                .to_vec();
            cursor = end;
            Some(bytes)
        } else {
            None
        };
        let status = if flags & STATUS_BIT != 0 {
            Some(take_varint(input, &mut cursor)?)
        } else {
            None
        };
        let end_of_group = flags & END_OF_GROUP_BIT != 0;
        let payload = if status.is_some() {
            Vec::new()
        } else {
            input[cursor..].to_vec()
        };
        let value = Self {
            track_alias,
            group_id,
            object_id,
            priority,
            properties,
            end_of_group,
            status,
            payload,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), ObjectDatagramError> {
        if self.track_alias > MAX_VARINT
            || self.group_id > MAX_VARINT
            || self.object_id.is_some_and(|value| value > MAX_VARINT)
            || self
                .properties
                .as_ref()
                .is_some_and(|bytes| bytes.len() > OBJECT_DATAGRAM_MAX_BYTES)
            || self.payload.len() > OBJECT_DATAGRAM_MAX_BYTES
        {
            return Err(ObjectDatagramError::TooLarge);
        }
        if self.status.is_some_and(|status| {
            status != OBJECT_STATUS_NORMAL && status != OBJECT_STATUS_END_OF_GROUP
        }) {
            return Err(ObjectDatagramError::UnsupportedStatus);
        }
        if self.status.is_some() && self.end_of_group {
            return Err(ObjectDatagramError::InvalidFlags);
        }
        if self
            .status
            .is_some_and(|status| status != OBJECT_STATUS_NORMAL)
            && self.properties.is_some()
        {
            return Err(ObjectDatagramError::InvalidObject);
        }
        if self.status.is_some() && !self.payload.is_empty() {
            return Err(ObjectDatagramError::InvalidObject);
        }
        if self.status.is_none() && self.payload.is_empty() {
            return Err(ObjectDatagramError::InvalidObject);
        }
        Ok(())
    }
}

fn push_varint(out: &mut Vec<u8>, value: u64) -> Result<(), ObjectDatagramError> {
    let mut encoded = [0_u8; 8];
    let len = encode_varint(value, &mut encoded).map_err(|_| ObjectDatagramError::InvalidVarInt)?;
    out.extend_from_slice(&encoded[..len]);
    Ok(())
}

fn take_varint(input: &[u8], cursor: &mut usize) -> Result<u64, ObjectDatagramError> {
    let (value, len) = decode_varint(input.get(*cursor..).ok_or(ObjectDatagramError::Truncated)?)
        .map_err(|error| match error {
        crate::VarIntError::Truncated { .. } => ObjectDatagramError::Truncated,
        _ => ObjectDatagramError::InvalidVarInt,
    })?;
    *cursor = cursor
        .checked_add(len)
        .ok_or(ObjectDatagramError::TooLarge)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ObjectDatagram {
        ObjectDatagram {
            track_alias: 7,
            group_id: 9,
            object_id: Some(11),
            priority: Some(3),
            properties: Some(vec![0x01, 0x02]),
            end_of_group: false,
            status: None,
            payload: vec![0xaa, 0xbb, 0xcc],
        }
    }

    #[test]
    fn datagram_matches_draft22_wire_fields_and_round_trips() {
        let value = sample();
        let wire = value.encode().unwrap();
        assert_eq!(
            wire,
            vec![0x01, 0x07, 0x09, 0x0b, 0x03, 0x02, 0x01, 0x02, 0xaa, 0xbb, 0xcc]
        );
        assert_eq!(ObjectDatagram::decode(&wire).unwrap(), value);
    }

    #[test]
    fn zero_id_default_priority_and_end_of_group_flags_round_trip() {
        let value = ObjectDatagram {
            track_alias: 1,
            group_id: 2,
            object_id: None,
            priority: None,
            properties: None,
            end_of_group: true,
            status: None,
            payload: vec![0x55],
        };
        let wire = value.encode().unwrap();
        assert_eq!(
            wire[0],
            (ZERO_OBJECT_ID_BIT | DEFAULT_PRIORITY_BIT | END_OF_GROUP_BIT) as u8
        );
        assert_eq!(ObjectDatagram::decode(&wire).unwrap(), value);
    }

    #[test]
    fn zero_length_normal_and_end_of_group_status_objects_round_trip() {
        for status in [OBJECT_STATUS_NORMAL, OBJECT_STATUS_END_OF_GROUP] {
            let value = ObjectDatagram {
                track_alias: 5,
                group_id: 6,
                object_id: Some(0),
                priority: None,
                properties: None,
                end_of_group: false,
                status: Some(status),
                payload: Vec::new(),
            };
            assert_eq!(
                ObjectDatagram::decode(&value.encode().unwrap()).unwrap(),
                value
            );
        }
    }

    #[test]
    fn malformed_and_inconsistent_datagrams_fail_closed() {
        assert_eq!(
            ObjectDatagram::decode(&[0x10]),
            Err(ObjectDatagramError::InvalidFlags)
        );
        assert_eq!(
            ObjectDatagram::decode(&[0x20, 0, 0, 0]),
            Err(ObjectDatagramError::Truncated)
        );
        let invalid_status = ObjectDatagram {
            status: Some(2),
            ..sample()
        };
        assert_eq!(
            invalid_status.encode(),
            Err(ObjectDatagramError::UnsupportedStatus)
        );
        let both_status_and_end = ObjectDatagram {
            status: Some(0),
            end_of_group: true,
            payload: Vec::new(),
            ..sample()
        };
        assert_eq!(
            both_status_and_end.encode(),
            Err(ObjectDatagramError::InvalidFlags)
        );
        let non_normal_properties = ObjectDatagram {
            status: Some(3),
            properties: Some(vec![]),
            payload: Vec::new(),
            ..sample()
        };
        assert_eq!(
            non_normal_properties.encode(),
            Err(ObjectDatagramError::InvalidObject)
        );
        let empty_normal_without_status = ObjectDatagram {
            payload: Vec::new(),
            ..sample()
        };
        assert_eq!(
            empty_normal_without_status.encode(),
            Err(ObjectDatagramError::InvalidObject)
        );
    }

    #[test]
    fn datagram_size_is_bounded_and_status_payload_is_not_accepted() {
        let oversized = ObjectDatagram {
            payload: vec![0; OBJECT_DATAGRAM_MAX_BYTES],
            ..sample()
        };
        assert_eq!(oversized.encode(), Err(ObjectDatagramError::TooLarge));
        let status_payload = ObjectDatagram {
            status: Some(0),
            payload: vec![1],
            ..sample()
        };
        assert_eq!(
            status_payload.encode(),
            Err(ObjectDatagramError::InvalidObject)
        );
    }
}
