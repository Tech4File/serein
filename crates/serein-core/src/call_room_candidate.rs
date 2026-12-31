//! Canonical public metadata for a staged sender-key room transition.
//!
//! A commitment is not authority to join. The runtime must check invitation and
//! removal authorization, pinned identities, and authenticated commit proofs before
//! installing it. This module neither carries keys nor modifies the active epoch.

use crate::call_room_keys::ROOM_MAX_DEVICES;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"Serein/call-room-candidate/v1\0";
const BOOTSTRAP_DOMAIN: &[u8] = b"Serein/call-room-bootstrap/v1\0";
const READY_DOMAIN: &[u8] = b"Serein/call-room-ready/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoomEpochTip {
    pub epoch: u64,
    pub commitment: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoomMember {
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub signing_fingerprint: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomTrackRoute {
    pub sender: [u8; 16],
    /// 1 = audio; 2 = video.
    pub kind: u8,
    /// A profile ID in the indicated media kind, not a packed 1:1 profile.
    pub profile: u16,
    pub recipients: Vec<[u8; 16]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomCandidateError {
    InvalidAncestry,
    InvalidRoster,
    InvalidRoutes,
    InvalidReadyProof,
}

/// One candidate member's signed readiness statement. The public key comes
/// from the endpoint's already verified identity directory, not the wire.
#[derive(Clone, Copy)]
pub struct RoomReadyProof<'a> {
    pub device: [u8; 16],
    pub pinned_signing_key: &'a [u8; 65],
    /// Fixed-width P-256 signature (r || s).
    pub signature: &'a [u8; 64],
}

/// Statement to sign only after the local runtime has installed and checked
/// the candidate's required sender-key material. A signature attests to this
/// readiness; it is not itself proof of key possession or admission authority.
pub fn room_ready_signing_bytes(commitment: &[u8; 32], device: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(READY_DOMAIN.len() + 48);
    bytes.extend_from_slice(READY_DOMAIN);
    bytes.extend_from_slice(commitment);
    bytes.extend_from_slice(device);
    bytes
}

/// Verify one readiness statement per candidate device and return the exact
/// candidate commitment. Old-roster authorization, local key ownership and
/// single-commit fencing are separate prerequisites to activation.
pub fn verify_room_ready_proofs(
    call: [u8; 16],
    verified_tip: RoomEpochTip,
    predecessor: RoomEpochTip,
    epoch: u64,
    members: &[RoomMember],
    routes: &[RoomTrackRoute],
    proofs: &[RoomReadyProof<'_>],
) -> Result<[u8; 32], RoomCandidateError> {
    let commitment =
        room_candidate_commitment(call, verified_tip, predecessor, epoch, members, routes)?;
    let invalid = RoomCandidateError::InvalidReadyProof;
    if proofs.len() != members.len() {
        return Err(invalid);
    }
    let mut seen = 0_u8;
    for proof in proofs {
        let index = members
            .iter()
            .position(|member| member.device == proof.device)
            .ok_or(invalid)?;
        let bit = 1_u8 << index;
        let fingerprint: [u8; 32] = Sha256::digest(proof.pinned_signing_key).into();
        if seen & bit != 0
            || proof.pinned_signing_key[0] != 4
            || fingerprint != members[index].signing_fingerprint
        {
            return Err(invalid);
        }
        let key = VerifyingKey::from_sec1_bytes(proof.pinned_signing_key).map_err(|_| invalid)?;
        let signature = Signature::from_slice(proof.signature).map_err(|_| invalid)?;
        key.verify(
            &room_ready_signing_bytes(&commitment, &proof.device),
            &signature,
        )
        .map_err(|_| invalid)?;
        seen |= bit;
    }
    Ok(commitment)
}

/// Deterministic tip for the first group candidate on an already-established
/// 1:1 call (or a survivor roster immediately after a removal). The tip binds
/// the call, current epoch and exact pinned member roster; it carries no keys
/// and grants no membership authority by itself.
pub fn room_bootstrap_commitment(
    call: [u8; 16],
    epoch: u64,
    members: &[RoomMember],
) -> Result<[u8; 32], RoomCandidateError> {
    if call == [0; 16] || epoch == 0 {
        return Err(RoomCandidateError::InvalidAncestry);
    }
    if !(2..=ROOM_MAX_DEVICES).contains(&members.len()) {
        return Err(RoomCandidateError::InvalidRoster);
    }
    let mut roster = members.to_vec();
    roster.sort_unstable();
    for (index, member) in roster.iter().enumerate() {
        if member.account == [0; 16]
            || member.device == [0; 16]
            || member.signing_fingerprint == [0; 32]
            || roster[..index].iter().any(|other| {
                other.account == member.account
                    || other.device == member.device
                    || other.signing_fingerprint == member.signing_fingerprint
            })
        {
            return Err(RoomCandidateError::InvalidRoster);
        }
    }
    let mut hash = Sha256::new();
    hash.update(BOOTSTRAP_DOMAIN);
    hash.update(call);
    hash.update(epoch.to_be_bytes());
    hash.update([roster.len() as u8]);
    for member in &roster {
        hash.update(member.account);
        hash.update(member.device);
        hash.update(member.signing_fingerprint);
    }
    Ok(hash.finalize().into())
}

/// Hash fixed-width fields in big-endian order, including explicit list lengths.
/// The same route may appear only once. Changing a receiver changes the digest.
/// This takes a previously verified tip (including the bootstrap tip for a 1:1
/// upgrade). A numerically newer candidate cannot select its own predecessor.
pub fn room_candidate_commitment(
    call: [u8; 16],
    verified_tip: RoomEpochTip,
    predecessor: RoomEpochTip,
    epoch: u64,
    members: &[RoomMember],
    routes: &[RoomTrackRoute],
) -> Result<[u8; 32], RoomCandidateError> {
    if call == [0; 16]
        || predecessor != verified_tip
        || predecessor.epoch == 0
        || predecessor.commitment == [0; 32]
        || epoch <= predecessor.epoch
    {
        return Err(RoomCandidateError::InvalidAncestry);
    }
    if !(2..=ROOM_MAX_DEVICES).contains(&members.len()) {
        return Err(RoomCandidateError::InvalidRoster);
    }
    let mut roster = members.to_vec();
    roster.sort_unstable();
    for (index, member) in roster.iter().enumerate() {
        if member.account == [0; 16]
            || member.device == [0; 16]
            || member.signing_fingerprint == [0; 32]
            || roster[..index].iter().any(|other| {
                other.account == member.account
                    || other.device == member.device
                    || other.signing_fingerprint == member.signing_fingerprint
            })
        {
            return Err(RoomCandidateError::InvalidRoster);
        }
    }
    // At most two currently defined codec profiles in each of two kinds per sender.
    if routes.is_empty() || routes.len() > roster.len() * 4 {
        return Err(RoomCandidateError::InvalidRoutes);
    }
    let contains_device = |id: &[u8; 16]| roster.iter().any(|member| &member.device == id);
    let mut ordered: Vec<_> = routes.iter().collect();
    let route_key = |route: &RoomTrackRoute| (route.sender, route.kind, route.profile);
    ordered.sort_unstable_by_key(|route| route_key(route));
    if ordered
        .windows(2)
        .any(|pair| route_key(pair[0]) == route_key(pair[1]))
    {
        return Err(RoomCandidateError::InvalidRoutes);
    }
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(call);
    hash.update(predecessor.epoch.to_be_bytes());
    hash.update(predecessor.commitment);
    hash.update(epoch.to_be_bytes());
    hash.update([roster.len() as u8]);
    for member in &roster {
        hash.update(member.account);
        hash.update(member.device);
        hash.update(member.signing_fingerprint);
    }
    hash.update([ordered.len() as u8]);
    for route in ordered {
        if !contains_device(&route.sender)
            || !matches!(route.kind, 1 | 2)
            || !matches!(route.profile, 1 | 2)
            || route.recipients.is_empty()
            || route.recipients.len() >= roster.len()
        {
            return Err(RoomCandidateError::InvalidRoutes);
        }
        // At most seven entries; validate the length before making any copy.
        let mut recipients = route.recipients.clone();
        recipients.sort_unstable();
        if recipients.windows(2).any(|pair| pair[0] == pair[1])
            || recipients
                .iter()
                .any(|id| *id == route.sender || !contains_device(id))
        {
            return Err(RoomCandidateError::InvalidRoutes);
        }
        hash.update(route.sender);
        hash.update([route.kind]);
        hash.update(route.profile.to_be_bytes());
        hash.update([recipients.len() as u8]);
        for recipient in recipients {
            hash.update(recipient);
        }
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: [u8; 16] = [1; 16];
    const TIP: RoomEpochTip = RoomEpochTip {
        epoch: 2,
        commitment: [2; 32],
    };

    fn member(n: u8) -> RoomMember {
        RoomMember {
            account: [n; 16],
            device: [n + 10; 16],
            signing_fingerprint: [n + 20; 32],
        }
    }

    fn route(sender: u8, receivers: &[u8]) -> RoomTrackRoute {
        RoomTrackRoute {
            sender: member(sender).device,
            kind: 1,
            profile: 1,
            recipients: receivers.iter().map(|n| member(*n).device).collect(),
        }
    }

    #[test]
    fn bootstrap_tip_is_order_independent_and_binds_epoch_and_roster() {
        let roster = [member(1), member(2)];
        let expected = room_bootstrap_commitment(CALL, 1, &roster).unwrap();
        assert_ne!(expected, [0; 32]);
        assert_eq!(
            Ok(expected),
            room_bootstrap_commitment(CALL, 1, &[roster[1], roster[0]])
        );
        assert_ne!(Ok(expected), room_bootstrap_commitment(CALL, 2, &roster));
        assert_ne!(Ok(expected), room_bootstrap_commitment([2; 16], 1, &roster));
        assert!(room_bootstrap_commitment(CALL, 0, &roster).is_err());
        assert!(room_bootstrap_commitment(CALL, 1, &[roster[0]]).is_err());
        let duplicate = RoomMember {
            device: roster[0].device,
            ..roster[1]
        };
        assert_eq!(
            room_bootstrap_commitment(CALL, 1, &[roster[0], duplicate]),
            Err(RoomCandidateError::InvalidRoster)
        );
    }

    #[test]
    fn commitment_is_canonical_and_binds_routing_and_identity() {
        let roster = [member(1), member(2), member(3)];
        let routes = [route(1, &[2, 3]), route(2, &[1])];
        let hash = |members: &[RoomMember], routes: &[RoomTrackRoute]| {
            room_candidate_commitment(CALL, TIP, TIP, 4, members, routes)
        };
        let expected = hash(&roster, &routes).unwrap();
        assert_eq!(
            Ok(expected),
            hash(
                &[roster[2], roster[0], roster[1]],
                &[route(2, &[1]), route(1, &[3, 2])]
            )
        );
        assert_ne!(
            Ok(expected),
            hash(&roster, &[route(1, &[2]), route(2, &[1])])
        );
        let changed = RoomMember {
            signing_fingerprint: [99; 32],
            ..roster[0]
        };
        assert_ne!(
            Ok(expected),
            hash(&[changed, roster[1], roster[2]], &routes)
        );
    }

    #[test]
    fn readiness_requires_every_pinned_candidate_signer_for_the_exact_commitment() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        let keys = [
            SigningKey::from_slice(&[10; 32]).unwrap(),
            SigningKey::from_slice(&[11; 32]).unwrap(),
        ];
        let public: [[u8; 65]; 2] = std::array::from_fn(|i| {
            keys[i]
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap()
        });
        let roster: [RoomMember; 2] = std::array::from_fn(|i| RoomMember {
            signing_fingerprint: Sha256::digest(public[i]).into(),
            ..member(i as u8 + 1)
        });
        let routes = [route(1, &[2]), route(2, &[1])];
        let commitment = room_candidate_commitment(CALL, TIP, TIP, 3, &roster, &routes).unwrap();
        let signatures: [[u8; 64]; 2] = std::array::from_fn(|i| {
            let signature: Signature =
                keys[i].sign(&room_ready_signing_bytes(&commitment, &roster[i].device));
            signature.to_bytes().into()
        });
        let proofs: [RoomReadyProof<'_>; 2] = std::array::from_fn(|i| RoomReadyProof {
            device: roster[i].device,
            pinned_signing_key: &public[i],
            signature: &signatures[i],
        });
        let verify = |epoch, proofs: &[RoomReadyProof<'_>]| {
            verify_room_ready_proofs(CALL, TIP, TIP, epoch, &roster, &routes, proofs)
        };
        let invalid = Err(RoomCandidateError::InvalidReadyProof);
        assert_eq!(verify(3, &[proofs[1], proofs[0]]), Ok(commitment));
        assert_eq!(verify(3, &proofs[..1]), invalid);
        assert_eq!(verify(3, &[proofs[0], proofs[0]]), invalid);
        assert_eq!(verify(4, &proofs), invalid);
        let wrong_key = RoomReadyProof {
            pinned_signing_key: &public[0],
            ..proofs[1]
        };
        assert_eq!(verify(3, &[proofs[0], wrong_key]), invalid);
    }

    #[test]
    fn refuses_forked_predecessors_and_ambiguous_or_foreign_routes() {
        let roster = [member(1), member(2), member(3)];
        let fork = RoomEpochTip {
            commitment: [3; 32],
            ..TIP
        };
        assert_eq!(
            room_candidate_commitment(CALL, TIP, fork, 9, &roster, &[route(1, &[2])]),
            Err(RoomCandidateError::InvalidAncestry)
        );
        for routes in [
            vec![route(1, &[1])],
            vec![route(1, &[4])],
            vec![route(1, &[2, 2])],
            vec![route(1, &[2]), route(1, &[3])],
        ] {
            assert_eq!(
                room_candidate_commitment(CALL, TIP, TIP, 3, &roster, &routes),
                Err(RoomCandidateError::InvalidRoutes)
            );
        }
        let duplicate = RoomMember {
            device: roster[0].device,
            ..roster[1]
        };
        assert_eq!(
            room_candidate_commitment(
                CALL,
                TIP,
                TIP,
                3,
                &[roster[0], duplicate],
                &[route(1, &[2])]
            ),
            Err(RoomCandidateError::InvalidRoster)
        );
    }
}
