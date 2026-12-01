//! Volatile client-side call phase gate shared by native and Web builds.
//!
//! This state machine deliberately does not perform transport, cryptography,
//! capture, or media I/O. Callers may advance its authentication gates only
//! after the corresponding QUIC/MOQT and shared-core verification succeeds.
//! In particular, `Connected` is impossible until peer identity, membership,
//! both independent key confirmations, and live media readiness are all true.
use std::collections::HashSet;

pub const MAX_INVITED_DEVICES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CallPhase {
    Creating = 0,
    Ringing = 1,
    Connecting = 2,
    Connected = 3,
    Reconnecting = 4,
    Ended = 5,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CallEndReason {
    LocalEnd = 1,
    RemoteEnd = 2,
    Declined = 3,
    RingTimeout = 4,
    SetupTimeout = 5,
    AuthorizationFailed = 6,
    MediaFailed = 7,
    ReconnectExpired = 8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallLifecycleError {
    InvalidInput,
    InvalidTransition,
    WrongDevice,
    NotReady,
    Capacity,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SetupGates {
    peer_identity: bool,
    membership_epoch: bool,
    layer1_confirmation: bool,
    layer2_confirmation: bool,
}
impl SetupGates {
    fn complete(self) -> bool {
        self.peer_identity
            && self.membership_epoch
            && self.layer1_confirmation
            && self.layer2_confirmation
    }
    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// One volatile 1:1 client call lifecycle. It stores only public call/device
/// identifiers, bounded invite bookkeeping, phase gates and monotonic timing;
/// it never stores media keys, plaintext, or durable history.
pub struct CallLifecycle {
    call_id: [u8; 16],
    local_device_id: [u8; 16],
    phase: CallPhase,
    invited_devices: HashSet<[u8; 16]>,
    answer_winner: Option<[u8; 16]>,
    gates: SetupGates,
    connected_at: Option<u64>,
    elapsed_before_connection_ms: u64,
    ended_reason: Option<CallEndReason>,
}

impl CallLifecycle {
    pub fn new(call_id: [u8; 16], local_device_id: [u8; 16]) -> Result<Self, CallLifecycleError> {
        if call_id == [0; 16] || local_device_id == [0; 16] {
            return Err(CallLifecycleError::InvalidInput);
        }
        Ok(Self {
            call_id,
            local_device_id,
            phase: CallPhase::Creating,
            invited_devices: HashSet::new(),
            answer_winner: None,
            gates: SetupGates::default(),
            connected_at: None,
            elapsed_before_connection_ms: 0,
            ended_reason: None,
        })
    }

    pub fn call_id(&self) -> [u8; 16] {
        self.call_id
    }
    pub fn phase(&self) -> CallPhase {
        self.phase
    }
    pub fn answer_winner(&self) -> Option<[u8; 16]> {
        self.answer_winner
    }
    pub fn ended_reason(&self) -> Option<CallEndReason> {
        self.ended_reason
    }
    pub fn local_device_id(&self) -> [u8; 16] {
        self.local_device_id
    }

    /// Record a device only after the hub confirms that the volatile invite was
    /// delivered. The first eligible delivery transitions Creating -> Ringing.
    pub fn note_invite_delivered(&mut self, device_id: [u8; 16]) -> Result<(), CallLifecycleError> {
        if device_id == [0; 16] {
            return Err(CallLifecycleError::InvalidInput);
        }
        if !matches!(self.phase, CallPhase::Creating | CallPhase::Ringing) {
            return Err(CallLifecycleError::InvalidTransition);
        }
        if !self.invited_devices.contains(&device_id)
            && self.invited_devices.len() >= MAX_INVITED_DEVICES
        {
            return Err(CallLifecycleError::Capacity);
        }
        self.invited_devices.insert(device_id);
        self.phase = CallPhase::Ringing;
        Ok(())
    }

    /// Record the server's atomic first-answer winner. The winner must be one
    /// of the devices actually invited; another device cannot claim setup.
    pub fn answer_won(&mut self, device_id: [u8; 16]) -> Result<(), CallLifecycleError> {
        if device_id == [0; 16] {
            return Err(CallLifecycleError::InvalidInput);
        }
        if self.phase != CallPhase::Ringing || self.answer_winner.is_some() {
            return Err(CallLifecycleError::InvalidTransition);
        }
        if !self.invited_devices.contains(&device_id) {
            return Err(CallLifecycleError::WrongDevice);
        }
        self.answer_winner = Some(device_id);
        self.phase = CallPhase::Connecting;
        self.gates.clear();
        Ok(())
    }

    fn require_connecting(&self) -> Result<(), CallLifecycleError> {
        if matches!(self.phase, CallPhase::Connecting | CallPhase::Reconnecting) {
            Ok(())
        } else {
            Err(CallLifecycleError::InvalidTransition)
        }
    }

    /// These are local trust gates, not wire assertions. A product adapter must
    /// call them only after shared-core signature/pin and epoch checks succeed.
    pub fn verify_peer_identity(&mut self) -> Result<(), CallLifecycleError> {
        self.require_connecting()?;
        self.gates.peer_identity = true;
        Ok(())
    }
    pub fn verify_membership_epoch(
        &mut self,
        expected_epoch: u64,
        peer_epoch: u64,
    ) -> Result<(), CallLifecycleError> {
        self.require_connecting()?;
        if expected_epoch == 0 || peer_epoch == 0 {
            return Err(CallLifecycleError::InvalidInput);
        }
        if expected_epoch != peer_epoch {
            return Err(CallLifecycleError::NotReady);
        }
        self.gates.membership_epoch = true;
        Ok(())
    }
    pub fn confirm_layer1(&mut self) -> Result<(), CallLifecycleError> {
        self.require_connecting()?;
        if !self.gates.peer_identity || !self.gates.membership_epoch {
            return Err(CallLifecycleError::NotReady);
        }
        self.gates.layer1_confirmation = true;
        Ok(())
    }
    pub fn confirm_layer2(&mut self) -> Result<(), CallLifecycleError> {
        self.require_connecting()?;
        if !self.gates.peer_identity || !self.gates.membership_epoch {
            return Err(CallLifecycleError::NotReady);
        }
        self.gates.layer2_confirmation = true;
        Ok(())
    }

    /// Call only after the real media track is transmitting/receiving and its
    /// readiness condition passed. No setup acknowledgement can start the timer.
    pub fn media_ready(&mut self, monotonic_ms: u64) -> Result<(), CallLifecycleError> {
        self.require_connecting()?;
        if !self.gates.complete() {
            return Err(CallLifecycleError::NotReady);
        }
        self.connected_at = Some(monotonic_ms);
        self.phase = CallPhase::Connected;
        Ok(())
    }

    /// Enter bounded reconnect handling. Timer pauses until the peer/session,
    /// epoch, both key layers and media path are revalidated and ready again.
    pub fn begin_reconnect(&mut self, monotonic_ms: u64) -> Result<(), CallLifecycleError> {
        if self.phase != CallPhase::Connected {
            return Err(CallLifecycleError::InvalidTransition);
        }
        if let Some(started) = self.connected_at.take() {
            self.elapsed_before_connection_ms = self
                .elapsed_before_connection_ms
                .saturating_add(monotonic_ms.saturating_sub(started));
        }
        self.gates.clear();
        self.phase = CallPhase::Reconnecting;
        Ok(())
    }

    /// End immediately and discard volatile invitation/setup/timer state.
    pub fn end(&mut self, reason: CallEndReason, monotonic_ms: u64) {
        if self.phase == CallPhase::Ended {
            return;
        }
        if let Some(started) = self.connected_at.take() {
            self.elapsed_before_connection_ms = self
                .elapsed_before_connection_ms
                .saturating_add(monotonic_ms.saturating_sub(started));
        }
        self.phase = CallPhase::Ended;
        self.ended_reason = Some(reason);
        self.invited_devices.clear();
        self.answer_winner = None;
        self.gates.clear();
    }

    /// Elapsed connected time only. No timer is exposed during setup/reconnect.
    pub fn connected_elapsed_ms(&self, monotonic_ms: u64) -> Option<u64> {
        match self.phase {
            CallPhase::Connected => Some(
                self.elapsed_before_connection_ms.saturating_add(
                    self.connected_at
                        .map_or(0, |t| monotonic_ms.saturating_sub(t)),
                ),
            ),
            CallPhase::Ended if self.elapsed_before_connection_ms > 0 => {
                Some(self.elapsed_before_connection_ms)
            }
            _ => None,
        }
    }
}

/// Opaque FFI wrapper. It carries no cryptographic material; callers must not
/// advance trust gates until independent transport/core checks have succeeded.
pub struct SereinCallLifecycle(CallLifecycle);

fn ffi_status(result: Result<(), CallLifecycleError>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(CallLifecycleError::InvalidInput) => -1,
        Err(CallLifecycleError::InvalidTransition) => -2,
        Err(CallLifecycleError::WrongDevice) => -3,
        Err(CallLifecycleError::NotReady) => -4,
        Err(CallLifecycleError::Capacity) => -5,
    }
}

unsafe fn ffi_id(ptr: *const u8) -> Option<[u8; 16]> {
    if ptr.is_null() {
        return None;
    }
    let mut id = [0u8; 16];
    // SAFETY: the ABI requires every non-null ID pointer to reference 16 readable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(ptr, id.as_mut_ptr(), id.len());
    }
    Some(id)
}

/// # Safety
/// Non-null identifiers must each reference 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_new(
    call_id: *const u8,
    local_device_id: *const u8,
) -> *mut SereinCallLifecycle {
    let (Some(call_id), Some(device_id)) = (unsafe { ffi_id(call_id) }, unsafe {
        ffi_id(local_device_id)
    }) else {
        return core::ptr::null_mut();
    };
    CallLifecycle::new(call_id, device_id)
        .map(|call| Box::into_raw(Box::new(SereinCallLifecycle(call))))
        .unwrap_or(core::ptr::null_mut())
}

/// # Safety
/// `handle` must be a live pointer returned by `serein_core_call_lifecycle_new`.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_free(handle: *mut SereinCallLifecycle) {
    if !handle.is_null() {
        // SAFETY: ownership is returned exactly once by the matching `new` function.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Returns phase values 0..=5, or -1 for a null handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_phase(
    handle: *const SereinCallLifecycle,
) -> i32 {
    // SAFETY: callers must provide a live opaque handle.
    unsafe { handle.as_ref() }.map_or(-1, |h| h.0.phase() as i32)
}

/// # Safety
/// `handle` must be live and `device_id` must reference 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_invite_delivered(
    handle: *mut SereinCallLifecycle,
    device_id: *const u8,
) -> i32 {
    let (Some(handle), Some(device)) = (unsafe { handle.as_mut() }, unsafe { ffi_id(device_id) })
    else {
        return -1;
    };
    ffi_status(handle.0.note_invite_delivered(device))
}

/// # Safety
/// `handle` must be live and `device_id` must reference 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_answer_won(
    handle: *mut SereinCallLifecycle,
    device_id: *const u8,
) -> i32 {
    let (Some(handle), Some(device)) = (unsafe { handle.as_mut() }, unsafe { ffi_id(device_id) })
    else {
        return -1;
    };
    ffi_status(handle.0.answer_won(device))
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_peer_identity_verified(
    handle: *mut SereinCallLifecycle,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.verify_peer_identity())
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_epoch_verified(
    handle: *mut SereinCallLifecycle,
    expected_epoch: u64,
    peer_epoch: u64,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.verify_membership_epoch(expected_epoch, peer_epoch))
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_layer1_confirmed(
    handle: *mut SereinCallLifecycle,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.confirm_layer1())
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_layer2_confirmed(
    handle: *mut SereinCallLifecycle,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.confirm_layer2())
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_media_ready(
    handle: *mut SereinCallLifecycle,
    monotonic_ms: u64,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.media_ready(monotonic_ms))
}

/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_begin_reconnect(
    handle: *mut SereinCallLifecycle,
    monotonic_ms: u64,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    ffi_status(handle.0.begin_reconnect(monotonic_ms))
}

/// Ends immediately. Reason values are the `CallEndReason` discriminants 1..=8.
/// # Safety
/// `handle` must be a live, uniquely borrowed lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_end(
    handle: *mut SereinCallLifecycle,
    reason: u8,
    monotonic_ms: u64,
) -> i32 {
    let Some(handle) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    let reason = match reason {
        1 => CallEndReason::LocalEnd,
        2 => CallEndReason::RemoteEnd,
        3 => CallEndReason::Declined,
        4 => CallEndReason::RingTimeout,
        5 => CallEndReason::SetupTimeout,
        6 => CallEndReason::AuthorizationFailed,
        7 => CallEndReason::MediaFailed,
        8 => CallEndReason::ReconnectExpired,
        _ => return -1,
    };
    handle.0.end(reason, monotonic_ms);
    1
}

/// Connected milliseconds, or -1 until genuinely Connected (and after an
/// unconnected end); the value pauses during reconnect.
/// # Safety
/// `handle` must reference a live lifecycle handle.
#[no_mangle]
pub unsafe extern "C" fn serein_core_call_lifecycle_connected_elapsed_ms(
    handle: *const SereinCallLifecycle,
    monotonic_ms: u64,
) -> i64 {
    // SAFETY: callers must provide a live opaque handle.
    let Some(handle) = (unsafe { handle.as_ref() }) else {
        return -1;
    };
    handle
        .0
        .connected_elapsed_ms(monotonic_ms)
        .map_or(-1, |elapsed| elapsed.min(i64::MAX as u64) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    #[test]
    fn lifecycle_ffi_preserves_connected_gates_reconnect_pause_and_end_cleanup() {
        let call = id(11);
        let local = id(12);
        let peer = id(13);
        // SAFETY: all ID buffers have their required 16-byte length and the handle is freed once.
        let handle = unsafe { serein_core_call_lifecycle_new(call.as_ptr(), local.as_ptr()) };
        assert!(!handle.is_null());
        unsafe {
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Creating as i32
            );
            assert_eq!(
                serein_core_call_lifecycle_connected_elapsed_ms(handle, 0),
                -1
            );
            assert_eq!(
                serein_core_call_lifecycle_invite_delivered(handle, peer.as_ptr()),
                1
            );
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Ringing as i32
            );
            assert_eq!(
                serein_core_call_lifecycle_answer_won(handle, peer.as_ptr()),
                1
            );
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Connecting as i32
            );
            assert_eq!(serein_core_call_lifecycle_media_ready(handle, 10), -4);
            assert_eq!(serein_core_call_lifecycle_peer_identity_verified(handle), 1);
            assert_eq!(serein_core_call_lifecycle_epoch_verified(handle, 7, 7), 1);
            assert_eq!(serein_core_call_lifecycle_layer1_confirmed(handle), 1);
            assert_eq!(serein_core_call_lifecycle_layer2_confirmed(handle), 1);
            assert_eq!(serein_core_call_lifecycle_media_ready(handle, 10), 1);
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Connected as i32
            );
            assert!(serein_core_call_lifecycle_connected_elapsed_ms(handle, 10) >= 0);
            assert_eq!(serein_core_call_lifecycle_begin_reconnect(handle, 20), 1);
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Reconnecting as i32
            );
            assert_eq!(
                serein_core_call_lifecycle_connected_elapsed_ms(handle, 0),
                -1
            );
            assert_eq!(serein_core_call_lifecycle_end(handle, 1, 30), 1);
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Ended as i32
            );
            serein_core_call_lifecycle_free(handle);
        }
    }

    #[test]
    fn lifecycle_ffi_rejects_an_uninvited_answer_winner() {
        let call = id(21);
        let local = id(22);
        let invited = id(23);
        let sibling = id(24);
        // SAFETY: IDs are fixed-size and handle remains exclusively owned here.
        let handle = unsafe { serein_core_call_lifecycle_new(call.as_ptr(), local.as_ptr()) };
        assert!(!handle.is_null());
        unsafe {
            assert_eq!(
                serein_core_call_lifecycle_invite_delivered(handle, invited.as_ptr()),
                1
            );
            assert_eq!(
                serein_core_call_lifecycle_answer_won(handle, sibling.as_ptr()),
                -3
            );
            assert_eq!(
                serein_core_call_lifecycle_phase(handle),
                CallPhase::Ringing as i32
            );
            serein_core_call_lifecycle_free(handle);
        }
    }

    #[test]
    fn call_creation_does_not_ring_until_an_invited_device_is_reached() {
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        assert_eq!(call.phase(), CallPhase::Creating);
        assert_eq!(call.connected_elapsed_ms(0), None);
        call.note_invite_delivered(id(3)).unwrap();
        assert_eq!(call.phase(), CallPhase::Ringing);
    }

    #[test]
    fn answer_is_first_winner_only_and_must_be_an_invited_device() {
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        call.note_invite_delivered(id(3)).unwrap();
        call.note_invite_delivered(id(4)).unwrap();
        assert_eq!(call.answer_won(id(9)), Err(CallLifecycleError::WrongDevice));
        call.answer_won(id(3)).unwrap();
        assert_eq!(
            call.answer_won(id(4)),
            Err(CallLifecycleError::InvalidTransition)
        );
        assert_eq!(call.answer_winner(), Some(id(3)));
        assert_eq!(call.phase(), CallPhase::Connecting);
    }

    #[test]
    fn setup_acknowledgement_alone_never_marks_connected_or_starts_timer() {
        let now = 10;
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        call.note_invite_delivered(id(3)).unwrap();
        call.answer_won(id(3)).unwrap();
        assert_eq!(call.media_ready(now), Err(CallLifecycleError::NotReady));
        call.verify_peer_identity().unwrap();
        call.verify_membership_epoch(7, 7).unwrap();
        call.confirm_layer1().unwrap();
        assert_eq!(call.media_ready(now), Err(CallLifecycleError::NotReady));
        call.confirm_layer2().unwrap();
        assert_eq!(call.phase(), CallPhase::Connecting);
        assert_eq!(call.connected_elapsed_ms(now), None);
        call.media_ready(now).unwrap();
        assert_eq!(call.phase(), CallPhase::Connected);
        assert_eq!(call.connected_elapsed_ms(now), Some(0));
    }

    #[test]
    fn key_confirmation_cannot_precede_pinned_identity_and_membership_checks() {
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        call.note_invite_delivered(id(3)).unwrap();
        call.answer_won(id(3)).unwrap();
        assert_eq!(call.confirm_layer1(), Err(CallLifecycleError::NotReady));
        assert_eq!(call.confirm_layer2(), Err(CallLifecycleError::NotReady));
        assert_eq!(
            call.verify_membership_epoch(0, 0),
            Err(CallLifecycleError::InvalidInput)
        );
        assert_eq!(
            call.verify_membership_epoch(4, 5),
            Err(CallLifecycleError::NotReady)
        );
    }

    #[test]
    fn reconnect_pauses_timer_and_requires_all_setup_gates_again() {
        let t0 = 100;
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        call.note_invite_delivered(id(3)).unwrap();
        call.answer_won(id(3)).unwrap();
        call.verify_peer_identity().unwrap();
        call.verify_membership_epoch(2, 2).unwrap();
        call.confirm_layer1().unwrap();
        call.confirm_layer2().unwrap();
        call.media_ready(t0).unwrap();
        let lost = t0 + 9_000;
        call.begin_reconnect(lost).unwrap();
        assert_eq!(call.phase(), CallPhase::Reconnecting);
        assert_eq!(call.connected_elapsed_ms(lost), None);
        let recovered = lost + 30_000;
        call.verify_peer_identity().unwrap();
        call.verify_membership_epoch(2, 2).unwrap();
        call.confirm_layer1().unwrap();
        call.confirm_layer2().unwrap();
        call.media_ready(recovered).unwrap();
        assert_eq!(call.phase(), CallPhase::Connected);
        assert_eq!(call.connected_elapsed_ms(recovered), Some(9_000));
        assert_eq!(call.connected_elapsed_ms(recovered + 4_000), Some(13_000));
    }

    #[test]
    fn end_discards_answer_and_gate_state_and_exposes_no_running_timer() {
        let t0 = 100;
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        call.note_invite_delivered(id(3)).unwrap();
        call.answer_won(id(3)).unwrap();
        call.verify_peer_identity().unwrap();
        call.verify_membership_epoch(1, 1).unwrap();
        call.confirm_layer1().unwrap();
        call.confirm_layer2().unwrap();
        call.media_ready(t0).unwrap();
        call.end(CallEndReason::LocalEnd, t0 + 1_000);
        assert_eq!(call.phase(), CallPhase::Ended);
        assert_eq!(call.answer_winner(), None);
        assert_eq!(call.ended_reason(), Some(CallEndReason::LocalEnd));
        assert!(call.connected_elapsed_ms(0).is_some());
        assert_eq!(
            call.answer_won(id(3)),
            Err(CallLifecycleError::InvalidTransition)
        );
    }

    #[test]
    fn invite_device_set_is_bounded() {
        let mut call = CallLifecycle::new(id(1), id(2)).unwrap();
        for n in 1..=MAX_INVITED_DEVICES {
            call.note_invite_delivered([n as u8; 16]).unwrap();
        }
        assert_eq!(
            call.note_invite_delivered([200; 16]),
            Err(CallLifecycleError::Capacity)
        );
    }
}
