-- Push token custody.
--
-- What this is: the provider credential that lets a wake-up reach one device, and the
-- one-shot nonce that lets that device turn a wake-up into a ringing call.
--
-- What this is NOT: a call record. Nothing here names a caller, a recipient, a message or a
-- conversation. A row exists only while the device is registered, is overwritten in place on
-- every re-registration, and is deleted the moment the device clears push or the provider says
-- the token is dead (404/410). The nonce rows are not a history either: they are deleted by the
-- very statement that reads them, and expire after the invitation window.

CREATE TABLE IF NOT EXISTS device_push_tokens (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    platform TEXT NOT NULL CHECK (platform IN ('ios','android')),
    token TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, platform)
);

-- The claim lookup is by hash; a full table scan on every wake-up would be the only cost.
CREATE TABLE IF NOT EXISTS call_ring_nonces (
    nonce_hash BYTEA PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    call_id UUID NOT NULL,
    media_mode TEXT NOT NULL CHECK (media_mode IN ('audio','video')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '120 seconds'
);

CREATE INDEX IF NOT EXISTS call_ring_nonces_device ON call_ring_nonces(device_id, expires_at);
CREATE INDEX IF NOT EXISTS call_ring_nonces_expiry ON call_ring_nonces(expires_at);
