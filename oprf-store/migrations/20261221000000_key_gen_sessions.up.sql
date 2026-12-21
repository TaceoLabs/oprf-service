-- The state of a key-gen session that has to survive a restart: what the party fixed before it
-- served its round 1 message, and the result it signed together with its pending share. A party
-- that is not a producer of a reshare has no round 1 state.
CREATE TABLE key_gen_sessions (
    session_id BIGINT PRIMARY KEY, -- u32 in the registry, BIGINT to convert it safely to i64
    oprf_key_id BYTEA NOT NULL,
    round1_state BYTEA,
    signed_result BYTEA,
    storage_format TEXT NOT NULL,
    data_key_id UUID NULL REFERENCES data_keys(id),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT key_gen_sessions_has_state
    CHECK (round1_state IS NOT NULL OR signed_result IS NOT NULL),
    CONSTRAINT key_gen_sessions_storage_format_check
    CHECK (storage_format IN ('direct', 'envelopeV1')),
    CONSTRAINT key_gen_sessions_data_key_matches_format
    CHECK ((storage_format = 'envelopeV1') = (data_key_id IS NOT NULL))
);

CREATE TRIGGER key_gen_sessions_set_updated_at
BEFORE UPDATE ON key_gen_sessions
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();
