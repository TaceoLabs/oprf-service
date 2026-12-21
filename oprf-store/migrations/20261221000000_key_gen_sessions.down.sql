-- Refuse to run while a session has state: it can hold the pending share of a key that gets
-- registered, and dropping it would destroy key material. Wait until every session has ended.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM key_gen_sessions)
    THEN
        RAISE EXCEPTION 'refusing to undo the key_gen_sessions migration: sessions with state exist; dropping them would destroy key material';
    END IF;
END
$$;

DROP TRIGGER key_gen_sessions_set_updated_at ON key_gen_sessions;
DROP TABLE key_gen_sessions;
