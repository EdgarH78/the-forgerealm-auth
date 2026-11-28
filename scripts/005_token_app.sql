-- AtlasForge for Foundry PR-6 (ERD AD10, AD11, MC2): which app a token login
-- was started for, carried to the refresh tokens it issues so refresh reissues
-- the same audience. NULL is a session login, as every row before this was.
-- Nullable with no default: a metadata-only change. The previous release still
-- runs after it because its statements never name the column. The deploy
-- workflow's migrate job applies it before the release that reads it goes live
-- (the service refuses to start without it). Safe to run twice.
--
-- Rollback: the previous release ignores app, so it would refresh a Foundry
-- refresh token into a full session token. When rolling the code back, also run
--   UPDATE forgerealm_auth.refresh_tokens SET revoked = true WHERE app IS NOT NULL;
-- The columns can stay.
BEGIN;

-- Fail fast instead of queueing behind a long transaction on either table.
SET LOCAL lock_timeout = '5s';

ALTER TABLE forgerealm_auth.token_logins ADD COLUMN IF NOT EXISTS app TEXT;
ALTER TABLE forgerealm_auth.refresh_tokens ADD COLUMN IF NOT EXISTS app TEXT;

COMMIT;
