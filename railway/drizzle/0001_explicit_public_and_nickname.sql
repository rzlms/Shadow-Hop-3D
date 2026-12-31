-- Existing rows remain private unless their token holder explicitly opts in.
ALTER TABLE leaderboard ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0 CHECK(is_public IN (0,1));
--> statement-breakpoint
-- Old Unicode keys were weaker; retain them and let their rightful holders
-- claim the stronger canonical key on authenticated access. Legacy names are
-- also checked at registration, even when private and not yet canonicalized.
ALTER TABLE leaderboard ADD COLUMN nickname_canonical TEXT;
--> statement-breakpoint
CREATE UNIQUE INDEX leaderboard_canonical_unique ON leaderboard(nickname_canonical) WHERE nickname_canonical IS NOT NULL;
--> statement-breakpoint
CREATE INDEX leaderboard_public_top ON leaderboard(is_public,best_score DESC,fastest_ms ASC,updated_at ASC);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS admin_attempts (
  subject_key TEXT PRIMARY KEY NOT NULL,
  window_start INTEGER NOT NULL,
  attempts INTEGER NOT NULL CHECK(attempts >= 0)
);
