CREATE TABLE IF NOT EXISTS leaderboard (
  token_hash TEXT PRIMARY KEY NOT NULL,
  nickname TEXT NOT NULL,
  nickname_key TEXT NOT NULL UNIQUE,
  best_score INTEGER NOT NULL CHECK(best_score >= 0 AND best_score <= 1000000),
  fastest_ms INTEGER CHECK(fastest_ms IS NULL OR (fastest_ms >= 1000 AND fastest_ms <= 180000)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS leaderboard_top ON leaderboard(best_score DESC, fastest_ms ASC, updated_at ASC);
