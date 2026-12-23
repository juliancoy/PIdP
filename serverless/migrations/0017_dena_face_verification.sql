CREATE TABLE dena_face_verifications (
  subject TEXT PRIMARY KEY,
  canonical_user_id TEXT NOT NULL,
  review_code_hash TEXT UNIQUE,
  review_expires_at INTEGER,
  verified_at INTEGER,
  reviewer_id TEXT,
  revoked_at INTEGER,
  revoked_by TEXT
);
CREATE INDEX dena_face_verifications_canonical ON dena_face_verifications(canonical_user_id);
