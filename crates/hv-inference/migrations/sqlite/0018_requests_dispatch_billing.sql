-- hv-inference store, SQLite edition, migration 0018_requests_dispatch_billing.
-- Paired with postgres/0018_requests_dispatch_billing.sql, which carries the
-- provenance (VIBE-3660, second part) and the meaning of the column and of
-- each value. The two files take the same logical change.
--
-- A nullable column with its own CHECK and no default is appended by ALTER
-- TABLE, as 0011 appended its four: the STRICT table, its other columns, its
-- CHECKs and its four indexes stay as 0017 left them, and every existing row
-- reads NULL, which a reader takes as not recorded.
ALTER TABLE hv_inference_requests ADD COLUMN dispatch_billing TEXT
  CONSTRAINT requests_dispatch_billing_check
  CHECK (dispatch_billing IN ('subscription_only', 'api_key_can_serve', 'team_settled'));
