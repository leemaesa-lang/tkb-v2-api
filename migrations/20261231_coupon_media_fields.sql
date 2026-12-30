-- Additive coupon media fields for the existing coupons table.
-- Safe for existing rows: new values are NULL; no existing data is rewritten.
-- Apply to the target QA schema only before deploying the compatible API code.
ALTER TABLE coupons
  ADD COLUMN IF NOT EXISTS image_url VARCHAR(2048) NULL,
  ADD COLUMN IF NOT EXISTS video_url VARCHAR(2048) NULL,
  ADD COLUMN IF NOT EXISTS thumbnail_url VARCHAR(2048) NULL;
