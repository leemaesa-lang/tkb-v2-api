-- Apply after 0001_core_schema.sql and 20270101_coupon_lifecycle.sql.
-- Existing coupons remain unassigned (NULL); clients must not infer locations.

ALTER TABLE coupons
    ADD COLUMN target_region_codes JSON NULL AFTER rules_json;
