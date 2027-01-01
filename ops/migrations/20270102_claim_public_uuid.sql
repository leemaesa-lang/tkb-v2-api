-- Apply after 20270101_coupon_lifecycle.sql.
-- Preserve BIGINT IDs and all existing foreign keys; public UUIDs are additive.
ALTER TABLE coupon_claims
    ADD COLUMN claim_public_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL AFTER id;

UPDATE coupon_claims
SET claim_public_id = LOWER(UUID())
WHERE claim_public_id IS NULL;

ALTER TABLE coupon_claims
    MODIFY COLUMN claim_public_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    ADD UNIQUE KEY uq_coupon_claims_public_id (claim_public_id);
