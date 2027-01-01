-- Apply after 0001_core_schema.sql and existing 20270101_* migrations.
-- Nullable fields preserve legacy records. Ambiguous merchant_ref rows remain unassigned.

ALTER TABLE store_ownerships
    ADD COLUMN road_address VARCHAR(500) NULL,
    ADD COLUMN detail_address VARCHAR(300) NULL,
    ADD COLUMN postal_code VARCHAR(20) NULL,
    ADD COLUMN province VARCHAR(80) NULL,
    ADD COLUMN district VARCHAR(120) NULL,
    ADD COLUMN administrative_district VARCHAR(120) NULL,
    ADD COLUMN administrative_code CHAR(10) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD COLUMN latitude DECIMAL(10, 7) NULL,
    ADD COLUMN longitude DECIMAL(10, 7) NULL,
    ADD COLUMN location_confirmed TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN extra_address VARCHAR(300) NULL,
    ADD COLUMN business_type VARCHAR(120) NULL,
    ADD COLUMN business_kind VARCHAR(120) NULL,
    ADD COLUMN representative VARCHAR(120) NULL,
    ADD COLUMN business_number VARCHAR(20) NULL,
    ADD COLUMN referrer_number VARCHAR(120) NULL,
    ADD COLUMN owner_phone VARCHAR(32) NULL,
    ADD COLUMN photo_count INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN operating TINYINT(1) NOT NULL DEFAULT 1,
    ADD COLUMN coupon_publish_on TINYINT(1) NOT NULL DEFAULT 1,
    ADD COLUMN coupon_exposure_on TINYINT(1) NOT NULL DEFAULT 1,
    ADD CONSTRAINT ck_store_ownerships_location_confirmed CHECK (location_confirmed IN (0, 1)),
    ADD CONSTRAINT ck_store_ownerships_latitude CHECK (latitude IS NULL OR (latitude >= -90 AND latitude <= 90)),
    ADD CONSTRAINT ck_store_ownerships_longitude CHECK (longitude IS NULL OR (longitude >= -180 AND longitude <= 180)),
    ADD CONSTRAINT ck_store_ownerships_operating CHECK (operating IN (0, 1)),
    ADD CONSTRAINT ck_store_ownerships_coupon_publish CHECK (coupon_publish_on IN (0, 1)),
    ADD CONSTRAINT ck_store_ownerships_coupon_exposure CHECK (coupon_exposure_on IN (0, 1));

ALTER TABLE coupons
    ADD COLUMN store_public_id VARCHAR(191) NULL AFTER merchant_ref,
    ADD KEY ix_coupons_store_created (store_public_id, created_at, id),
    ADD CONSTRAINT fk_coupons_store
        FOREIGN KEY (store_public_id) REFERENCES store_ownerships (store_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

-- Link only rows whose legacy merchant_ref resolves to exactly one ownership record.
UPDATE coupons AS c
JOIN (
    SELECT merchant_ref, MIN(store_public_id) AS store_public_id
    FROM store_ownerships
    GROUP BY merchant_ref
    HAVING COUNT(*) = 1
) AS unique_store ON unique_store.merchant_ref = c.merchant_ref
SET c.store_public_id = unique_store.store_public_id
WHERE c.store_public_id IS NULL;
