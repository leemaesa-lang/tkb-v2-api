-- Apply after 0001_core_schema.sql on a fresh MariaDB database.
-- Existing production/staging systems are deliberately not touched by this change.

ALTER TABLE coupon_claims
    ADD COLUMN redeemed_at DATETIME(6) NULL AFTER claimed_at;

CREATE TABLE coupon_claim_idempotency (
    consumer_hash BINARY(32) NOT NULL,
    idempotency_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    coupon_id BIGINT UNSIGNED NOT NULL,
    claim_id BIGINT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (consumer_hash, idempotency_key),
    UNIQUE KEY uq_coupon_claim_idempotency_claim (claim_id),
    CONSTRAINT fk_coupon_claim_idempotency_claim
        FOREIGN KEY (coupon_id, claim_id)
        REFERENCES coupon_claims (coupon_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE coupon_redemption_idempotency (
    store_public_id VARCHAR(191) NOT NULL,
    idempotency_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    coupon_public_id VARCHAR(191) NOT NULL,
    claim_id BIGINT UNSIGNED NOT NULL,
    redeemed_at DATETIME(6) NOT NULL,
    PRIMARY KEY (store_public_id, idempotency_key),
    UNIQUE KEY uq_coupon_redemption_store_claim (store_public_id, claim_id),
    KEY ix_coupon_redemption_coupon (coupon_public_id),
    CONSTRAINT fk_coupon_redemption_store
        FOREIGN KEY (store_public_id) REFERENCES store_ownerships (store_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_coupon_redemption_coupon
        FOREIGN KEY (coupon_public_id) REFERENCES coupons (coupon_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_coupon_redemption_claim
        FOREIGN KEY (claim_id) REFERENCES coupon_claims (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE store_coupon_pins (
    store_public_id VARCHAR(191) NOT NULL,
    pin_salt BINARY(16) NOT NULL,
    pin_hash BINARY(32) NOT NULL,
    pin_iterations INT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (store_public_id),
    CONSTRAINT ck_store_coupon_pins_iterations
        CHECK (pin_iterations BETWEEN 210000 AND 1000000),
    CONSTRAINT fk_store_coupon_pins_store
        FOREIGN KEY (store_public_id) REFERENCES store_ownerships (store_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
