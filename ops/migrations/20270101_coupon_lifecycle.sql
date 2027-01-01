ALTER TABLE coupon_claims
    ADD COLUMN redeemed_at DATETIME(6) NULL;

CREATE TABLE coupon_claim_idempotency (
    consumer_hash BINARY(32) NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    coupon_id BIGINT NOT NULL,
    claim_id BIGINT NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (consumer_hash, idempotency_key)
) ENGINE=InnoDB;

CREATE TABLE coupon_redemption_idempotency (
    store_public_id VARCHAR(191) NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    coupon_public_id VARCHAR(191) NOT NULL,
    claim_id BIGINT NOT NULL,
    redeemed_at DATETIME(6) NOT NULL,
    PRIMARY KEY (store_public_id, idempotency_key),
    UNIQUE KEY uq_coupon_redemption_claim (store_public_id, claim_id)
) ENGINE=InnoDB;

CREATE TABLE store_coupon_pins (
    store_public_id VARCHAR(191) NOT NULL,
    pin_salt BINARY(16) NOT NULL,
    pin_hash BINARY(32) NOT NULL,
    pin_iterations INT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (store_public_id)
) ENGINE=InnoDB;
