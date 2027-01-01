-- Fresh-install baseline for the TKB v2 consumer, merchant, and dashboard APIs.
-- Apply this file first, then apply later dated migrations in lexical order.
-- All mutable service tables use InnoDB because request handlers depend on row locks
-- and multi-table transactions.

CREATE TABLE business_accounts (
    business_account_id VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'ACTIVE',
    refresh_token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    refresh_expires_at DATETIME(6) NULL,
    PRIMARY KEY (business_account_id),
    UNIQUE KEY uq_business_accounts_email (email),
    KEY ix_business_accounts_refresh (refresh_token_hash, status, refresh_expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE store_ownerships (
    store_public_id VARCHAR(191) NOT NULL,
    business_account_id VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    merchant_ref VARCHAR(191) NOT NULL,
    store_name VARCHAR(191) NOT NULL,
    industry VARCHAR(120) NULL,
    phone VARCHAR(32) NULL,
    status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'ACTIVE',
    PRIMARY KEY (store_public_id),
    KEY ix_store_ownerships_account_status (business_account_id, status, store_public_id),
    KEY ix_store_ownerships_merchant_status (merchant_ref, status, store_name),
    CONSTRAINT fk_store_ownerships_business_account
        FOREIGN KEY (business_account_id)
        REFERENCES business_accounts (business_account_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE coupons (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    coupon_public_id VARCHAR(191) NOT NULL,
    merchant_ref VARCHAR(191) NOT NULL,
    title VARCHAR(120) NOT NULL,
    status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'draft',
    discount_type VARCHAR(32) NOT NULL,
    discount_value BIGINT UNSIGNED NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    issued_count INT UNSIGNED NOT NULL,
    claimed_count INT UNSIGNED NOT NULL DEFAULT 0,
    rules_json JSON NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    published_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_coupons_public_id (coupon_public_id),
    KEY ix_coupons_status_created (status, created_at, id),
    KEY ix_coupons_merchant_created (merchant_ref, created_at, id),
    KEY ix_coupons_merchant_public (merchant_ref, coupon_public_id),
    CONSTRAINT ck_coupons_issued_count CHECK (issued_count >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE coupon_claims (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    coupon_id BIGINT UNSIGNED NOT NULL,
    consumer_ref VARCHAR(191) NOT NULL,
    status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'claimed',
    claimed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_coupon_claims_coupon_id_id (coupon_id, id),
    KEY ix_coupon_claims_consumer_status (coupon_id, consumer_ref, status),
    KEY ix_coupon_claims_coupon_claimed (coupon_id, claimed_at, id),
    CONSTRAINT fk_coupon_claims_coupon
        FOREIGN KEY (coupon_id) REFERENCES coupons (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE wallet_deposits (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    entry_public_id VARCHAR(191) NOT NULL,
    store_public_id VARCHAR(191) NOT NULL,
    entry_type VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    amount_won BIGINT NOT NULL,
    balance_after_won BIGINT NOT NULL,
    coupon_public_id VARCHAR(191) NULL,
    idempotency_key VARCHAR(128) COLLATE utf8mb4_bin NULL,
    memo VARCHAR(255) NULL,
    occurred_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_wallet_deposits_entry_public_id (entry_public_id),
    UNIQUE KEY uq_wallet_deposits_store_idempotency (store_public_id, idempotency_key),
    KEY ix_wallet_deposits_store_occurred (store_public_id, occurred_at, entry_public_id),
    CONSTRAINT fk_wallet_deposits_store
        FOREIGN KEY (store_public_id) REFERENCES store_ownerships (store_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_wallet_deposits_coupon
        FOREIGN KEY (coupon_public_id) REFERENCES coupons (coupon_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE account_withdrawals (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    withdrawal_public_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    business_account_id VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    requested_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_account_withdrawals_public_id (withdrawal_public_id),
    KEY ix_account_withdrawals_account_status (business_account_id, status, requested_at),
    CONSTRAINT fk_account_withdrawals_business_account
        FOREIGN KEY (business_account_id)
        REFERENCES business_accounts (business_account_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE region_master (
    region_code VARCHAR(32) NOT NULL,
    sido_name VARCHAR(64) NOT NULL,
    sigungu_name VARCHAR(64) NOT NULL DEFAULT '',
    dong_name VARCHAR(64) NOT NULL DEFAULT '',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    PRIMARY KEY (region_code),
    KEY ix_region_master_active_code (is_active, region_code),
    CONSTRAINT ck_region_master_is_active CHECK (is_active IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
