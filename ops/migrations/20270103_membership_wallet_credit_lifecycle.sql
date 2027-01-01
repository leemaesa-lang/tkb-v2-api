-- Apply after 20270102_claim_public_uuid.sql.
-- Existing accounts receive no inferred signup time: membership rows are populated
-- only through the protected dashboard registration API.
CREATE TABLE business_memberships (
    business_account_id VARCHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    signup_at DATETIME(6) NULL,
    promotion_days INT UNSIGNED NULL,
    promotion_expires_at DATETIME(6) NULL,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (business_account_id),
    KEY ix_business_memberships_expiry (promotion_expires_at),
    CONSTRAINT ck_business_memberships_days
        CHECK (promotion_days IS NULL OR promotion_days > 0),
    CONSTRAINT fk_business_memberships_account
        FOREIGN KEY (business_account_id) REFERENCES business_accounts (business_account_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE consumer_memberships (
    consumer_ref VARCHAR(191) NOT NULL,
    signup_at DATETIME(6) NULL,
    promotion_days INT UNSIGNED NULL,
    promotion_expires_at DATETIME(6) NULL,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (consumer_ref),
    KEY ix_consumer_memberships_expiry (promotion_expires_at),
    CONSTRAINT ck_consumer_memberships_days
        CHECK (promotion_days IS NULL OR promotion_days > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Support large administrator-entered won amounts without an application-level cap.
ALTER TABLE wallet_deposits
    MODIFY COLUMN amount_won DECIMAL(65,0) NOT NULL,
    MODIFY COLUMN balance_after_won DECIMAL(65,0) NOT NULL,
    ADD COLUMN expires_at DATETIME(6) NULL AFTER occurred_at,
    ADD COLUMN clawback_at DATETIME(6) NULL AFTER expires_at;

CREATE TABLE wallet_credit_lots (
    lot_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    store_public_id VARCHAR(191) NOT NULL,
    source_entry_public_id VARCHAR(191) NOT NULL,
    amount_won DECIMAL(65,0) NOT NULL,
    remaining_won DECIMAL(65,0) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    clawback_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (lot_uuid),
    UNIQUE KEY uq_wallet_credit_lots_source_entry (source_entry_public_id),
    KEY ix_wallet_credit_lots_due (store_public_id, expires_at, clawback_at),
    CONSTRAINT ck_wallet_credit_lots_amounts
        CHECK (amount_won > 0 AND remaining_won >= 0 AND remaining_won <= amount_won),
    CONSTRAINT fk_wallet_credit_lots_store
        FOREIGN KEY (store_public_id) REFERENCES store_ownerships (store_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_wallet_credit_lots_source_entry
        FOREIGN KEY (source_entry_public_id) REFERENCES wallet_deposits (entry_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE wallet_credit_allocations (
    wallet_entry_public_id VARCHAR(191) NOT NULL,
    lot_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    amount_won DECIMAL(65,0) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (wallet_entry_public_id, lot_uuid),
    CONSTRAINT ck_wallet_credit_allocations_amount CHECK (amount_won > 0),
    CONSTRAINT fk_wallet_credit_allocations_entry
        FOREIGN KEY (wallet_entry_public_id) REFERENCES wallet_deposits (entry_public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_wallet_credit_allocations_lot
        FOREIGN KEY (lot_uuid) REFERENCES wallet_credit_lots (lot_uuid)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
