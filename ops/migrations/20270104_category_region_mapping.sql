-- Apply after 20270103_membership_wallet_credit_lifecycle.sql.
-- No master data is seeded and existing rows remain unchanged.

CREATE TABLE category_master (
    category_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    category_name VARCHAR(120) NOT NULL,
    sort_order INT NOT NULL DEFAULT 0,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (category_code),
    KEY ix_category_master_active_code (is_active, sort_order, category_code),
    CONSTRAINT ck_category_master_is_active CHECK (is_active IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE subcategory_master (
    category_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    subcategory_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    subcategory_name VARCHAR(120) NOT NULL,
    sort_order INT NOT NULL DEFAULT 0,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (subcategory_code),
    UNIQUE KEY uq_subcategory_master_category_pair (category_code, subcategory_code),
    KEY ix_subcategory_master_active_code (category_code, is_active, sort_order, subcategory_code),
    CONSTRAINT ck_subcategory_master_is_active CHECK (is_active IN (0, 1)),
    CONSTRAINT fk_subcategory_master_category
        FOREIGN KEY (category_code) REFERENCES category_master (category_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE coupons
    ADD COLUMN category_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD COLUMN subcategory_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD KEY ix_coupons_category_pair (category_code, subcategory_code),
    ADD CONSTRAINT ck_coupons_category_pair
        CHECK ((category_code IS NULL AND subcategory_code IS NULL)
            OR (category_code IS NOT NULL AND subcategory_code IS NOT NULL)),
    ADD CONSTRAINT fk_coupons_subcategory_pair
        FOREIGN KEY (category_code, subcategory_code)
        REFERENCES subcategory_master (category_code, subcategory_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

-- Parent metadata is intentionally nullable and is never derived from region_code.
-- Only verified parent associations may populate this column.
ALTER TABLE region_master
    ADD COLUMN parent_region_code VARCHAR(32) NULL AFTER region_code,
    ADD KEY ix_region_master_parent_active (parent_region_code, is_active),
    ADD CONSTRAINT fk_region_master_parent
        FOREIGN KEY (parent_region_code) REFERENCES region_master (region_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

CREATE TABLE region_code_mappings (
    source_system VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    source_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    region_code VARCHAR(32) NOT NULL,
    valid_from DATETIME(6) NOT NULL,
    valid_to DATETIME(6) NULL,
    source_revision VARCHAR(128) NULL,
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (source_system, source_code, region_code, valid_from),
    KEY ix_region_code_mappings_lookup
        (source_system, source_code, is_verified, valid_from, valid_to),
    KEY ix_region_code_mappings_region (region_code),
    CONSTRAINT ck_region_code_mappings_validity
        CHECK (valid_to IS NULL OR valid_to > valid_from),
    CONSTRAINT ck_region_code_mappings_is_verified CHECK (is_verified IN (0, 1)),
    CONSTRAINT fk_region_code_mappings_region
        FOREIGN KEY (region_code) REFERENCES region_master (region_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
