-- Apply after 20270104_category_region_mapping.sql.
-- Existing store rows remain unassigned. The canonical region system for newly
-- assigned values is MOIS_ADMIN_DONG; legacy administrative_code values are untouched.
ALTER TABLE store_ownerships
    ADD COLUMN region_code VARCHAR(32) NULL,
    ADD COLUMN region_code_system VARCHAR(64) NULL AFTER region_code,
    ADD COLUMN category_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD COLUMN subcategory_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD KEY ix_store_ownerships_region (region_code),
    ADD KEY ix_store_ownerships_category_pair (category_code, subcategory_code),
    ADD CONSTRAINT ck_store_ownerships_region_code
        CHECK (region_code IS NULL OR CHAR_LENGTH(region_code) = 10),
    ADD CONSTRAINT ck_store_ownerships_region_system
        CHECK (region_code_system IS NULL OR (region_code IS NOT NULL AND region_code_system = 'MOIS_ADMIN_DONG')),
    ADD CONSTRAINT ck_store_ownerships_category_pair
        CHECK ((category_code IS NULL AND subcategory_code IS NULL)
            OR (category_code IS NOT NULL AND subcategory_code IS NOT NULL)),
    ADD CONSTRAINT fk_store_ownerships_region
        FOREIGN KEY (region_code) REFERENCES region_master (region_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT fk_store_ownerships_subcategory_pair
        FOREIGN KEY (category_code, subcategory_code)
        REFERENCES subcategory_master (category_code, subcategory_code)
        ON UPDATE RESTRICT ON DELETE RESTRICT;
