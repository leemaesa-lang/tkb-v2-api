-- Additive schema for consumer/merchant extension APIs.
-- This file intentionally does not alter coupons, coupon_claims, existing data,
-- dashboard, runtime configuration, or any production database.
-- Apply only to a disposable QA/Sandbox schema after the existing coupon tables.

CREATE TABLE IF NOT EXISTS extension_idempotency_keys (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  operation VARCHAR(64) NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  idempotency_key CHAR(36) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  response_status SMALLINT UNSIGNED DEFAULT NULL,
  response_json MEDIUMTEXT DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_extension_idem (operation, actor_ref, idempotency_key),
  KEY idx_extension_idem_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS campaigns (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  merchant_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  body TEXT NOT NULL,
  linked_coupon_id BIGINT UNSIGNED DEFAULT NULL,
  status ENUM('draft','published','ended','deleted') NOT NULL DEFAULT 'draft',
  starts_at DATETIME DEFAULT NULL,
  ends_at DATETIME DEFAULT NULL,
  version INT UNSIGNED NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  deleted_at DATETIME DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_campaign_owner_status (merchant_ref,status,id),
  KEY idx_campaign_feed (status,starts_at,ends_at,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS campaign_audit_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  campaign_id BIGINT UNSIGNED NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  action VARCHAR(32) NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  version INT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_campaign_audit (campaign_id,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_conversations (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  consumer_ref VARCHAR(64) NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  status ENUM('open','closed') NOT NULL DEFAULT 'open',
  last_message_at DATETIME DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_chat_pair (consumer_ref,merchant_ref),
  KEY idx_chat_merchant (merchant_ref,last_message_at,id),
  KEY idx_chat_consumer (consumer_ref,last_message_at,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_messages (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  conversation_id BIGINT UNSIGNED NOT NULL,
  sender_role ENUM('consumer','merchant') NOT NULL,
  sender_ref VARCHAR(96) NOT NULL,
  body TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_chat_messages (conversation_id,id),
  CONSTRAINT fk_chat_message_conversation FOREIGN KEY (conversation_id) REFERENCES chat_conversations(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS chat_participant_reads (
  conversation_id BIGINT UNSIGNED NOT NULL,
  participant_role ENUM('consumer','merchant') NOT NULL,
  participant_ref VARCHAR(96) NOT NULL,
  last_read_message_id BIGINT UNSIGNED DEFAULT NULL,
  read_at DATETIME DEFAULT NULL,
  PRIMARY KEY (conversation_id,participant_role,participant_ref),
  CONSTRAINT fk_chat_read_conversation FOREIGN KEY (conversation_id) REFERENCES chat_conversations(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reservations (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  consumer_ref VARCHAR(64) NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  appointment_at DATETIME NOT NULL,
  party_size SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  note VARCHAR(500) DEFAULT NULL,
  status ENUM('pending','approved','rejected','visited','no_show','cancelled') NOT NULL DEFAULT 'pending',
  version INT UNSIGNED NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_reservation_consumer (consumer_ref,status,appointment_at,id),
  KEY idx_reservation_merchant (merchant_ref,status,appointment_at,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reservation_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  reservation_id BIGINT UNSIGNED NOT NULL,
  actor_role ENUM('consumer','merchant') NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  from_status VARCHAR(24) DEFAULT NULL,
  to_status VARCHAR(24) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_reservation_events (reservation_id,id),
  CONSTRAINT fk_reservation_event FOREIGN KEY (reservation_id) REFERENCES reservations(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS merchant_opportunities (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  merchant_ref VARCHAR(64) NOT NULL,
  kind ENUM('trial','job') NOT NULL,
  title VARCHAR(120) NOT NULL,
  description TEXT NOT NULL,
  status ENUM('published','closed') NOT NULL DEFAULT 'published',
  deadline_at DATETIME DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_opportunity_owner (merchant_ref,status,id),
  KEY idx_opportunity_feed (kind,status,deadline_at,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS opportunity_applications (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  opportunity_id BIGINT UNSIGNED NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  answer VARCHAR(1000) NOT NULL DEFAULT '',
  status ENUM('submitted','selected','rejected','cancelled','archived') NOT NULL DEFAULT 'submitted',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  archived_at DATETIME DEFAULT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_opportunity_consumer (opportunity_id,consumer_ref),
  KEY idx_application_owner (merchant_ref,status,id),
  KEY idx_application_consumer (consumer_ref,status,id),
  CONSTRAINT fk_application_opportunity FOREIGN KEY (opportunity_id) REFERENCES merchant_opportunities(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS application_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  application_id BIGINT UNSIGNED NOT NULL,
  actor_role ENUM('consumer','merchant') NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  action VARCHAR(24) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_application_events (application_id,id),
  CONSTRAINT fk_application_event FOREIGN KEY (application_id) REFERENCES opportunity_applications(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS app_notifications (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  owner_role ENUM('consumer','merchant') NOT NULL,
  owner_ref VARCHAR(96) NOT NULL,
  title VARCHAR(160) NOT NULL,
  body VARCHAR(500) NOT NULL,
  related_type VARCHAR(32) DEFAULT NULL,
  related_id VARCHAR(64) DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  read_at DATETIME DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_notification_owner (owner_role,owner_ref,created_at,id),
  KEY idx_notification_unread (owner_role,owner_ref,read_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wallet_accounts (
  owner_role ENUM('consumer','merchant') NOT NULL,
  owner_ref VARCHAR(64) NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'KRW',
  balance BIGINT NOT NULL DEFAULT 0,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (owner_role,owner_ref),
  CONSTRAINT chk_wallet_balance_nonnegative CHECK (balance >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wallet_ledger (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  owner_role ENUM('consumer','merchant') NOT NULL,
  owner_ref VARCHAR(64) NOT NULL,
  amount BIGINT NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'KRW',
  entry_type ENUM('internal_credit','campaign_ad_spend') NOT NULL,
  reference_id VARCHAR(64) NOT NULL,
  idempotency_key CHAR(36) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_wallet_ledger_idem (owner_role,owner_ref,idempotency_key),
  KEY idx_wallet_ledger_owner (owner_role,owner_ref,id),
  KEY idx_wallet_ledger_reference (reference_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS merchant_store_profiles (
  merchant_ref VARCHAR(64) NOT NULL,
  store_name VARCHAR(120) NOT NULL,
  address VARCHAR(512) NOT NULL DEFAULT '',
  phone VARCHAR(32) NOT NULL DEFAULT '',
  latitude DECIMAL(10,7) DEFAULT NULL,
  longitude DECIMAL(10,7) DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (merchant_ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS store_profile_audit (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  merchant_ref VARCHAR(64) NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  action VARCHAR(24) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_store_audit (merchant_ref,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS merchant_member_roles (
  auth_id BIGINT UNSIGNED NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  role ENUM('owner','admin','staff') NOT NULL DEFAULT 'staff',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (auth_id),
  KEY idx_member_roles_owner (merchant_ref,role,auth_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS support_tickets (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  consumer_ref VARCHAR(64) NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  subject VARCHAR(160) NOT NULL,
  status ENUM('open','waiting_consumer','waiting_merchant','closed') NOT NULL DEFAULT 'open',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_support_consumer (consumer_ref,status,id),
  KEY idx_support_merchant (merchant_ref,status,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS support_ticket_messages (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ticket_id BIGINT UNSIGNED NOT NULL,
  sender_role ENUM('consumer','merchant') NOT NULL,
  sender_ref VARCHAR(96) NOT NULL,
  body TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_support_messages (ticket_id,id),
  CONSTRAINT fk_support_message_ticket FOREIGN KEY (ticket_id) REFERENCES support_tickets(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS support_ticket_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ticket_id BIGINT UNSIGNED NOT NULL,
  actor_role ENUM('consumer','merchant') NOT NULL,
  actor_ref VARCHAR(96) NOT NULL,
  action VARCHAR(24) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_support_events (ticket_id,id),
  CONSTRAINT fk_support_event_ticket FOREIGN KEY (ticket_id) REFERENCES support_tickets(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
