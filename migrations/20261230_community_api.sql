-- Additive community API schema. Apply only after 20261230_extension_api.sql
-- in a disposable QA/Sandbox schema. Existing coupon and chat rows are untouched.

CREATE TABLE IF NOT EXISTS community_meetings (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  owner_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  topic VARCHAR(60) NOT NULL,
  region_label VARCHAR(80) NOT NULL,
  description VARCHAR(2000) NOT NULL,
  max_members INT UNSIGNED DEFAULT NULL,
  recruitment_status ENUM('open','closed') NOT NULL DEFAULT 'open',
  version INT UNSIGNED NOT NULL DEFAULT 1,
  partner_merchant_ref VARCHAR(64) DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_community_meeting_feed (recruitment_status,region_label,created_at,id),
  KEY idx_community_meeting_owner (owner_ref,id),
  KEY idx_community_meeting_partner (partner_merchant_ref,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS community_meeting_members (
  meeting_id BIGINT UNSIGNED NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  role ENUM('host','member') NOT NULL DEFAULT 'member',
  status ENUM('active','cancelled') NOT NULL DEFAULT 'active',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (meeting_id,consumer_ref),
  KEY idx_community_member_consumer (consumer_ref,status,meeting_id),
  CONSTRAINT fk_community_member_meeting FOREIGN KEY (meeting_id) REFERENCES community_meetings(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS meeting_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  meeting_id BIGINT UNSIGNED NOT NULL,
  created_by_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  starts_at DATETIME NOT NULL,
  place VARCHAR(255) NOT NULL,
  capacity INT UNSIGNED DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_meeting_event_schedule (meeting_id,starts_at,id),
  CONSTRAINT fk_meeting_event_meeting FOREIGN KEY (meeting_id) REFERENCES community_meetings(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS meeting_event_attendees (
  event_id BIGINT UNSIGNED NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  status ENUM('going','cancelled') NOT NULL DEFAULT 'going',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (event_id,consumer_ref),
  KEY idx_event_attendee_consumer (consumer_ref,status,event_id),
  CONSTRAINT fk_event_attendee_event FOREIGN KEY (event_id) REFERENCES meeting_events(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS market_items (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  seller_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  category VARCHAR(60) NOT NULL,
  description VARCHAR(4000) NOT NULL,
  price BIGINT UNSIGNED NOT NULL DEFAULT 0,
  region_label VARCHAR(80) NOT NULL,
  status ENUM('available','reserved','sold') NOT NULL DEFAULT 'available',
  version INT UNSIGNED NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_market_feed (status,region_label,created_at,id),
  KEY idx_market_seller (seller_ref,status,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS community_chat_rooms (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  room_type ENUM('meeting','market') NOT NULL,
  meeting_id BIGINT UNSIGNED DEFAULT NULL,
  market_item_id BIGINT UNSIGNED DEFAULT NULL,
  buyer_ref VARCHAR(64) DEFAULT NULL,
  seller_ref VARCHAR(64) DEFAULT NULL,
  status ENUM('open','closed') NOT NULL DEFAULT 'open',
  created_by_ref VARCHAR(64) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_community_meeting_room (meeting_id),
  UNIQUE KEY uq_community_market_room (market_item_id,buyer_ref,seller_ref),
  KEY idx_community_chat_created (created_by_ref,id),
  CONSTRAINT fk_community_room_meeting FOREIGN KEY (meeting_id) REFERENCES community_meetings(id),
  CONSTRAINT fk_community_room_market FOREIGN KEY (market_item_id) REFERENCES market_items(id),
  CONSTRAINT chk_community_room_target CHECK (
    (room_type='meeting' AND meeting_id IS NOT NULL AND market_item_id IS NULL AND buyer_ref IS NULL AND seller_ref IS NULL)
    OR
    (room_type='market' AND meeting_id IS NULL AND market_item_id IS NOT NULL AND buyer_ref IS NOT NULL AND seller_ref IS NOT NULL)
  )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS community_chat_messages (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  room_id BIGINT UNSIGNED NOT NULL,
  sender_ref VARCHAR(64) NOT NULL,
  body VARCHAR(4000) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_community_chat_messages (room_id,id),
  CONSTRAINT fk_community_message_room FOREIGN KEY (room_id) REFERENCES community_chat_rooms(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS community_chat_reads (
  room_id BIGINT UNSIGNED NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  last_read_message_id BIGINT UNSIGNED NOT NULL,
  read_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (room_id,consumer_ref),
  KEY idx_community_chat_read_consumer (consumer_ref,read_at),
  CONSTRAINT fk_community_read_room FOREIGN KEY (room_id) REFERENCES community_chat_rooms(id),
  CONSTRAINT fk_community_read_message FOREIGN KEY (last_read_message_id) REFERENCES community_chat_messages(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE campaigns
  ADD COLUMN IF NOT EXISTS community_placement ENUM('none','meeting_feed','meeting_detail') NOT NULL DEFAULT 'none' AFTER linked_coupon_id,
  ADD COLUMN IF NOT EXISTS linked_meeting_id BIGINT UNSIGNED DEFAULT NULL AFTER community_placement,
  ADD INDEX IF NOT EXISTS idx_campaign_community_placement (community_placement,linked_meeting_id,status,id);
