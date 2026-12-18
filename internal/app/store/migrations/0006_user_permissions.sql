ALTER TABLE users ADD COLUMN can_bulk_assign INTEGER NOT NULL DEFAULT 0;
UPDATE users SET can_bulk_assign = 1 WHERE role = 'security';
