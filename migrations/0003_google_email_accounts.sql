ALTER TABLE customer_accounts ADD COLUMN email TEXT;
ALTER TABLE customer_accounts ADD COLUMN google_sub TEXT;
ALTER TABLE customer_accounts ADD COLUMN password_set INTEGER NOT NULL DEFAULT 1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_accounts_email ON customer_accounts(email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_accounts_google_sub ON customer_accounts(google_sub) WHERE google_sub IS NOT NULL;
