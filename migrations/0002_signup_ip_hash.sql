ALTER TABLE customer_accounts ADD COLUMN signup_ip_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_accounts_signup_ip ON customer_accounts(signup_ip_hash) WHERE signup_ip_hash IS NOT NULL;
