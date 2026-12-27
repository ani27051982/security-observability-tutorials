-- Postgres row-level security as a second line of defence against BOLA.
-- The application role cannot see rows of another owner even when a query forgets "AND owner_id = ...".
-- Author: Animesh Kumar Dubey
CREATE TABLE invoices (id bigint PRIMARY KEY, owner_id bigint NOT NULL, amount_cents bigint NOT NULL);
INSERT INTO invoices SELECT 1000 + g, 1 + g % 2, 1000 * g FROM generate_series(1, 30) AS g;

CREATE ROLE app_user NOLOGIN;
GRANT SELECT, UPDATE ON invoices TO app_user;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
-- The owner comes from a per-transaction setting the application sets from the verified token.
-- NULLIF: once SET LOCAL has run on a connection, the setting is '' (not NULL) in later transactions,
-- and ''::bigint is an error; NULL makes a query without a user return no rows.
CREATE POLICY invoices_owner ON invoices
  USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::bigint)
  WITH CHECK (owner_id = NULLIF(current_setting('app.user_id', true), '')::bigint);
