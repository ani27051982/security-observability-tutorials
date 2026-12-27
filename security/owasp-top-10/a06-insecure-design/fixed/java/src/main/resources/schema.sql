-- The shop's tables: the database itself refuses negative balances, bad totals and unknown states.
-- Author: Animesh Kumar Dubey
CREATE TABLE wallets (owner VARCHAR(64) PRIMARY KEY, balance BIGINT NOT NULL CHECK (balance >= 0),
                      limit_day VARCHAR(10) NOT NULL DEFAULT '', withdrawn BIGINT NOT NULL DEFAULT 0);
CREATE TABLE orders (id BIGINT AUTO_INCREMENT PRIMARY KEY, owner VARCHAR(64) NOT NULL,
                     total BIGINT NOT NULL CHECK (total > 0),
                     status VARCHAR(16) NOT NULL CHECK (status IN ('created', 'paid', 'shipped')));
CREATE TABLE redemptions (owner VARCHAR(64) NOT NULL, coupon VARCHAR(32) NOT NULL, order_id BIGINT NOT NULL,
                          PRIMARY KEY (owner, coupon));
CREATE TABLE payouts (id BIGINT AUTO_INCREMENT PRIMARY KEY, ref VARCHAR(36) NOT NULL UNIQUE, owner VARCHAR(64) NOT NULL,
                      amount BIGINT NOT NULL, limit_day VARCHAR(10) NOT NULL, created BIGINT NOT NULL,
                      status VARCHAR(16) NOT NULL CHECK (status IN ('pending', 'paid', 'refused')));
INSERT INTO wallets (owner, balance) VALUES ('alice', 10000), ('bob', 10000);
