-- Two accounts for the transfer example. Author: Animesh Kumar Dubey
CREATE TABLE accounts (name VARCHAR(32) PRIMARY KEY, balance BIGINT NOT NULL CHECK (balance >= 0));
INSERT INTO accounts VALUES ('alice', 1000), ('bob', 1000);
