-- Database bootstrap for the lab.
--
-- Security points demonstrated here:
--   * The applications connect as a least-privilege user (app_ro: SELECT on one
--     table), never as root. Root can only log in from inside the container.

CREATE DATABASE IF NOT EXISTS company;
USE company;

CREATE TABLE IF NOT EXISTS records (
  id       INT AUTO_INCREMENT PRIMARY KEY,
  customer VARCHAR(100) NOT NULL,
  amount   DECIMAL(10,2) NOT NULL,
  created  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO records (customer, amount) VALUES
  ('Northwind Traders', 1999.00),
  ('Contoso Ltd',       4500.50),
  ('Fabrikam Inc',       320.75),
  ('Adventure Works',   8800.00);

-- The read-only application account (app_ro) is created by init-users.sh,
-- because its password comes from .env and MySQL does not expand variables
-- inside .sql files. Remote root login is disabled with MYSQL_ROOT_HOST=localhost.
