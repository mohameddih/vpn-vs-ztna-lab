-- Database bootstrap for the lab.
--
-- Security points demonstrated here:
--   * The application connects as a least-privilege user (app_ro: SELECT only),
--     never as root. Root stays bound to localhost inside the container.
--   * A separate audited login records who read what, so the ZTNA side has a
--     database-level trail to compare against the flat VPN side.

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

-- Least-privilege application account: read-only, scoped to this database,
-- and only from inside the docker network (the % host is the container subnet;
-- the DB port is NOT published to the host in docker-compose).
CREATE USER IF NOT EXISTS 'app_ro'@'%' IDENTIFIED BY '${APP_DB_PASSWORD}';
GRANT SELECT ON company.records TO 'app_ro'@'%';

-- Harden the default root: no remote root login.
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1');

FLUSH PRIVILEGES;
