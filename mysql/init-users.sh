#!/bin/bash
# Runs once, on the database's first start (after 01-schema.sql).
# Creates the least-privilege application account with the password from .env.
# (MySQL does not expand ${VARS} inside .sql files, so this part is a script.)
set -euo pipefail

mysql --protocol=socket -uroot -p"${MYSQL_ROOT_PASSWORD}" <<SQL
CREATE USER IF NOT EXISTS 'app_ro'@'%' IDENTIFIED BY '${APP_DB_PASSWORD}';
GRANT SELECT ON company.records TO 'app_ro'@'%';
FLUSH PRIVILEGES;
SQL
