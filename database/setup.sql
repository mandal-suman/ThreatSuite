-- Optional MySQL/MariaDB database and least-privilege user setup
-- Run with a privileged MySQL account: sudo mysql < database/setup.sql

CREATE DATABASE IF NOT EXISTS threatsuite
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

CREATE DATABASE IF NOT EXISTS threatsuite_test
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

-- Replace the placeholder password before running in any non-local environment.
-- CREATE USER IF NOT EXISTS 'threatsuite_app'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
-- GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER ON threatsuite.* TO 'threatsuite_app'@'127.0.0.1';
-- GRANT ALL PRIVILEGES ON threatsuite_test.* TO 'threatsuite_app'@'127.0.0.1';
-- FLUSH PRIVILEGES;
