-- SELECT-only user for permission tests (test fixture only).
CREATE USER IF NOT EXISTS 'spreader'@'%' IDENTIFIED BY 'serverpilot-test-only-reader';
GRANT SELECT ON spfixture.* TO 'spreader'@'%';
GRANT CREATE TEMPORARY TABLES ON spfixture.* TO 'spuser'@'%';
FLUSH PRIVILEGES;
