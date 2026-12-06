-- Test fixture data only.
CREATE TABLE IF NOT EXISTS customers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(200),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
INSERT INTO customers (name, email) VALUES ('Ada', 'ada@example.test'), ('Linus', 'linus@example.test'), ('Grace', NULL);
CREATE TABLE IF NOT EXISTS orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  customer_id INT NOT NULL,
  total DECIMAL(10,2) NOT NULL,
  KEY idx_customer (customer_id)
) ENGINE=InnoDB;
INSERT INTO orders (customer_id, total) VALUES (1, 19.99), (1, 5.00), (2, 120.50);
-- Editing-test tables (test fixture only).
CREATE TABLE IF NOT EXISTS no_pk_notes (note VARCHAR(200), created DATETIME DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB;
INSERT INTO no_pk_notes (note) VALUES ('dup'), ('dup');
CREATE TABLE IF NOT EXISTS uniq_items (sku VARCHAR(40) NOT NULL, label VARCHAR(100), UNIQUE KEY uk_sku (sku)) ENGINE=InnoDB;
INSERT INTO uniq_items VALUES ('A-1', 'first'), ('B-2', 'second');
DELIMITER //
CREATE PROCEDURE purge_customers() BEGIN DELETE FROM customers WHERE id > 1000000; END //
DELIMITER ;
