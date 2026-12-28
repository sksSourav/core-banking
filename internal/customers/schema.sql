-- The customer ledger, customers.sqlite. Times are UTC in milliseconds.
-- Rows of the ledger are never changed or deleted.

CREATE TABLE IF NOT EXISTS system (
  one      INTEGER PRIMARY KEY CHECK (one = 1),
  instance BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS customer (
  customer_id BLOB    PRIMARY KEY CHECK (length(customer_id) = 16),
  kind        TEXT    NOT NULL CHECK (kind IN ('person', 'organisation', 'group', 'protected')),
  public_key  BLOB    UNIQUE CHECK (length(public_key) = 32), -- only persons sign
  created_ms  INTEGER NOT NULL,
  forgotten_ms INTEGER,
  CHECK ((kind = 'person' AND forgotten_ms IS NULL) = (public_key IS NOT NULL))
) STRICT;

CREATE TABLE IF NOT EXISTS may_act (            -- members, staff and guardians
  customer_id BLOB    NOT NULL REFERENCES customer,
  actor_id    BLOB    NOT NULL REFERENCES customer,
  role        TEXT    NOT NULL CHECK (role IN ('member', 'staff', 'guardian')),
  from_ms     INTEGER NOT NULL,
  until_ms    INTEGER
) STRICT;
-- Nobody has the same right twice at the same time.
CREATE UNIQUE INDEX IF NOT EXISTS may_act_now ON may_act (customer_id, actor_id) WHERE until_ms IS NULL;

CREATE TABLE IF NOT EXISTS invitation (
  customer_id BLOB    NOT NULL REFERENCES customer,
  actor_id    BLOB    NOT NULL REFERENCES customer,
  invited_by  BLOB    NOT NULL REFERENCES customer,
  until_ms    INTEGER NOT NULL,
  PRIMARY KEY (customer_id, actor_id)
) STRICT;

CREATE TABLE IF NOT EXISTS customer_entry (     -- the customer ledger
  position         INTEGER PRIMARY KEY,
  account_no       TEXT    NOT NULL CHECK (length(account_no) = 16),
  customer_id      BLOB    NOT NULL REFERENCES customer,
  utc_ms           INTEGER NOT NULL,
  transaction_code INTEGER NOT NULL,
  narration_hash   BLOB    NOT NULL,            -- of the detail in table mark
  previous_hash    BLOB    NOT NULL,
  entry_hash       BLOB    NOT NULL UNIQUE
) STRICT;
CREATE INDEX IF NOT EXISTS entry_of_customer ON customer_entry (customer_id);
-- An account is linked once, so it belongs to one customer.
CREATE UNIQUE INDEX IF NOT EXISTS linked_once ON customer_entry (account_no) WHERE transaction_code = 5100;

CREATE TRIGGER IF NOT EXISTS customer_entry_only_add BEFORE INSERT ON customer_entry
WHEN NEW.position IS NOT (SELECT coalesce(max(position), 0) + 1 FROM customer_entry)
  OR EXISTS (SELECT 1 FROM customer_entry WHERE entry_hash = NEW.entry_hash)
BEGIN SELECT RAISE(ABORT, 'a new line must come after the last one'); END;
CREATE TRIGGER IF NOT EXISTS customer_entry_no_change BEFORE UPDATE ON customer_entry
BEGIN SELECT RAISE(ABORT, 'lines are never changed'); END;
CREATE TRIGGER IF NOT EXISTS customer_entry_no_delete BEFORE DELETE ON customer_entry
BEGIN SELECT RAISE(ABORT, 'lines are never deleted'); END;

CREATE TABLE IF NOT EXISTS order_out (          -- saved here first, then sent to the core
  transaction_no BLOB    PRIMARY KEY CHECK (length(transaction_no) = 16),
  order_bytes    BLOB    NOT NULL,
  created_ms     INTEGER NOT NULL,
  state          TEXT    NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'done', 'refused')),
  answer         TEXT                           -- the core's signed receipt, or its reason to refuse
) STRICT;
CREATE INDEX IF NOT EXISTS order_waiting ON order_out (created_ms) WHERE state = 'waiting';

CREATE TABLE IF NOT EXISTS opening (            -- for whom an account is opened
  transaction_no BLOB PRIMARY KEY REFERENCES order_out,
  customer_id    BLOB NOT NULL REFERENCES customer
) STRICT;

CREATE TABLE IF NOT EXISTS mark (               -- one mark in the core for each line
  position       INTEGER PRIMARY KEY REFERENCES customer_entry,
  salt           BLOB    NOT NULL CHECK (length(salt) = 32),
  detail         TEXT    NOT NULL,
  transaction_no BLOB    NOT NULL UNIQUE REFERENCES order_out
) STRICT;

CREATE TABLE IF NOT EXISTS request (            -- so that a repeated request changes nothing
  request_no BLOB PRIMARY KEY,
  digest     BLOB NOT NULL,
  answer     TEXT NOT NULL
) STRICT;
