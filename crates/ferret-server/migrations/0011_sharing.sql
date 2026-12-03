-- Shared items (delivery 2). Additive: four new tables and one index; no
-- existing row, column or table changes, so a database of 0.13.x keeps every
-- row, and an older build refuses this one (it does not know the file).
--
-- `ferret_user_keys` holds the public part of an account's own key pair and
-- the seeds sealed under its vault key: `key_generation` (1 to 2^32 - 1; a
-- rotation replaces the row with a higher one), the Ed25519 `sign_public` and
-- the X25519 `seal_public` (32 bytes each), the self-signature (64), the
-- sealed seeds `keys_wrap` (24 + 64 + 16 = 104 bytes) and the `vk_epoch`
-- they are sealed under. One row per account.
--
-- `ferret_contact_books` holds one encrypted contact book per account: the
-- revision the client sealed it for (at least 1; an account with no book has
-- no row) and the blob, at most 65 536 bytes. The server cannot open it.
--
-- `ferret_shared_rows` holds the one signature the sharer's client made for
-- the newest signed revision of an item that is or was shared: that `rev`,
-- the sharer's `key_generation` it was made under, `ik_commit` (32 bytes, the
-- commitment to the item key the row is under) and `row_sig` (64). `rekey_due`
-- is 1 when a share of the item ended without a re-key, so the sharer's next
-- client re-keys it. The row goes when the sharer re-keys an item that has no
-- share left, when the item's tombstone is purged, or with the account.
--
-- `ferret_shares` holds one row per share: the 16-byte `share_id` the
-- sharer's client made, the sharer, the item (never the manifest's zero id),
-- the recipient (never the sharer), the recipient's `key_generation` the item
-- key was sealed to, `ik_seal` (HPKE: 32 + 32 + 16 = 80 bytes) and
-- `grant_sig` (64). `paused_at` is set by a restore. At most one share per
-- sharer, item and recipient. The index reads the shares to one recipient
-- (the inbox); the shares of one sharer and item are read through the UNIQUE
-- index.
--
-- Every row goes with its account, and a share with either of its two
-- accounts (ON DELETE CASCADE). Times are Unix seconds.

CREATE TABLE ferret_user_keys (
  account_id BLOB PRIMARY KEY CHECK(length(account_id) = 16) REFERENCES ferret_accounts ON DELETE CASCADE,
  key_generation INTEGER NOT NULL CHECK(key_generation BETWEEN 1 AND 4294967295),
  sign_public BLOB NOT NULL CHECK(length(sign_public) = 32),
  seal_public BLOB NOT NULL CHECK(length(seal_public) = 32),
  self_sig BLOB NOT NULL CHECK(length(self_sig) = 64),
  keys_wrap BLOB NOT NULL CHECK(length(keys_wrap) = 104),
  vk_epoch INTEGER NOT NULL CHECK(vk_epoch >= 1),
  created_at INTEGER NOT NULL CHECK(created_at >= 0)
) STRICT;

CREATE TABLE ferret_contact_books (
  account_id BLOB PRIMARY KEY CHECK(length(account_id) = 16) REFERENCES ferret_accounts ON DELETE CASCADE,
  rev INTEGER NOT NULL CHECK(rev >= 1),
  blob BLOB NOT NULL CHECK(length(blob) BETWEEN 1 AND 65536),
  updated_at INTEGER NOT NULL CHECK(updated_at >= 0)
) STRICT;

CREATE TABLE ferret_shared_rows (
  sharer_id BLOB NOT NULL CHECK(length(sharer_id) = 16) REFERENCES ferret_accounts ON DELETE CASCADE,
  item_id BLOB NOT NULL CHECK(length(item_id) = 16 AND item_id <> x'00000000000000000000000000000000'),
  rev INTEGER NOT NULL CHECK(rev >= 1),
  key_generation INTEGER NOT NULL CHECK(key_generation BETWEEN 1 AND 4294967295),
  ik_commit BLOB NOT NULL CHECK(length(ik_commit) = 32),
  row_sig BLOB NOT NULL CHECK(length(row_sig) = 64),
  rekey_due INTEGER NOT NULL DEFAULT 0 CHECK(rekey_due IN (0, 1)),
  PRIMARY KEY (sharer_id, item_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE ferret_shares (
  share_id BLOB PRIMARY KEY CHECK(length(share_id) = 16),
  sharer_id BLOB NOT NULL CHECK(length(sharer_id) = 16) REFERENCES ferret_accounts ON DELETE CASCADE,
  item_id BLOB NOT NULL CHECK(length(item_id) = 16 AND item_id <> x'00000000000000000000000000000000'),
  recipient_id BLOB NOT NULL CHECK(length(recipient_id) = 16) REFERENCES ferret_accounts ON DELETE CASCADE,
  key_generation INTEGER NOT NULL CHECK(key_generation BETWEEN 1 AND 4294967295),
  ik_seal BLOB NOT NULL CHECK(length(ik_seal) = 80),
  grant_sig BLOB NOT NULL CHECK(length(grant_sig) = 64),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  paused_at INTEGER CHECK(paused_at IS NULL OR paused_at >= 0),
  CHECK(recipient_id <> sharer_id),
  UNIQUE (sharer_id, item_id, recipient_id)
) STRICT;

CREATE INDEX ferret_shares_recipient ON ferret_shares(recipient_id);
