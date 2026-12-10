-- Private KV rows: 'shared' rows follow the collection's access rules as before;
-- a 'private' row is visible and writable only to its owner (the principal that
-- created it) and to admins of the collection.
ALTER TABLE kv ADD COLUMN access TEXT NOT NULL DEFAULT 'shared' CHECK(access IN ('shared','private'));
