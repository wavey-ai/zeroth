CREATE TABLE IF NOT EXISTS zeroth_client_origins (
    client_id TEXT NOT NULL REFERENCES zeroth_clients(id) ON DELETE CASCADE ON UPDATE CASCADE,
    origin TEXT NOT NULL,
    PRIMARY KEY (client_id, origin)
) WITHOUT ROWID;

-- statement-break
CREATE INDEX IF NOT EXISTS idx_zeroth_client_origins_origin ON zeroth_client_origins(origin);

-- statement-break
CREATE VIEW IF NOT EXISTS zeroth_registered_client_origins AS
WITH active_clients AS (
    SELECT id, CASE WHEN json_valid(allowed_origins_json) THEN allowed_origins_json ELSE '[]' END AS origins
    FROM zeroth_clients WHERE disabled_at IS NULL
)
SELECT DISTINCT c.id AS client_id, entry.value AS origin
FROM active_clients AS c, json_each(c.origins) AS entry
WHERE typeof(entry.key) = 'integer'
  AND NOT EXISTS (SELECT 1 FROM json_each(c.origins) WHERE type <> 'text')
  AND entry.value NOT IN ('', 'null');

-- statement-break
CREATE TRIGGER IF NOT EXISTS zeroth_client_origins_insert
AFTER INSERT ON zeroth_clients BEGIN
    DELETE FROM zeroth_client_origins WHERE client_id = NEW.id;
    INSERT INTO zeroth_client_origins (client_id, origin)
        SELECT client_id, origin FROM zeroth_registered_client_origins WHERE client_id = NEW.id;
END;

-- statement-break
CREATE TRIGGER IF NOT EXISTS zeroth_client_origins_update
AFTER UPDATE OF id, allowed_origins_json, disabled_at ON zeroth_clients BEGIN
    DELETE FROM zeroth_client_origins WHERE client_id IN (OLD.id, NEW.id);
    INSERT INTO zeroth_client_origins (client_id, origin)
        SELECT client_id, origin FROM zeroth_registered_client_origins WHERE client_id = NEW.id;
END;

-- statement-break
CREATE TRIGGER IF NOT EXISTS zeroth_client_origins_delete
AFTER DELETE ON zeroth_clients BEGIN
    DELETE FROM zeroth_client_origins WHERE client_id = OLD.id;
END;

-- statement-break
INSERT OR IGNORE INTO zeroth_client_origins (client_id, origin)
    SELECT client_id, origin FROM zeroth_registered_client_origins;
