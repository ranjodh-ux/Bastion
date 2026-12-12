CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL,
    happened INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS login_attempts_address_time
ON login_attempts(address, happened);

CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS assets (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, engine TEXT NOT NULL, description TEXT NOT NULL
);
INSERT OR IGNORE INTO assets VALUES
 (1,'commerce.orders','PostgreSQL','Customer orders and checkout history'),
 (2,'commerce.products','PostgreSQL','Product catalogue and stock'),
 (3,'finance.invoices','SQL Server','Billing and invoice records'),
 (4,'analytics.events','MySQL','Application activity and reporting');
CREATE TABLE IF NOT EXISTS access_requests (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 asset_id INTEGER NOT NULL REFERENCES assets(id), level TEXT NOT NULL CHECK(level IN ('Read','Write','Manage')),
 minutes INTEGER NOT NULL CHECK(minutes IN (15,60,240,1440)), reason TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Approved','Denied')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewer_id INTEGER REFERENCES admins(id), decision_reason TEXT
);
CREATE TABLE IF NOT EXISTS grants (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), asset_id INTEGER NOT NULL REFERENCES assets(id),
 level TEXT NOT NULL CHECK(level IN ('Read','Write','Manage')), expires_at INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Expired','Revoked')),
 request_id INTEGER UNIQUE REFERENCES access_requests(id), granted_by INTEGER NOT NULL REFERENCES admins(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY, happened INTEGER NOT NULL DEFAULT (unixepoch()), actor TEXT NOT NULL,
 user_id INTEGER REFERENCES users(id), event TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS active_access AS
 SELECT * FROM grants WHERE status='Active' AND expires_at>unixepoch();

CREATE TABLE IF NOT EXISTS access_principals (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
 kind TEXT NOT NULL CHECK(kind IN ('Role','Group')), description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_memberships (
 user_id INTEGER NOT NULL REFERENCES users(id), principal_id INTEGER NOT NULL REFERENCES access_principals(id),
 PRIMARY KEY(user_id,principal_id)
);
CREATE TABLE IF NOT EXISTS principal_memberships (
 member_id INTEGER NOT NULL REFERENCES access_principals(id),
 parent_id INTEGER NOT NULL REFERENCES access_principals(id), PRIMARY KEY(member_id,parent_id),
 CHECK(member_id<>parent_id)
);
CREATE TRIGGER IF NOT EXISTS prevent_membership_cycle
BEFORE INSERT ON principal_memberships
BEGIN
 SELECT RAISE(ABORT,'Membership would create a cycle')
 WHERE NEW.member_id=NEW.parent_id OR EXISTS (
 WITH RECURSIVE ancestors(id) AS (
 SELECT NEW.parent_id UNION SELECT p.parent_id FROM principal_memberships p JOIN ancestors a ON p.member_id=a.id
 ) SELECT 1 FROM ancestors WHERE id=NEW.member_id
 );
END;
CREATE TRIGGER IF NOT EXISTS immutable_membership_edge
BEFORE UPDATE ON principal_memberships
BEGIN SELECT RAISE(ABORT,'Remove the membership and add a new one'); END;
CREATE TABLE IF NOT EXISTS role_grants (
 id INTEGER PRIMARY KEY, principal_id INTEGER NOT NULL REFERENCES access_principals(id),
 asset_id INTEGER NOT NULL REFERENCES assets(id), level TEXT NOT NULL CHECK(level IN ('Read','Write','Manage')),
 expires_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Expired','Revoked')),
 granted_by INTEGER NOT NULL REFERENCES admins(id), reason TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE VIEW IF NOT EXISTS resolved_memberships AS
 WITH RECURSIVE reach(user_id,principal_id) AS (
 SELECT user_id,principal_id FROM user_memberships
 UNION
 SELECT reach.user_id,pm.parent_id FROM reach JOIN principal_memberships pm ON pm.member_id=reach.principal_id
 ) SELECT user_id,principal_id FROM reach;
CREATE VIEW IF NOT EXISTS access_sources AS
 SELECT id,user_id,asset_id,level,expires_at,granted_by,request_id,
 'Direct' AS source_kind,NULL AS principal_id,NULL AS principal_name,NULL AS principal_kind
 FROM active_access
 UNION ALL
 SELECT rg.id,rm.user_id,rg.asset_id,rg.level,rg.expires_at,rg.granted_by,NULL,
 'Inherited',p.id,p.name,p.kind
 FROM role_grants rg JOIN resolved_memberships rm ON rm.principal_id=rg.principal_id
 JOIN access_principals p ON p.id=rg.principal_id
 WHERE rg.status='Active' AND rg.expires_at>unixepoch();
CREATE VIEW IF NOT EXISTS effective_permissions AS
 SELECT user_id,asset_id,
 CASE MAX(CASE level WHEN 'Manage' THEN 3 WHEN 'Write' THEN 2 ELSE 1 END)
 WHEN 3 THEN 'Manage' WHEN 2 THEN 'Write' ELSE 'Read' END AS level,
 COUNT(*) AS source_count,MIN(expires_at) AS next_expiry
 FROM access_sources GROUP BY user_id,asset_id;

CREATE TABLE IF NOT EXISTS risk_assessments (
 user_id INTEGER NOT NULL REFERENCES users(id),asset_id INTEGER NOT NULL REFERENCES assets(id),
 last_used_at INTEGER,expected_level TEXT CHECK(expected_level IN ('Read','Write','Manage')),
 shared_credentials INTEGER CHECK(shared_credentials IN (0,1)),
 evidence TEXT NOT NULL,recorded_by INTEGER NOT NULL REFERENCES admins(id),
 recorded_at INTEGER NOT NULL DEFAULT (unixepoch()),PRIMARY KEY(user_id,asset_id)
);

CREATE TABLE IF NOT EXISTS risk_actions (
 id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
 asset_id INTEGER NOT NULL REFERENCES assets(id),risk_type TEXT NOT NULL,
 action TEXT NOT NULL,result TEXT NOT NULL,reason TEXT NOT NULL,
 before_snapshot TEXT NOT NULL,after_snapshot TEXT NOT NULL,
 actor_id INTEGER NOT NULL REFERENCES admins(id),happened INTEGER NOT NULL DEFAULT (unixepoch()),
 audit_id INTEGER REFERENCES audit_events(id)
);
