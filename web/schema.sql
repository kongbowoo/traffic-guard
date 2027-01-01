CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT, role TEXT, enabled INTEGER);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, expires BIGINT);
CREATE TABLE IF NOT EXISTS rules(name TEXT PRIMARY KEY, metric TEXT, threshold BIGINT, enabled INTEGER);
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, title TEXT, refresh INTEGER, days INTEGER);
INSERT INTO settings VALUES(1,'本地采集节点',5,7) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS samples(t BIGINT PRIMARY KEY, dt INTEGER NOT NULL CHECK(dt>0),
 packets BIGINT, bytes BIGINT, tcp BIGINT, udp BIGINT);
CREATE TABLE IF NOT EXISTS alerts(t BIGINT, name TEXT, metric TEXT, value DOUBLE PRECISION, threshold BIGINT);
CREATE INDEX IF NOT EXISTS alert_time ON alerts(t);
CREATE TABLE IF NOT EXISTS policy_state(id INTEGER PRIMARY KEY, revision BIGINT);
INSERT INTO policy_state VALUES(1,1) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS defense_catalog(
 id INTEGER PRIMARY KEY CHECK(id=1), revision BIGINT NOT NULL, document TEXT NOT NULL);
INSERT INTO defense_catalog VALUES(1,0,'{"objects":[],"templates":[]}') ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS object_samples(
 t BIGINT NOT NULL, object_id TEXT NOT NULL, cidr TEXT NOT NULL, mode TEXT NOT NULL,
 dt INTEGER NOT NULL CHECK(dt>0), packets BIGINT NOT NULL, bytes BIGINT NOT NULL,
 hits BIGINT NOT NULL, drops BIGINT NOT NULL, rate_hits BIGINT NOT NULL,
 acl_hits BIGINT NOT NULL, block_hits BIGINT NOT NULL, tcp_hits BIGINT NOT NULL,
 state_miss BIGINT NOT NULL, PRIMARY KEY(t,object_id));
CREATE INDEX IF NOT EXISTS object_sample_lookup ON object_samples(object_id,cidr,t DESC);
CREATE TABLE IF NOT EXISTS block_state(id INTEGER PRIMARY KEY CHECK(id=1),revision BIGINT NOT NULL);
INSERT INTO block_state VALUES(1,0) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS temporary_blocks(
 object_id TEXT NOT NULL, cidr TEXT NOT NULL, src TEXT NOT NULL, created BIGINT NOT NULL,
 expires BIGINT NOT NULL, reason TEXT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(object_id,src));
CREATE TABLE IF NOT EXISTS defense_release_state(id INTEGER PRIMARY KEY CHECK(id=1), revision BIGINT NOT NULL);
INSERT INTO defense_release_state VALUES(1,0) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS defense_releases(
 revision BIGINT PRIMARY KEY, catalog_revision BIGINT NOT NULL, lanes INTEGER NOT NULL,
 config TEXT NOT NULL, created BIGINT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
 rollback_of BIGINT);
CREATE TABLE IF NOT EXISTS incidents(
 id TEXT PRIMARY KEY, object_id TEXT NOT NULL, cidr TEXT NOT NULL, mode TEXT NOT NULL,
 started BIGINT NOT NULL,last_hit BIGINT NOT NULL,last_seen BIGINT NOT NULL,
 ended BIGINT, outcome TEXT, windows BIGINT NOT NULL,
 packets BIGINT NOT NULL, bytes BIGINT NOT NULL, hits BIGINT NOT NULL,drops BIGINT NOT NULL,
 rate_hits BIGINT NOT NULL,acl_hits BIGINT NOT NULL,block_hits BIGINT NOT NULL,
 tcp_hits BIGINT NOT NULL,state_miss BIGINT NOT NULL,
 peak_pps DOUBLE PRECISION NOT NULL,peak_bps DOUBLE PRECISION NOT NULL,
 ack_at BIGINT,ack_by TEXT,ack_note TEXT);
CREATE INDEX IF NOT EXISTS incident_recent ON incidents(last_hit DESC,id);
CREATE INDEX IF NOT EXISTS incident_object ON incidents(object_id,cidr,last_hit DESC);
CREATE TABLE IF NOT EXISTS incident_cursor(
 object_id TEXT NOT NULL,cidr TEXT NOT NULL,mode TEXT NOT NULL,
 last_seen BIGINT NOT NULL, active_id TEXT, quiet_since BIGINT, PRIMARY KEY(object_id,cidr,mode));
CREATE TABLE IF NOT EXISTS incident_evidence(
 incident_id TEXT PRIMARY KEY, document TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS adaptive_profiles(
 object_id TEXT NOT NULL,cidr TEXT NOT NULL,revision BIGINT NOT NULL,generation BIGINT NOT NULL,
 updated BIGINT NOT NULL,actor TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(object_id,cidr));
CREATE TABLE IF NOT EXISTS adaptive_models(
 object_id TEXT NOT NULL,cidr TEXT NOT NULL,mode TEXT NOT NULL,last_seen BIGINT NOT NULL,
 document TEXT NOT NULL,PRIMARY KEY(object_id,cidr,mode));
CREATE TABLE IF NOT EXISTS incident_adaptive(
 incident_id TEXT PRIMARY KEY,document TEXT NOT NULL);
-- Low-frequency management resource telemetry, independent of data-plane samples.
CREATE TABLE IF NOT EXISTS host_samples(
 t BIGINT PRIMARY KEY,cpu_pct DOUBLE PRECISION,cpu_count INTEGER,
 mem_total BIGINT,mem_used BIGINT,disk_total BIGINT,disk_used BIGINT,
 load1 DOUBLE PRECISION,uptime BIGINT);

-- Successful operator mutations, committed in the same transaction.
CREATE TABLE IF NOT EXISTS operation_audit(
 id TEXT PRIMARY KEY, t BIGINT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, target TEXT NOT NULL, event_id TEXT,
 detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_recent ON operation_audit(t DESC,id DESC);
CREATE INDEX IF NOT EXISTS audit_event ON operation_audit(event_id,t DESC,id DESC);
CREATE INDEX IF NOT EXISTS audit_action ON operation_audit(action,t DESC,id DESC);
-- First observed positive all-worker confirmation, not a per-packet version tag.
CREATE TABLE IF NOT EXISTS release_confirmation(
 revision BIGINT PRIMARY KEY, observed BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS temporary_block_event(
 object_id TEXT NOT NULL,src TEXT NOT NULL,event_id TEXT NOT NULL,expires BIGINT NOT NULL,
 PRIMARY KEY(object_id,src));
CREATE TABLE IF NOT EXISTS rule_windows(
 t BIGINT NOT NULL, revision BIGINT NOT NULL, mode TEXT NOT NULL, payload TEXT NOT NULL,
 PRIMARY KEY(t,revision,mode));
CREATE INDEX IF NOT EXISTS rule_windows_lookup ON rule_windows(revision,mode,t);
