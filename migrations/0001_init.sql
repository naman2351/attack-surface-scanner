CREATE TABLE scans (
  id TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_scans_ip ON scans(ip_hash, created_at);
CREATE INDEX idx_scans_created ON scans(created_at);

CREATE TABLE check_results (
  scan_id TEXT NOT NULL,
  check_id TEXT NOT NULL,
  status TEXT NOT NULL,
  findings TEXT,
  error TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (scan_id, check_id)
);