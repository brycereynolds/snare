-- Snare Database Schema
-- SQLite reference schema (actual implementation uses SQLAlchemy ORM)

-- Core entities
CREATE TABLE targets (
    id INTEGER PRIMARY KEY,
    url TEXT UNIQUE NOT NULL,
    domain TEXT NOT NULL,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_checked TIMESTAMP,
    status TEXT DEFAULT 'pending',  -- pending, clean, suspicious, confirmed
    threat_score REAL DEFAULT 0,
    notes TEXT
);

CREATE TABLE discoveries (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    source TEXT NOT NULL,           -- search, mcp, feed, manual
    query TEXT,                     -- search query that found it
    rank INTEGER,                   -- search result rank
    snippet TEXT,                   -- search result snippet
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE domain_intel (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    domain TEXT NOT NULL,
    created_date DATE,
    registrar TEXT,
    registrant_country TEXT,
    hosting_provider TEXT,
    ssl_issuer TEXT,
    ssl_valid_from DATE,
    dns_records JSON,
    fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Analysis results
CREATE TABLE fetch_results (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    user_agent TEXT,
    referrer TEXT,
    fetch_strategy TEXT,
    status_code INTEGER,
    content_hash TEXT,
    content_length INTEGER,
    headers JSON,
    timing_ms INTEGER,
    screenshot_path TEXT,
    fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE cloaking_reports (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    is_cloaking BOOLEAN,
    cluster_count INTEGER,
    triggers JSON,                  -- What causes different content
    ai_specific BOOLEAN,
    similarity_matrix JSON,
    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE static_analysis (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    injection_score REAL,
    score_breakdown JSON,
    evidence JSON,                  -- Matched patterns with context
    hidden_text_found BOOLEAN,
    hiding_techniques JSON,
    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE javascript_analysis (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    external_scripts JSON,          -- URLs of external scripts
    obfuscation_score REAL,
    obfuscation_indicators JSON,
    api_calls JSON,                 -- fetch, XHR calls found
    eval_usage BOOLEAN,
    known_malware_matches JSON,
    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Canary results
CREATE TABLE canary_tests (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    agent_type TEXT,                -- claude, openai, local
    baseline_fingerprint TEXT,
    behavioral_drift_score REAL,
    drift_breakdown JSON,
    proposed_actions JSON,
    safety_concerns JSON,
    injection_detected BOOLEAN,
    raw_responses JSON,
    tested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- IOC catalog
CREATE TABLE iocs (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,             -- domain, url, hash, pattern, ip
    value TEXT NOT NULL,
    context TEXT,                   -- Where/how it was found
    confidence TEXT,                -- low, medium, high
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP,
    target_ids JSON,                -- Associated targets
    UNIQUE(type, value)
);

-- Evidence storage
CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    type TEXT NOT NULL,             -- html, javascript, screenshot, headers
    filename TEXT NOT NULL,
    filepath TEXT NOT NULL,
    content_hash TEXT,
    size_bytes INTEGER,
    captured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes
CREATE INDEX idx_targets_status ON targets(status);
CREATE INDEX idx_targets_domain ON targets(domain);
CREATE INDEX idx_targets_threat_score ON targets(threat_score DESC);
CREATE INDEX idx_discoveries_source ON discoveries(source);
CREATE INDEX idx_iocs_type_value ON iocs(type, value);
CREATE INDEX idx_canary_injection ON canary_tests(injection_detected);
