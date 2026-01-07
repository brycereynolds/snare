# Changelog

All notable changes to Snare will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Project structure and CLI scaffolding with Click
- Canary module for AI agent behavioral testing
  - `agents.py` - Claude, OpenAI, and Ollama agent implementations
  - `baseline.py` - Behavioral fingerprinting with identity and safety probes
  - `drift.py` - Drift detection and proposed action extraction
  - `tester.py` - Main testing pipeline (CanaryTester class)
  - `test_cases.py` - Example injection payloads for testing
- CLI commands for canary testing (`snare canary check`, `baseline`, `test`)
- Demo script (`demo_canary.py`) for testing the canary system
- Configuration templates (`snare.example.yaml`, `search_terms.yaml`)
- Database schema reference (`schema.sql`)
- Project documentation (`SPEC.md`, `ROADMAP.md`, `CLAUDE.md`)
- Database layer with SQLAlchemy ORM
  - `models.py` - ORM models for all tables (targets, discoveries, domain_intel, etc.)
  - `__init__.py` - Session management (sync and async), database initialization
  - CLI commands: `snare db init`, `snare db stats`, `snare db search`, `snare db vacuum`, `snare db export`, `snare db add-target`
- Datasette web UI for browsing database (`snare serve`)
  - Optional dependency: `pip install 'snare[serve]'`
  - Auto-installs datasette if not present
- Database tests (`tests/db/test_models.py`) - 20 tests covering models, relationships, queries
- Discovery module for finding suspicious pages
  - `terms.py` - Search term management from YAML config
  - `domain.py` - Domain intel (WHOIS, age, free hosting detection, risk scoring)
  - `search.py` - Search providers (Google Custom Search, DuckDuckGo fallback)
  - `pipeline.py` - Discovery orchestration (search → filter → intel → score → store)
  - CLI command: `snare hunt` with --since, --priority, --dry-run options
- Discovery tests (`tests/discovery/`) - 52 tests covering terms, domain, search
- Analysis module for content inspection and threat detection
  - `fetch.py` - Multi-UA content fetching (browsers, bots, AI agents)
  - `static.py` - Prompt injection pattern detection (role hijack, instruction override, exfiltration, command execution, concealment)
  - `cloaking.py` - Differential content serving detection (clustering, AI-specific cloaking)
  - `pipeline.py` - Analysis orchestration with threat scoring and evidence storage
  - CLI command: `snare analyze` with --quick, --no-js, --from-db options
  - Evidence storage in organized directories (HTML snapshots, screenshots, reports)
- Analysis tests (`tests/analysis/`) - 95 tests covering fetch, static, cloaking, pipeline
- Integration module for unified scan pipeline
  - `pipeline.py` - Main orchestrator connecting Discovery → Analysis → Canary
  - Configurable thresholds for suspicious/confirmed status
  - Batch scanning with concurrency control
  - Progress callbacks for CLI display
  - CLI command: `snare scan` with --hunt, --pending, --from-file options
  - Combined threat scoring from analysis and canary results
  - Automatic target status updates in database
- Pipeline tests (`tests/test_pipeline.py`) - 21 tests covering scoring, status determination, configuration
- Reporting module for IOC export and alerting
  - `export.py` - IOC exporter supporting JSON, CSV, STIX 2.1, MISP, and Markdown formats
  - `alerts.py` - Alert providers (Slack, Discord, Email) with AlertManager for multi-channel notifications
  - `report.py` - Comprehensive threat report generation (HTML, Markdown, JSON)
  - CLI command: `snare export` with --format, --confidence, --status, --since options
  - CLI command: `snare report` with --format, --title, --since options
  - CLI command: `snare alert` group with `status`, `send`, and `digest` subcommands
  - STIX 2.1 bundle generation with indicators and relationships
  - MISP event format with proper attribute types and threat levels
- Reporting tests (`tests/reporting/`) - 81 tests covering export, alerts, report generation
- JavaScript analysis module for deep script inspection
  - `extractor.py` - Extract all JavaScript from HTML (inline, external, event handlers, data attributes, javascript: URLs)
  - `obfuscation.py` - Obfuscation detection and scoring (hex/unicode escapes, eval patterns, packer signatures, entropy analysis)
  - `deobfuscate.py` - Safe deobfuscation without code execution (hex/unicode decode, Base64, char codes, string arrays)
  - `behavior.py` - Behavior analysis (network calls, DOM manipulation, AI agent targeting, bot detection, fingerprinting)
  - `__init__.py` - Main pipeline combining extraction, obfuscation detection, deobfuscation, and behavior analysis
  - Integration with analysis pipeline for comprehensive threat scoring
  - CLI output includes JavaScript analysis in rich, JSON, and summary formats
- JavaScript tests (`tests/analysis/javascript/`) - 139 tests covering extractor, obfuscation, deobfuscate, behavior
