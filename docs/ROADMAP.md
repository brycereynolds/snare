# Snare Development Roadmap

## Phase 1: Foundation (MVP) ✅ In Progress

**Goal:** Basic CLI structure, database, and discovery module

### Tasks
- [x] Project scaffolding
- [x] CLI framework (Click)
- [x] Configuration system
- [ ] SQLite database layer with SQLAlchemy
- [ ] Basic search monitoring (Google Custom Search API)
- [ ] Domain age checking (WHOIS)
- [ ] Static content analyzer (pattern matching)
- [ ] Evidence storage

### Deliverables
- Working `snare hunt` command
- Working `snare analyze` command (static only)
- `snare db` commands for viewing findings

---

## Phase 2: Analysis Enhancement

**Goal:** Robust cloaking detection and JavaScript analysis

### Tasks
- [ ] Headless browser integration (Playwright)
- [ ] Multi-UA content fetching
- [ ] Cloaking detection algorithm
- [ ] JavaScript deep analysis
- [ ] External script enumeration
- [ ] Deobfuscation capabilities
- [ ] Screenshot capture and comparison

### Deliverables
- Full `snare analyze --full` pipeline
- Cloaking detection reports
- JS analysis reports

---

## Phase 3: Canary System

**Goal:** AI behavioral testing for injection detection

### Tasks
- [ ] Claude canary agent
- [ ] OpenAI canary agent
- [ ] Local LLM canary (Ollama integration)
- [ ] Behavioral baseline system
- [ ] Drift detection algorithms
- [ ] Consensus testing across agents
- [ ] Sandboxing and safety measures

### Deliverables
- Working `snare canary` command
- Drift detection reports
- Multi-agent consensus reports

---

## Phase 4: Automation & Reporting

**Goal:** Scheduled monitoring and threat intelligence sharing

### Tasks
- [ ] Scheduling system (cron-like)
- [ ] Alert integrations (Slack, Discord, email)
- [ ] IOC export (STIX 2.1, MISP, CSV)
- [ ] Report generation (PDF, Markdown)
- [ ] Dashboard (web UI, optional)

### Deliverables
- `snare schedule` commands
- `snare export` with all formats
- Automated daily/weekly monitoring

---

## Phase 5: Community & Scale

**Goal:** Plugin ecosystem and shared intelligence

### Tasks
- [ ] Plugin system architecture
- [ ] Community plugin repository
- [ ] Shared threat intelligence feed
- [ ] Cloud deployment option
- [ ] API server for integrations
- [ ] Performance optimization

### Deliverables
- Plugin development documentation
- Community contribution guidelines
- Optional cloud service

---

## Future Ideas

- MCP server registry monitoring
- npm/PyPI package scanning
- Browser extension analysis
- Integration with VirusTotal, URLScan
- Machine learning-based detection
- Real-time monitoring mode

---

## Version History

| Version | Date | Milestone |
|---------|------|-----------|
| 0.1.0 | Jan 2026 | Initial scaffold |
| 0.2.0 | TBD | Phase 1 complete |
| 0.3.0 | TBD | Phase 2 complete |
| 0.4.0 | TBD | Phase 3 complete |
| 0.5.0 | TBD | Phase 4 complete |
| 1.0.0 | TBD | Production ready |
