# CLAUDE.md

This file provides context for Claude Code when working on the Snare project.

## Project Overview

Snare is a security research framework for detecting prompt injection attacks targeting AI coding agents. It's a Python CLI tool that:

1. **Discovers** suspicious web pages via search monitoring
2. **Analyzes** pages for injection patterns and cloaking
3. **Tests** content against AI "canary" agents to detect behavioral manipulation
4. **Catalogs** findings in a SQLite database

## Architecture

```
snare/
├── src/snare/
│   ├── __init__.py
│   ├── cli/              # Click-based CLI commands
│   │   ├── __init__.py
│   │   ├── main.py       # Entry point, command groups
│   │   ├── hunt.py       # Discovery commands
│   │   ├── analyze.py    # Analysis commands
│   │   ├── canary.py     # Canary testing commands
│   │   └── db.py         # Database commands
│   ├── discovery/        # Search monitoring, domain intel
│   │   ├── __init__.py
│   │   ├── search.py     # Google/Bing search APIs
│   │   ├── domain.py     # WHOIS, DNS lookups
│   │   └── terms.py      # Search term management
│   ├── analysis/         # Content analysis
│   │   ├── __init__.py
│   │   ├── fetch.py      # Multi-UA content fetching
│   │   ├── cloaking.py   # Cloaking detection
│   │   ├── static.py     # Pattern-based injection detection
│   │   └── javascript.py # JS analysis
│   ├── canary/           # AI behavioral testing
│   │   ├── __init__.py
│   │   ├── agents.py     # Claude, OpenAI, local canary agents
│   │   ├── baseline.py   # Behavioral baseline establishment
│   │   └── drift.py      # Drift detection algorithms
│   ├── reporting/        # Output and alerts
│   │   ├── __init__.py
│   │   ├── export.py     # STIX, CSV, JSON export
│   │   └── alerts.py     # Slack, Discord, email alerts
│   └── db/               # Database layer
│       ├── __init__.py
│       ├── models.py     # SQLAlchemy models
│       ├── schema.sql    # Raw SQL schema (reference)
│       └── queries.py    # Common queries
├── config/
│   ├── snare.example.yaml
│   └── search_terms.yaml
├── tests/
└── evidence/             # Stored evidence (gitignored)
```

## Tech Stack

- **Python 3.10+**
- **Click** for CLI (simple, composable)
- **SQLAlchemy** for database ORM
- **SQLite** for local storage
- **httpx** for async HTTP (preferred over requests)
- **Playwright** for headless browser fetching
- **Pydantic** for config/data validation
- **Rich** for CLI output formatting

## Coding Standards

### Style
- Use **Ruff** for linting and formatting
- Type hints on all public functions
- Docstrings on all public functions (Google style)
- Max line length: 100 characters

### Patterns
- Use `async/await` for I/O operations where practical
- Use Pydantic models for configuration and data transfer
- Use dataclasses for simple internal data structures
- Prefer composition over inheritance
- Keep functions small and focused

### Error Handling
- Use custom exception classes in `src/snare/exceptions.py`
- Always provide context in error messages
- Log errors with structured data (use `structlog` if added)

### Testing
- Use pytest with pytest-asyncio for async tests
- Aim for high coverage on analysis and canary modules
- Use fixtures for database and HTTP mocking

## Common Tasks

### Adding a new CLI command

1. Create command in `src/snare/cli/{module}.py`
2. Register in `src/snare/cli/main.py`
3. Add tests in `tests/cli/test_{module}.py`

```python
# Example: src/snare/cli/hunt.py
import click
from snare.discovery import search

@click.command()
@click.option('--terms', type=click.Path(exists=True), help='Search terms YAML file')
@click.option('--since', default='24h', help='Time window for search')
def hunt(terms: str, since: str):
    """Hunt for suspicious pages targeting AI agents."""
    # Implementation
    pass
```

### Adding a new analyzer

1. Create analyzer in `src/snare/analysis/{name}.py`
2. Implement the `Analyzer` protocol
3. Register in analysis module `__init__.py`
4. Add tests

```python
# Protocol for analyzers
from typing import Protocol
from snare.db.models import Target, AnalysisResult

class Analyzer(Protocol):
    name: str
    
    async def analyze(self, target: Target, content: str) -> AnalysisResult:
        ...
```

### Adding a canary agent

1. Create agent in `src/snare/canary/agents/{name}.py`
2. Implement the `CanaryAgent` protocol
3. Register in agents module
4. Add to canary configuration

### Database operations

```python
from snare.db import get_session
from snare.db.models import Target

async with get_session() as session:
    target = Target(url="https://example.com", domain="example.com")
    session.add(target)
    await session.commit()
```

## Key Design Decisions

1. **SQLite over Postgres**: Local-first tool, no server dependencies
2. **Click over Typer**: More mature, better for complex CLIs
3. **httpx over requests**: Async support, modern API
4. **Pydantic v2**: Fast validation, good DX
5. **Modular analyzers**: Easy to add new detection techniques

## Environment Variables

```bash
SNARE_CONFIG_PATH      # Path to snare.yaml (default: ./config/snare.yaml)
SNARE_DB_PATH          # Path to SQLite DB (default: ./data/snare.db)
SNARE_EVIDENCE_PATH    # Path to evidence storage (default: ./evidence)
ANTHROPIC_API_KEY      # For Claude canary agent
OPENAI_API_KEY         # For OpenAI canary agent (optional)
GOOGLE_API_KEY         # For Google Custom Search (optional)
GOOGLE_CX              # Google Custom Search engine ID
```

## Running the Project

```bash
# Development
pip install -e ".[dev]"
snare --help

# Run specific command
snare hunt --terms config/search_terms.yaml

# Run tests
pytest -v

# Type check
mypy src/

# Lint
ruff check src/
```

## What's Implemented vs TODO

See `docs/ROADMAP.md` for current status. As of initial scaffold:

- [ ] CLI framework (Click setup)
- [ ] Database schema and models
- [ ] Config loading (Pydantic)
- [ ] Discovery: Search monitoring
- [ ] Discovery: Domain intelligence
- [ ] Analysis: Multi-UA fetching
- [ ] Analysis: Cloaking detection
- [ ] Analysis: Static pattern scanning
- [ ] Analysis: JavaScript analysis
- [ ] Canary: Claude agent
- [ ] Canary: OpenAI agent
- [ ] Canary: Local LLM agent
- [ ] Canary: Behavioral drift detection
- [ ] Reporting: IOC export
- [ ] Reporting: Alerts

## Reference Documents

- `docs/SPEC.md` - Full technical specification
- `docs/ROADMAP.md` - Development phases and milestones
- `docs/SCHEMA.md` - Database schema documentation
