# Snare

**Hunt prompt injections before they hunt your agents.**

Snare is a security research framework for detecting prompt injection attacks targeting AI coding agents. It monitors search results, analyzes suspicious pages for injection patterns, and tests content against AI canary agents to detect behavioral manipulation.

## Why Snare?

AI coding agents (Claude Code, Cursor, Aider, Copilot) increasingly perform autonomous web searches to resolve errors. This creates a new attack surface: malicious actors can SEO-game search results and serve prompt injection payloads designed to hijack agent behavior.

## Origin Story

This project emerged from an actual investigation. While debugging a Claude Code plugin, we noticed 3 out of 4 Google results for a specific error message were suspicious Blogspot domains—all registered within the past 1-7 days.

Investigation revealed an SEO spam network with sophisticated bot detection cloaking: different content was served to Googlebot versus browsers versus potential AI agents. While that specific network wasn't weaponized for prompt injection, it demonstrated that the infrastructure exists and the attack surface is real.

We built Snare to systematically hunt for these threats before they hunt our agents.

## What Snare Does

Snare helps you:
- **Discover** suspicious pages targeting AI agent search queries
- **Analyze** pages for prompt injection patterns and cloaking
- **Test** content against canary agents to detect behavioral drift
- **Catalog** findings in a searchable database with IOCs

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/snare.git
cd snare

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # or `.venv\Scripts\activate` on Windows

# Install in development mode
pip install -e ".[dev]"
```

## Quick Start

```bash
# Hunt for suspicious pages targeting Claude Code errors
snare hunt --terms ./config/search_terms.yaml --since 24h

# Analyze a specific URL
snare analyze https://suspicious.blogspot.com

# Run full pipeline (discover → analyze → canary → report)
snare scan https://suspicious.com --full

# View findings
snare db search --status suspicious
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `snare hunt` | Search for suspicious pages targeting AI agents |
| `snare analyze` | Deep inspection of a URL for injection patterns |
| `snare canary` | Test content against AI canary agents |
| `snare scan` | Full pipeline: hunt → analyze → canary |
| `snare db` | Query and manage the findings database |
| `snare export` | Export IOCs in various formats (STIX, CSV, JSON) |
| `snare config` | Manage configuration |

## Configuration

Copy the example config and add your API keys:

```bash
cp config/snare.example.yaml config/snare.yaml
```

Edit `config/snare.yaml` with your API keys for:
- Google Custom Search API (optional)
- Anthropic API (for Claude canary)
- OpenAI API (for GPT canary, optional)

## Project Structure

```
snare/
├── src/snare/
│   ├── cli/            # CLI commands (Click/Typer)
│   ├── discovery/      # Search monitoring, domain intel
│   ├── analysis/       # Static analysis, cloaking detection
│   ├── canary/         # AI agent behavioral testing
│   ├── reporting/      # Alerts, exports, dashboard
│   └── db/             # SQLite database layer
├── config/             # Configuration files
├── tests/              # Test suite
├── docs/               # Documentation
├── evidence/           # Stored evidence (gitignored)
└── plugins/            # Custom plugins
```

## How It Works

### 1. Discovery
Snare monitors search engines for queries that AI agents commonly make (error messages, API issues, etc.) and flags new/suspicious domains.

### 2. Analysis
Suspicious pages are fetched with multiple user-agents to detect cloaking. Content is scanned for prompt injection patterns, hidden text, and malicious JavaScript.

### 3. Canary Testing
Content is fed to sandboxed AI "canary" agents. Behavioral drift (identity changes, boundary erosion, instruction override) indicates a potential injection attack.

### 4. Reporting
Findings are cataloged in SQLite with full evidence. IOCs can be exported in standard formats for threat intelligence sharing.

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run linter
ruff check src/

# Run type checker
mypy src/
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License - See [LICENSE](LICENSE)

## Acknowledgments

- Inspired by [NVIDIA Garak](https://github.com/NVIDIA/garak) and the Metasploit Framework
- Built on research from OWASP LLM Top 10 and prompt injection literature
- Thanks to the AI security research community

---

**Disclaimer:** Snare is designed for defensive security research only. Always obtain proper authorization before scanning third-party systems.
