# Contributing to Snare

Thanks for your interest in contributing to Snare! This document provides guidelines for contributing.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/yourusername/snare.git`
3. Create a virtual environment: `python -m venv .venv && source .venv/bin/activate`
4. Install dev dependencies: `pip install -e ".[dev]"`
5. Create a branch: `git checkout -b feature/your-feature`

## Development Workflow

### Code Style

We use [Ruff](https://github.com/astral-sh/ruff) for linting and formatting:

```bash
# Check for issues
ruff check src/

# Auto-fix issues
ruff check --fix src/

# Format code
ruff format src/
```

### Type Checking

We use [mypy](https://mypy.readthedocs.io/) for type checking:

```bash
mypy src/
```

### Testing

We use [pytest](https://pytest.org/) for testing:

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=snare

# Run specific test file
pytest tests/test_analysis.py
```

### Pre-commit Hooks

We recommend setting up pre-commit hooks:

```bash
pre-commit install
```

## What to Contribute

### Good First Issues

Look for issues labeled `good first issue` for beginner-friendly tasks.

### Feature Areas

- **Discovery**: New search sources, improved domain intelligence
- **Analysis**: New injection patterns, improved cloaking detection
- **Canary**: New agent backends, improved drift detection
- **Reporting**: New export formats, visualization

### Adding New Analyzers

1. Create your analyzer in `src/snare/analysis/`
2. Implement the analyzer interface
3. Add tests in `tests/analysis/`
4. Document in the module docstring

### Adding New Canary Agents

1. Create agent in `src/snare/canary/agents/`
2. Implement the `CanaryAgent` protocol
3. Add configuration support
4. Add tests

## Pull Request Process

1. Ensure all tests pass: `pytest`
2. Ensure code is formatted: `ruff format src/`
3. Ensure types check: `mypy src/`
4. Update documentation if needed
5. Write a clear PR description

### PR Title Format

Use conventional commit format:
- `feat: add new analyzer for X`
- `fix: correct cloaking detection for Y`
- `docs: update README with Z`
- `refactor: simplify fetch module`

## Reporting Issues

### Bug Reports

Include:
- Python version
- OS
- Steps to reproduce
- Expected vs actual behavior
- Error messages/logs

### Feature Requests

Include:
- Use case description
- Proposed solution
- Alternatives considered

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- Help others learn

## Security

If you discover a security vulnerability, please email security@altastudio.dev instead of opening a public issue.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
