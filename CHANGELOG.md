# Changelog

## v1.0.0 (2026-12-21)
- Initial institutional release: zero-dependency offline manifest scanner for PyPI (`requirements.txt`, `pyproject.toml`), npm (`package.json`), and Cargo (`Cargo.toml`) with Python 3.10 TOML fallback + 3.11+ `tomllib`. Implements PEP 503 normalization, length-gated Damerau-Levenshtein distance, homoglyph/non-ASCII detection, delimiter-stripped collision checks, LLM slopsquatting affix templates, dependency-confusion `--extra-index-url` detection, deterministic 0–100 risk score, SARIF 2.1.0, CLI, GitHub Action, and stdio MCP server.
