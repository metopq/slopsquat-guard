# slopsquat-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Catch AI-Hallucinated Malware Packages Before `pip install`, `npm install`, or `cargo build` — Zero-Dependency Slopsquatting, Typosquatting & Dependency-Confusion Gate.**

`slopsquat-guard` audits `requirements.txt`, `pyproject.toml`, `package.json`, and `Cargo.toml` offline—combining PEP 503 normalization, length-gated Damerau-Levenshtein distance, visual homoglyph/non-ASCII detection, delimiter-stripped collision checks, LLM slopsquatting affix templates, and `--extra-index-url` dependency-confusion detection with native **SARIF 2.1.0** fingerprints.

---

## Executive Thesis & 2025–2026 Research Evidence

When coding agents hallucinate plausible-sounding package names, attackers register them on PyPI/npm with malware (*slopsquatting*):

- **USENIX Security 2025 (Spracklen et al., Distinguished Paper Award):** Across **576,000** code samples from 16 LLMs, **19.7%** of recommended packages did not exist (`205,474` unique names; **5.2%+** commercial, **21.7%** open-source), and **43%** of hallucinated names repeated in **10/10** runs—making them reliably pre-registrable ([USENIX Security '25](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)).
- **Frontier-Model Replication (Churilov, `arXiv:2605.17062v4`, Nov 2026):** Live PyPI/npm revalidation across 199,840 frontier-model generations confirmed **3.6%–5.0%** package-mention hallucination rates, **104 universally hallucinated names**, **23** names that previously hosted removed malware, and **1** post-study malicious registration ([arXiv:2605.17062](https://arxiv.org/abs/2605.17062)).
- **Real-world download velocity:** A benign PoC uploaded for the LLM-hallucinated package `huggingface-cli` received **>30,000 authentic downloads in 3 months**.

---

## Multi-Signal Supply-Chain Gate

```mermaid
flowchart LR
    Manifests["Manifests\n(requirements.txt / pyproject.toml / package.json / Cargo.toml)"] --> Parse["PEP 508 / JSON / TOML Parser\n(Python 3.10 Fallback + 3.11 tomllib)"]
    Parse --> Norm["PEP 503 Normalizer\n+ Private Scope Allowlist"]
    Norm --> Homo["SLOP-HOMO-001\nNon-ASCII & 0/1 Homoglyphs"]
    Norm --> Known["SLOP-KNOWN-002\nKnown LLM Hallucinations"]
    Norm --> Delim["SLOP-DELIM-003\nDelimiter-Stripped Collisions"]
    Norm --> Typo["SLOP-TYPO-004\nLength-Gated Damerau-Levenshtein"]
    Norm --> Affix["SLOP-AFFIX-006\nLLM Affix Templates"]
    Norm --> Conf["SLOP-CONF-007\n--extra-index-url Confusion"]
    Homo --> Out["0-100 Risk Score\nSARIF 2.1.0 / Markdown / MCP"]
    Known --> Out
    Delim --> Out
    Typo --> Out
    Affix --> Out
    Conf --> Out
```

---

## Formal Detection Rules & False-Positive Engineering

- **PEP 503 Normalization:** Strips extras (`[async]`) and environment markers (`; python_version >= "3.10"`) first, then normalizes `[-_.]+ -> -` so `Flask_Cors` never false-positives against `flask-cors`.
- **Length-Gated Damerau-Levenshtein:** Short package names (`len <= 4`, e.g., `zod`, `syn`, `tqdm`) skip raw edit-distance alerts to eliminate false-positive noise; `5..8` chars flag $d = 1$; `>= 9` chars flag $d \le 2$.
- **Stable SARIF 2.1.0 Fingerprints:** Every finding computes `sha256(ecosystem:package:rule_id:file)[:32]` so GitHub Code Scanning alerts remain stable across line edits.

---

## Installation & Quickstart

```bash
git clone https://github.com/metopq/slopsquat-guard.git
cd slopsquat-guard
pip install -e .
python3 -m unittest discover -s tests -v
```

```bash
slopsquat-guard scan examples/requirements.txt --format markdown
slopsquat-guard scan . --private-scope @acme --format sarif > slopsquat.sarif
slopsquat-guard-mcp
```

## GitHub Actions Marketplace

```yaml
- uses: metopq/slopsquat-guard@v1.0.0
  with:
    path: .
    format: sarif
```

## Compliance Mapping

| Framework | Controls |
| :--- | :--- |
| **SOC 2 Type II** | `CC7.1`, `CC8.1`, `CC9.2` |
| **ISO/IEC 27001:2022** | `A.5.21`, `A.5.22`, `A.8.28` |
| **NIST SSDF (SP 800-218)** | `PO.1.3`, `PW.4`, `RV.1` |
| **OWASP ASI 2026** | `ASI04` (Supply Chain), `ASI05` (Code Execution) |
| **EU CRA & EU AI Act** | CRA Annex I Part II, EU AI Act `Art. 15` |

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
