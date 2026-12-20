"""slopsquat-guard: Zero-dependency AI package hallucination and typosquatting gate."""
from slopsquat_guard.core import (
    normalize_pypi_name,
    damerau_levenshtein,
    parse_requirements_txt,
    parse_pyproject_toml,
    parse_package_json,
    parse_cargo_toml,
    scan_path,
    to_markdown,
    to_sarif,
)

__version__ = "1.0.0"
__all__ = [
    "normalize_pypi_name",
    "damerau_levenshtein",
    "parse_requirements_txt",
    "parse_pyproject_toml",
    "parse_package_json",
    "parse_cargo_toml",
    "scan_path",
    "to_markdown",
    "to_sarif",
]
