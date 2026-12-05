from __future__ import annotations

import tomllib
from pathlib import Path

_PYPROJECT_PATH = Path(__file__).resolve().parents[3] / "pyproject.toml"


def test_packaging_exposes_abac_uc_abac_and_uc_declarative_abac_console_scripts():
    with _PYPROJECT_PATH.open("rb") as handle:
        pyproject = tomllib.load(handle)

    scripts = pyproject["project"]["scripts"]
    for script_name in ("abac", "uc-abac", "uc-declarative-abac"):
        assert scripts.get(script_name) == "abac.cli:main"
