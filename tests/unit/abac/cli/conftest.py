from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _clear_abac_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop stray ABAC_* / UC_ABAC_* variables so CLI tests are hermetic."""
    for name in list(os.environ):
        if name.startswith(("ABAC_", "UC_ABAC_")):
            monkeypatch.delenv(name, raising=False)
