"""WS2 test fixtures: fake LLM / embeddings / moderation / NER (mocked at the wrapper/Protocol level)."""
from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

_HERE = Path(__file__).resolve().parent
BACKEND_DIR = _HERE.parents[1]
for _p in (str(BACKEND_DIR), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ws2_fakes import FakeNER  # noqa: E402

from app.ai.pii.engine import PIIEngine  # noqa: E402
from app.ai.tokens import disable_tiktoken_for_tests  # noqa: E402
from app.core.config import build_test_settings  # noqa: E402


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "qdrant: needs a running Qdrant (TEST_QDRANT_URL)")
    config.addinivalue_line("markers", "live_openai: needs a real OPENAI_API_KEY (paid calls)")


@pytest.fixture(autouse=True)
def _offline_tokens() -> None:
    disable_tiktoken_for_tests()


@pytest.fixture
def settings_factory() -> Callable[..., Any]:
    def make(**overrides: Any) -> Any:
        return build_test_settings(**overrides)
    return make


@pytest.fixture
def settings(settings_factory: Callable[..., Any]) -> Any:
    return settings_factory()


@pytest.fixture
def fake_ner() -> FakeNER:
    return FakeNER()


@pytest.fixture
def pii_engine(settings: Any, fake_ner: FakeNER) -> PIIEngine:
    return PIIEngine.from_settings(settings, ner=fake_ner)
