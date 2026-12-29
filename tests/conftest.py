"""For every test: no key and no internet, so no test can ever reach Gemini. test_report.py puts its own stand-in there."""
import pytest

from engine import config
from engine.report import gemini


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path_factory):
    monkeypatch.setattr(config, "ENV_FILE", tmp_path_factory.getbasetemp() / "no.env")
    for name in ("GEMINI_API_KEY", "GEMINI_MODEL"):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setattr(gemini, "post", lambda *_: pytest.fail("a real request"))
