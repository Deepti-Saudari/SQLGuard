from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest

from sqlguard import SQLGuard
from sqlguard.config import SQLGuardSettings
from sqlguard.demo import create_demo_database
from sqlguard.exceptions import LLMProviderError
from sqlguard.llm import call_provider_json


class _FakeHTTP(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def test_openai_anthropic_and_gemini_providers():
    openai_body = json.dumps({"choices": [{"message": {"content": '{"is_correct": true, "suspect_clause": null, "explanation": "Valid."}'}}]}).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTP(openai_body)):
        out = call_provider_json(
            provider="openai", api_key="k", model="gpt-4o-mini", base_url="https://api.openai.com/v1",
            instruction="check", context={"q": "x"}, schema_type="review",
        )
        assert out["is_correct"] is True

    anthropic_body = json.dumps({"content": [{"type": "text", "text": '{"is_correct": false, "suspect_clause": "WHERE", "explanation": "Missing filter."}'}]}).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTP(anthropic_body)):
        out = call_provider_json(
            provider="anthropic", api_key="k", model="claude-3-5-sonnet-latest", base_url="https://api.anthropic.com",
            instruction="check", context={"q": "x"}, schema_type="review",
        )
        assert out["is_correct"] is False
        assert out["suspect_clause"] == "WHERE"

    gemini_body = json.dumps({"candidates": [{"content": {"parts": [{"text": '```json\n{"sql": "SELECT 1", "explanation": "ok"}\n```'}]}}]}).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTP(gemini_body)):
        out = call_provider_json(
            provider="gemini", api_key="k", model="gemini-2.0-flash", base_url="https://generativelanguage.googleapis.com/v1beta",
            instruction="gen", context={"q": "x"}, schema_type="generate",
        )
        assert out["sql"] == "SELECT 1"


def test_rejects_malformed_llm_output_and_enforces_egress_policy(tmp_path):
    bad_body = json.dumps({"choices": [{"message": {"content": '{"sql": "", "explanation": "empty sql"}'}}]}).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTP(bad_body)):
        with pytest.raises(LLMProviderError):
            call_provider_json(
                provider="openai", api_key="k", model="gpt-4o-mini", base_url="https://api.openai.com/v1",
                instruction="gen", context={}, schema_type="generate",
            )

    db_path = create_demo_database(tmp_path / "demo.sqlite3")
    guard = SQLGuard(api_key="test-key", settings=SQLGuardSettings(allow_external_llm=False))
    with pytest.raises(LLMProviderError):
        guard.generate_sql("How many customers?", db_path)
