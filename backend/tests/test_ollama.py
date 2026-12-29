import json
import os
import time

import httpx
import pytest
from pydantic import ValidationError

from app.agents.llm import AdversarialMockLLM, MockLLM, get_llm
from app.agents.ollama import OllamaError, OllamaLLM, OllamaTruncated
from app.core.config import Settings


def _stream(*contents, done=True):
    lines = [json.dumps({"message": {"role": "assistant", "content": c}, "done": False}) for c in contents]
    if done:
        lines.append(json.dumps({"message": {"role": "assistant", "content": ""}, "done": True}))
    return ("\n".join(lines) + "\n").encode()


def _llm(handler):
    return OllamaLLM("http://ollama:11434", "m", 4096, transport=httpx.MockTransport(handler))


def test_streamed_reply_is_concatenated():
    llm = _llm(lambda req: httpx.Response(200, content=_stream('{"a":', ' 1}')))
    assert llm.complete("s", "u", 5) == '{"a": 1}'


def test_request_is_deterministic_json_stream():
    seen = {}

    def handler(req):
        seen["url"] = str(req.url)
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, content=_stream("{}"))

    _llm(handler).complete("sys", "usr", 5)
    body = seen["body"]
    assert seen["url"] == "http://ollama:11434/api/chat"
    assert body["stream"] is True and body["format"] == "json" and body["model"] == "m"
    assert body["options"] == {"temperature": 0, "num_ctx": 4096, "num_predict": 512}
    assert [m["role"] for m in body["messages"]] == ["system", "user"]


def test_whole_call_timeout_applies_to_a_slow_stream():
    def slow():
        for _ in range(20):
            time.sleep(0.1)
            yield json.dumps({"message": {"content": "x"}, "done": False}).encode() + b"\n"

    llm = _llm(lambda req: httpx.Response(200, content=slow()))
    start = time.monotonic()
    with pytest.raises(OllamaError):
        llm.complete("s", "u", 0.35)
    assert time.monotonic() - start < 1.5


def test_http_error_never_leaks_the_body():
    secret = "sk-FAKE-SECRET-123"
    llm = _llm(lambda req: httpx.Response(500, text=f"boom {secret}"))
    with pytest.raises(OllamaError) as e:
        llm.complete("s", "u", 5)
    assert secret not in str(e.value) and secret not in repr(e.value)
    assert "ollama" in str(e.value) and "11434" not in str(e.value)


def test_non_json_stream_is_an_error():
    llm = _llm(lambda req: httpx.Response(200, content=b"not json\n"))
    with pytest.raises(OllamaError):
        llm.complete("s", "u", 5)


def test_a_reply_cut_at_the_token_limit_is_reported_as_truncated():
    body = json.dumps({"message": {"content": "{"}, "done": True, "done_reason": "length"}).encode() + b"\n"
    llm = _llm(lambda req: httpx.Response(200, content=body))
    with pytest.raises(OllamaTruncated):
        llm.complete("s", "u", 5)


def test_empty_reply_is_an_error():
    llm = _llm(lambda req: httpx.Response(200, content=_stream()))
    with pytest.raises(OllamaError):
        llm.complete("s", "u", 5)


def test_connect_failure_is_an_error():
    def boom(req):
        raise httpx.ConnectError("secret-host")

    with pytest.raises(OllamaError) as e:
        _llm(boom).complete("s", "u", 5)
    assert "secret-host" not in str(e.value)


def _settings(monkeypatch, url):
    monkeypatch.setenv("SENTINELX_API_KEY", "k" * 32)
    monkeypatch.setenv("SENTINELX_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("SENTINELX_LLM_OLLAMA_URL", url)
    return Settings()


@pytest.mark.parametrize("url", ["http://8.8.8.8:11434", "http://user:pw@ollama:11434", "ftp://ollama:11434", "http://:11434"])
def test_config_rejects_unsafe_ollama_urls(monkeypatch, url):
    with pytest.raises(ValidationError):
        _settings(monkeypatch, url)


@pytest.mark.parametrize("url", ["http://ollama:11434", "http://127.0.0.1:11434", "http://192.168.56.10:11434"])
def test_config_accepts_local_ollama_urls(monkeypatch, url):
    assert _settings(monkeypatch, url).llm_ollama_url == url


def test_public_url_is_ignored_when_provider_is_not_ollama(monkeypatch):
    monkeypatch.setenv("SENTINELX_API_KEY", "k" * 32)
    monkeypatch.setenv("SENTINELX_LLM_OLLAMA_URL", "http://8.8.8.8:11434")
    assert Settings().llm_provider == "none"


def test_get_llm_picks_the_provider(monkeypatch):
    s = _settings(monkeypatch, "http://ollama:11434")
    assert isinstance(get_llm(s), OllamaLLM)
    monkeypatch.setenv("SENTINELX_LLM_PROVIDER", "mock")
    assert isinstance(get_llm(Settings()), MockLLM)
    monkeypatch.setenv("SENTINELX_LLM_PROVIDER", "mock-adversarial")
    assert isinstance(get_llm(Settings()), AdversarialMockLLM)
    monkeypatch.setenv("SENTINELX_LLM_PROVIDER", "none")
    assert get_llm(Settings()) is None


@pytest.mark.skipif(not os.environ.get("SENTINELX_TEST_OLLAMA_URL"), reason="needs a real Ollama server")
def test_real_ollama_returns_json():
    llm = OllamaLLM(os.environ["SENTINELX_TEST_OLLAMA_URL"], os.environ.get("SENTINELX_TEST_OLLAMA_MODEL", "qwen2.5:3b-instruct"), 4096)
    out = llm.complete("Reply only with JSON.", 'Return {"ok": true}', 120)
    assert isinstance(json.loads(out), dict)
