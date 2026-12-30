from __future__ import annotations

import json
from pathlib import Path

from cyberlens.utility.ai_chat import AiChatError, chat_about_report
from cyberlens.utility.byok import load_settings, save_settings
from cyberlens.webapp import create_app

FIXTURES = Path(__file__).parent / "fixtures" / "device"


def _client(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CYBERLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("CYBERLENS_AI_API_KEY", raising=False)
    monkeypatch.delenv("CYBERLENS_AI_PROVIDER", raising=False)
    monkeypatch.delenv("CYBERLENS_AI_BASE_URL", raising=False)
    monkeypatch.delenv("CYBERLENS_AI_MODEL", raising=False)
    app = create_app(db_path=tmp_path / "runs.db")
    return app.test_client()


def test_app_page_and_analyst_home_still_work(tmp_path: Path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    home = client.get("/")
    assert home.status_code == 200
    assert b"CyberLens Analyst" in home.data
    app_page = client.get("/app")
    assert app_page.status_code == 200
    assert b"CyberLens Device Health" in app_page.data
    assert b"Assistant settings" in app_page.data
    assert b"Find out what's wrong with this computer" in app_page.data


def test_byok_settings_never_return_full_key(tmp_path: Path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    resp = client.post(
        "/api/device/ai/settings",
        json={
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4o-mini",
            "api_key": "sk-test-secret-key-1234",
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["api_key_set"] is True
    assert data["ready"] is True
    assert "sk-test-secret-key-1234" not in json.dumps(data)
    assert data["api_key_masked"].endswith("1234")
    stored = load_settings()
    assert stored.api_key == "sk-test-secret-key-1234"
    settings_file = tmp_path / "cfg" / "byok.json"
    assert settings_file.exists()
    assert oct(settings_file.stat().st_mode & 0o777) == "0o600"


def test_inspect_chat_requires_scan_and_key(tmp_path: Path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    missing = client.post("/api/device/chat", json={"message": "How do I fix this?"})
    assert missing.status_code == 409

    log_text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    scan = client.post(
        "/api/device/inspect",
        json={"log_text": log_text, "platform": "linux", "online": False},
    )
    assert scan.status_code == 200
    report = scan.get_json()
    assert report["incidents"]
    chat = client.post("/api/device/chat", json={"message": "What should I fix first?"})
    assert chat.status_code == 400
    assert "API key" in chat.get_json()["error"]


def test_chat_uses_byok_and_report_context(tmp_path: Path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    save_settings(provider="openai", api_key="sk-live-xxxx", model="gpt-4o-mini")
    log_text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    scan = client.post("/api/device/inspect", json={"log_text": log_text, "platform": "linux"})
    report = scan.get_json()

    captured = {}

    def fake_opener(req, timeout):
        captured["url"] = req.full_url
        captured["auth"] = req.headers.get("Authorization")
        body = json.loads(req.data.decode("utf-8"))
        captured["body"] = body
        return json.dumps(
            {"choices": [{"message": {"content": "Update the NVIDIA driver, then reboot."}}]}
        ).encode("utf-8")

    reply = chat_about_report(
        report,
        "How do I fix the kernel allocation failure?",
        incident_id=next(i["incident_id"] for i in report["incidents"] if i["kind"] == "kernel_alloc_fail"),
        opener=fake_opener,
    )
    assert "NVIDIA" in reply
    assert captured["url"].endswith("/chat/completions")
    assert captured["auth"] == "Bearer sk-live-xxxx"
    joined = json.dumps(captured["body"])
    assert "nvidia_uvm" in joined
    assert "FX506HF" in joined or "Fedora" in joined or report["device"]["model"]


def test_chat_without_ready_settings_raises(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CYBERLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("CYBERLENS_AI_API_KEY", raising=False)
    try:
        chat_about_report({"incidents": [], "device": {}}, "hello")
        assert False, "expected AiChatError"
    except AiChatError as exc:
        assert "BYOK" in str(exc) or "API key" in str(exc)


def _isolated(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CYBERLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    for name in ("API_KEY", "PROVIDER", "BASE_URL", "MODEL"):
        monkeypatch.delenv(f"CYBERLENS_AI_{name}", raising=False)


def test_switching_provider_resets_endpoint_and_drops_old_key(tmp_path: Path, monkeypatch):
    _isolated(tmp_path, monkeypatch)
    save_settings(provider="openai", api_key="sk-old")
    switched = save_settings(
        provider="groq", base_url="https://api.openai.com/v1", model="gpt-4o-mini", api_key=""
    )
    assert switched.base_url == "https://api.groq.com/openai/v1"
    assert switched.model == "openai/gpt-oss-20b"
    assert switched.api_key == ""
    save_settings(api_key="gsk_new")
    assert save_settings(model="other-model").api_key == "gsk_new"
    assert save_settings(base_url="https://example.com/v1").api_key == ""


def test_stale_saved_settings_are_repaired(tmp_path: Path, monkeypatch):
    _isolated(tmp_path, monkeypatch)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "byok.json").write_text(
        json.dumps({"provider": "groq", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": "gsk_x"})
    )
    loaded = load_settings()
    assert (loaded.base_url, loaded.model, loaded.api_key) == (
        "https://api.groq.com/openai/v1",
        "openai/gpt-oss-20b",
        "gsk_x",
    )
    assert save_settings(model="other-model").api_key == "gsk_x"


def test_mismatched_key_is_refused(tmp_path: Path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    resp = client.post("/api/device/ai/settings", json={"provider": "openai", "api_key": "gsk_secret"})
    assert resp.status_code == 400
    assert "groq" in resp.get_json()["error"]
    assert "gsk_secret" not in resp.get_data(as_text=True)


def test_env_key_is_not_saved_or_redirected(tmp_path: Path, monkeypatch):
    _isolated(tmp_path, monkeypatch)
    monkeypatch.setenv("CYBERLENS_AI_API_KEY", "env-secret")
    assert load_settings().api_key == "env-secret"
    save_settings(base_url="https://example.com/v1")
    assert load_settings().api_key == ""
    assert "env-secret" not in (tmp_path / "cfg" / "byok.json").read_text()


def test_chat_requests_and_errors(tmp_path: Path, monkeypatch):
    import io
    import urllib.error

    import pytest

    from cyberlens.utility.ai_chat import SYSTEM_PROMPT

    _isolated(tmp_path, monkeypatch)
    seen = {}

    def groq(req, timeout):
        seen["ua"] = req.get_header("User-agent")
        return b'{"choices":[{"message":{"content":"ok"}}]}'

    cfg = save_settings(provider="groq", api_key="gsk_x")
    assert chat_about_report({}, "hi", settings=cfg, opener=groq) == "ok"
    assert seen["ua"].startswith("CyberLens")

    def denied(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, io.BytesIO(b'{"error":{"message":"bad gsk_x"}}'))

    with pytest.raises(AiChatError, match="groq rejected the API key"):
        chat_about_report({}, "hi", settings=cfg, opener=denied)

    def slow(req, timeout):
        raise TimeoutError

    with pytest.raises(AiChatError, match="did not answer"):
        chat_about_report({}, "hi", settings=cfg, opener=slow)

    def anthropic(req, timeout):
        seen["system"] = json.loads(req.data)["system"]
        return b'{"content":[{"type":"text","text":"ok"}]}'

    cfg = save_settings(provider="anthropic", api_key="sk-ant-x")
    chat_about_report({}, "hi", settings=cfg, opener=anthropic)
    assert SYSTEM_PROMPT in seen["system"] and "device health report" in seen["system"]
