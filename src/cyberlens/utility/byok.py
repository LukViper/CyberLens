from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PROVIDERS: dict[str, dict[str, str]] = {
    "openai": {"base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "kind": "openai"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "model": "openai/gpt-4o-mini", "kind": "openai"},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "model": "openai/gpt-oss-20b", "kind": "openai"},
    "ollama": {"base_url": "http://127.0.0.1:11434/v1", "model": "llama3.1", "kind": "openai"},
    "anthropic": {"base_url": "https://api.anthropic.com", "model": "claude-haiku-5-5", "kind": "anthropic"},
    "custom": {"base_url": "", "model": "", "kind": "openai"},
}

# Former defaults that providers have retired. Stored copies move to the current default.
_RETIRED_DEFAULTS = {"groq": "llama-3.1-8b-instant", "anthropic": "claude-3-5-haiku-latest"}

# Key prefixes that identify one provider unambiguously.
_KEY_PREFIXES = {"gsk_": "groq", "sk-or-": "openrouter", "sk-ant-": "anthropic", "sk-proj-": "openai"}


def _provider_name(value: str | None) -> str:
    name = str(value or "openai").strip().lower()
    return name if name in PROVIDERS else "custom"


def _clean_url(value: str | None) -> str:
    return str(value or "").strip().rstrip("/")


def _normalize(provider: str, base_url: str | None, model: str | None) -> tuple[str, str]:
    """Fill blanks and replace defaults left over from another provider."""
    base_url, model = _clean_url(base_url), str(model or "").strip()
    if provider == "custom":
        return base_url, model
    defaults = PROVIDERS[provider]
    others = [spec for name, spec in PROVIDERS.items() if name not in {provider, "custom"}]
    if not base_url or base_url in {spec["base_url"] for spec in others}:
        base_url = defaults["base_url"]
    stale_models = {spec["model"] for spec in others} | set(_RETIRED_DEFAULTS.values())
    if not model or model in stale_models:
        model = defaults["model"]
    return base_url, model


def key_mismatch(provider: str, base_url: str, api_key: str) -> str | None:
    """Explain when a key clearly belongs to a different provider than the endpoint."""
    owner = next((name for prefix, name in _KEY_PREFIXES.items() if api_key.startswith(prefix)), None)
    target = next((name for name, spec in PROVIDERS.items() if spec["base_url"] and spec["base_url"] == base_url), None)
    if owner and target and owner != target and target != "ollama":
        return f"This looks like a {owner} API key, but {provider} is selected. Choose {owner} as the provider."
    return None


@dataclass
class ByokSettings:
    provider: str = "openai"
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key: str = ""

    @property
    def kind(self) -> str:
        return PROVIDERS.get(self.provider, PROVIDERS["custom"])["kind"]

    @property
    def ready(self) -> bool:
        if not self.base_url or not self.model:
            return False
        if self.provider == "ollama":
            return True
        return bool(self.api_key)

    def public_dict(self) -> dict[str, Any]:
        key = self.api_key
        masked = ""
        if key:
            masked = ("*" * max(0, len(key) - 4)) + key[-4:]
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "api_key_set": bool(key),
            "api_key_masked": masked,
            "ready": self.ready,
            "providers": sorted(PROVIDERS),
            "provider_defaults": {
                name: {"base_url": spec["base_url"], "model": spec["model"]} for name, spec in PROVIDERS.items()
            },
        }


def _preferred_config_dir() -> Path:
    override = os.environ.get("CYBERLENS_CONFIG_DIR")
    if override:
        return Path(override)
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "cyberlens"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else Path.home() / ".config") / "cyberlens"


def config_dir() -> Path:
    preferred = _preferred_config_dir()
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        probe = preferred / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return preferred
    except OSError:
        fallback = Path.cwd() / ".cyberlens"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def settings_path() -> Path:
    return config_dir() / "byok.json"


def last_report_path() -> Path:
    return config_dir() / "last_health_report.json"


def _read_file() -> dict[str, Any]:
    path = settings_path()
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _stored_settings() -> ByokSettings:
    raw = _read_file()
    if not isinstance(raw, dict):
        raw = {}
    provider = _provider_name(raw.get("provider"))
    base_url, model = _normalize(provider, raw.get("base_url"), raw.get("model"))
    return ByokSettings(provider=provider, base_url=base_url, model=model, api_key=str(raw.get("api_key") or ""))


def load_settings() -> ByokSettings:
    stored = _stored_settings()
    provider = _provider_name(os.environ.get("CYBERLENS_AI_PROVIDER") or stored.provider)
    same_provider = provider == stored.provider
    env_url = _clean_url(os.environ.get("CYBERLENS_AI_BASE_URL"))
    base_url, model = _normalize(
        provider,
        env_url or (stored.base_url if same_provider else ""),
        os.environ.get("CYBERLENS_AI_MODEL") or (stored.model if same_provider else ""),
    )
    env_key = os.environ.get("CYBERLENS_AI_API_KEY") or ""
    if env_key:
        # An environment key only goes to the endpoint the environment expects.
        expected = env_url or PROVIDERS[provider]["base_url"]
        api_key = env_key if base_url == expected else ""
    else:
        api_key = stored.api_key if same_provider and base_url == stored.base_url else ""
    return ByokSettings(provider=provider, base_url=base_url, model=model, api_key=api_key)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def save_settings(
    *,
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    clear_key: bool = False,
) -> ByokSettings:
    stored = _stored_settings()
    provider = _provider_name(provider or stored.provider)
    same_provider = provider == stored.provider
    base_url, model = _normalize(
        provider,
        base_url if base_url is not None else (stored.base_url if same_provider else ""),
        model if model is not None else (stored.model if same_provider else ""),
    )
    new_key = (api_key or "").strip()
    if clear_key:
        key = ""
    elif new_key and not set(new_key) <= {"*"}:
        key = new_key
        problem = key_mismatch(provider, base_url, key)
        if problem:
            raise ValueError(problem)
    elif same_provider and base_url == stored.base_url:
        key = stored.api_key
    else:
        # Never carry a saved key over to a different provider or endpoint.
        key = ""
    payload = {"provider": provider, "base_url": base_url, "model": model, "api_key": key}
    _write_private(settings_path(), json.dumps(payload, indent=2))
    return load_settings()


def save_last_report(report: dict[str, Any]) -> None:
    _write_private(last_report_path(), json.dumps(report, indent=2))


def load_last_report() -> dict[str, Any] | None:
    path = last_report_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None
