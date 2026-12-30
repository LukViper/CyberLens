from __future__ import annotations

from typing import Any, Callable

from cyberlens.utility.ai_chat import AiChatError, chat_about_report
from cyberlens.utility.byok import load_last_report, load_settings, save_last_report, save_settings
from cyberlens.utility.inspect import inspect_device

InspectFn = Callable[..., Any]
ChatFn = Callable[..., str]


class DashboardSession:
    """In-process dashboard state. The desktop software talks to this, not a website."""

    def __init__(
        self,
        *,
        inspect_fn: InspectFn | None = None,
        chat_fn: ChatFn | None = None,
    ) -> None:
        self.inspect_fn = inspect_fn or inspect_device
        self.chat_fn = chat_fn or chat_about_report
        self.report: dict[str, Any] | None = load_last_report()
        self.selected_id: str | None = None
        self.history: list[dict[str, str]] = []
        if self.report:
            self.selected_id = self._default_selection(self.report)

    def _default_selection(self, report: dict[str, Any]) -> str | None:
        problem = report.get("primary_problem") or {}
        if problem.get("lead_incident_id"):
            return str(problem["lead_incident_id"])
        incidents = report.get("incidents") or []
        if incidents:
            return str(incidents[0].get("incident_id"))
        return None

    def scan(
        self,
        *,
        hours: int = 48,
        online: bool = False,
        log_text: str | None = None,
        platform_name: str | None = None,
    ) -> dict[str, Any]:
        report = self.inspect_fn(
            hours=hours,
            online=online,
            log_text=log_text,
            platform_name=platform_name,
            live_logs=log_text is None,
        )
        payload = report.to_dict() if hasattr(report, "to_dict") else dict(report)
        self.report = payload
        self.selected_id = self._default_selection(payload)
        self.history = []
        save_last_report(payload)
        return payload

    def select(self, incident_id: str | None) -> dict[str, Any] | None:
        self.selected_id = incident_id
        return self.selected_incident()

    def selected_incident(self) -> dict[str, Any] | None:
        if not self.report or not self.selected_id:
            return None
        for incident in self.report.get("incidents") or []:
            if incident.get("incident_id") == self.selected_id:
                return incident
        return None

    def ask(self, message: str) -> str:
        if not self.report:
            raise AiChatError("Scan this device before asking the companion.")
        reply = self.chat_fn(
            self.report,
            message,
            history=self.history,
            incident_id=self.selected_id,
        )
        self.history.append({"role": "user", "content": message})
        self.history.append({"role": "assistant", "content": reply})
        return reply

    def ai_status(self) -> dict[str, Any]:
        return load_settings().public_dict()

    def save_ai(
        self,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        clear_key: bool = False,
    ) -> dict[str, Any]:
        return save_settings(
            provider=provider,
            base_url=base_url,
            model=model,
            api_key=api_key,
            clear_key=clear_key,
        ).public_dict()
