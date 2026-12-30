from __future__ import annotations

from typing import Any

from cyberlens.dashboard_view import report_view
from cyberlens.utility.ai_chat import AiChatError, chat_about_report
from cyberlens.utility.byok import load_last_report, load_settings, save_last_report, save_settings
from cyberlens.utility.inspect import inspect_device


def _with_view(report: dict[str, Any]) -> dict[str, Any]:
    """Add display data so the browser and desktop dashboards show the same content."""
    return {**report, "view": report_view(report)}


def create_device_blueprint(state: dict[str, Any]):
    from flask import Blueprint, Response, jsonify, request

    from cyberlens.device_ui import APP_PAGE

    bp = Blueprint("device", __name__)

    def _error(message: str, status: int = 400):
        return jsonify({"error": message, "status": status}), status

    @bp.get("/app")
    def app_page():
        return Response(APP_PAGE, mimetype="text/html")

    @bp.get("/api/device/report")
    def current_report():
        report = state.get("report") or load_last_report()
        if not report:
            return _error("No scan yet. Run a device scan first.", 404)
        return jsonify(_with_view(report))

    @bp.post("/api/device/inspect")
    def run_inspect():
        body = request.get_json(silent=True) or {}
        hours = body.get("hours", 48)
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            return _error("hours must be an integer")
        online = bool(body.get("online"))
        log_text = body.get("log_text")
        windows_xml = body.get("windows_xml")
        platform_name = body.get("platform")
        try:
            report = inspect_device(
                hours=hours,
                online=online,
                log_text=log_text,
                windows_xml=windows_xml,
                platform_name=platform_name,
                live_logs=not log_text and not windows_xml,
            )
        except Exception as exc:
            return _error(f"Device scan failed: {exc}", 500)
        payload = report.to_dict()
        state["report"] = payload
        save_last_report(payload)
        return jsonify(_with_view(payload))

    @bp.get("/api/device/ai/settings")
    def get_ai_settings():
        return jsonify(load_settings().public_dict())

    @bp.post("/api/device/ai/settings")
    def set_ai_settings():
        body = request.get_json(silent=True) or {}
        try:
            settings = save_settings(
                provider=body.get("provider"),
                base_url=body.get("base_url"),
                model=body.get("model"),
                api_key=body.get("api_key"),
                clear_key=bool(body.get("clear_key")),
            )
        except ValueError as exc:
            return _error(str(exc))
        return jsonify(settings.public_dict())

    @bp.post("/api/device/chat")
    def chat():
        body = request.get_json(silent=True) or {}
        report = state.get("report") or load_last_report()
        if not report:
            return _error("Scan this device before asking the assistant.", 409)
        history = body.get("history") or []
        if not isinstance(history, list):
            return _error("history must be a list")
        try:
            reply = chat_about_report(
                report,
                str(body.get("message") or ""),
                history=history,
                incident_id=body.get("incident_id"),
            )
        except AiChatError as exc:
            return _error(str(exc), 400)
        return jsonify({"reply": reply})

    return bp
