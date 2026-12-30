"""Read-only device log utility for crash and discrepancy diagnosis.

This package is separate from the CyberLens NLP pipeline (`analyze_text`).
UpdateGuard can import it later without changing either product's current flow.

    from cyberlens.utility import inspect_device, to_updateguard_payload

    report = inspect_device(online=True)
    payload = to_updateguard_payload(report)
"""

from cyberlens.utility.bridge import to_updateguard_payload
from cyberlens.utility.inspect import inspect_device, inspect_logs
from cyberlens.utility.report import format_user_report
from cyberlens.utility.schema import UTILITY_SCHEMA, UTILITY_VERSION, HealthReport

__all__ = [
    "HealthReport",
    "UTILITY_SCHEMA",
    "UTILITY_VERSION",
    "format_user_report",
    "inspect_device",
    "inspect_logs",
    "to_updateguard_payload",
]
