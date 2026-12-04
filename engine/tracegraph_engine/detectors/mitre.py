"""MITRE ATT&CK technique taxonomy and command/path classification helpers."""

from __future__ import annotations

import re

MITRE_NAMES: dict[str, str] = {
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1070": "Indicator Removal",
    "T1070.001": "Clear Windows Event Logs",
    "T1070.004": "File Deletion",
    "T1070.006": "Timestomp",
    "T1547": "Boot or Logon Autostart Execution",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1543.003": "Windows Service",
    "T1053.005": "Scheduled Task",
    "T1204": "User Execution",
    "T1562.002": "Disable Windows Event Logging",
    "T1041": "Exfiltration Over C2 Channel",
}

_POWERSHELL_RE = re.compile(
    r"\b(powershell(?:\.exe)?|pwsh(?:\.exe)?)\b|-(?:enc|encodedcommand)\b",
    re.IGNORECASE,
)
_CMD_SCRIPT_RE = re.compile(
    r"\b(cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|"
    r"rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)\b",
    re.IGNORECASE,
)
_CMD_SHELL_RE = re.compile(r"\bcmd(?:\.exe)?\b|\s/[ck]\s", re.IGNORECASE)


def classify_suspicious_command(text: str) -> tuple[str | None, str | None]:
    """Classify a binary name, path, or command line into a MITRE ATT&CK ID and tactic."""
    if not text:
        return None, None
    if _POWERSHELL_RE.search(text):
        return "T1059.001", "Execution"
    if _CMD_SHELL_RE.search(text):
        return "T1059.003", "Execution"
    if _CMD_SCRIPT_RE.search(text):
        return "T1059", "Execution"
    return None, None
