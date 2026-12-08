"""Minimierter, lokaler Beobachtungsexport für die G4MEOVER Security Platform."""
import json
from pathlib import Path

CONTRACT = "g4m.observations.v1"
MAX_BYTES = 1024 * 1024
MAX_RECORDS = 100
SEVERITIES = {"Kritisch": "critical", "Hoch": "high", "Mittel": "medium",
              "Niedrig": "low", "Info": "info"}


def _text(value, label, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Ungültiger Wert: {label}")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"Steuerzeichen nicht zulässig: {label}")
    return value.strip()


def build_observation_export(session_label, findings):
    """Erstellt einen unverifizierten Sitzungsdatenexport, niemals echte Befunde."""
    session = _text(session_label, "Sitzungsbezeichnung", 200)
    if not isinstance(findings, list) or not 1 <= len(findings) <= MAX_RECORDS:
        raise ValueError("Erwartet werden 1 bis 100 Einträge; Export bei Bedarf aufteilen.")
    observations = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Ungültiger Eintrag.")
        severity = finding.get("severity")
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise ValueError("Unbekannter Schweregrad.")
        facts = {
            "adapter": "suite-reporting-observations-v1",
            "assessment": "unverified",
            "title": _text(finding.get("title"), "Titel", 500),
            "declared_severity": SEVERITIES[severity],
            "reported_at": _text(finding.get("timestamp"), "Zeitangabe", 200),
            "scope_binding": "operator-declared-session",
        }
        observations.append({"asset_name": session, "asset_kind": "declared-session",
                             "facts": facts})
    envelope = {"contract": CONTRACT, "source": "security-suite", "observations": observations}
    try:
        raw = (json.dumps(envelope, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("Ungültige Unicode-Daten.") from exc
    if len(raw) > MAX_BYTES:
        raise ValueError("Export überschreitet 1 MiB.")
    return raw


def write_observation_export(path, raw):
    """Schreibt exakt den zuvor angezeigten Export; überschreibt nie eine Datei."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("Ungültige Exportgrösse.")
    with Path(path).open("xb") as handle:
        handle.write(raw)
