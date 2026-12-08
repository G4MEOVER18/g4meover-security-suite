import json
from pathlib import Path
import tempfile
import unittest

from utils.observation_export import build_observation_export, write_observation_export


def sample():
    return [{"title": "Synthetische Prüfung", "severity": "Hoch",
             "description": "EXCLUDED_DESCRIPTION", "evidence": "EXCLUDED_EVIDENCE",
             "timestamp": "2026-01-01 12:00", "command": "EXCLUDED_COMMAND"}]


class ObservationExportTests(unittest.TestCase):
    def test_allowlist_and_mapping(self):
        rows = sample()
        before = rows[0].copy()
        raw = build_observation_export("Labor-Sitzung", rows)
        data = json.loads(raw)
        self.assertEqual(data["source"], "security-suite")
        self.assertEqual(data["contract"], "g4m.observations.v1")
        record = data["observations"][0]
        self.assertEqual(record["asset_kind"], "declared-session")
        self.assertEqual(record["asset_name"], "Labor-Sitzung")
        self.assertEqual(record["facts"], {"adapter": "suite-reporting-observations-v1",
                         "assessment": "unverified", "title": "Synthetische Prüfung",
                         "declared_severity": "high", "reported_at": "2026-01-01 12:00",
                         "scope_binding": "operator-declared-session"})
        self.assertNotIn(b"EXCLUDED", raw)
        self.assertEqual(rows[0], before)

    def test_all_severities(self):
        rows = [{**sample()[0], "severity": value} for value in
                ("Kritisch", "Hoch", "Mittel", "Niedrig", "Info")]
        facts = [r["facts"] for r in json.loads(build_observation_export("Lab", rows))["observations"]]
        self.assertEqual([f["declared_severity"] for f in facts],
                         ["critical", "high", "medium", "low", "info"])

    def test_invalid_inputs(self):
        for label, rows in (("", sample()), ("x" * 201, sample()),
                            ("Lab", []), ("Lab", sample() * 101),
                            ("Lab", [None]), ("Lab", [{**sample()[0], "severity": []}]),
                            ("Lab", [{**sample()[0], "title": "x" * 501}]),
                            ("Lab", [{**sample()[0], "timestamp": None}]),
                            ("Lab", [{**sample()[0], "title": "bad\x1b"}])):
            with self.subTest(label=label, count=len(rows)):
                with self.assertRaises(ValueError):
                    build_observation_export(label, rows)

    def test_preview_and_exclusive_file_write(self):
        raw = build_observation_export("Lab", sample())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            self.assertFalse(path.exists())
            write_observation_export(path, raw)
            self.assertEqual(path.read_bytes(), raw)
            with self.assertRaises(FileExistsError):
                write_observation_export(path, b"other")
            self.assertEqual(path.read_bytes(), raw)

    def test_hundred_entries_and_unicode(self):
        raw = build_observation_export("Übung", sample() * 100)
        self.assertEqual(len(json.loads(raw)["observations"]), 100)
        self.assertIn("Übung".encode("utf-8"), raw)
