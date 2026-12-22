import json
import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from system2tool.adapters import build_cli
from system2tool.coverage import Checklist, build_report


BASE = Path(__file__).resolve().parents[1] / "checklists" / "sample_app.json"


class BusinessCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.site = Path(tmp.name)
        self.spec = Checklist.model_validate_json(BASE.read_text(encoding="utf-8"))
        self.write("_index.json", {"site": "sample_app", "domains": [{"file": "mock.json"}]})
        self.calendar = dict(name="post_scworkplan_mycalendarjson", safety="read_only",
                             tier="verified", verification_status="verified_ok")
        self.write("mock.json", {"tools": [self.calendar]})

    def write(self, file, obj):
        (self.site / file).write_text(json.dumps(obj), encoding="utf-8")

    def test_calendar_page_does_not_cover_create(self):
        from xml.etree import ElementTree
        page = ElementTree.fromstring(
            '<main title="我的地盘 → 我的日志"><section data-action="worklog.calendar"/>'
            '<button data-action="worklog.create">填写日志</button></main>')
        self.assertEqual(self.spec.scope, page.get("title"))
        self.assertEqual([a.id for a in self.spec.actions], [e.get("data-action") for e in page])
        result = CliRunner().invoke(build_cli(), ["check-coverage", str(BASE),
                                                  "--site-dir", str(self.site), "--strict"])
        self.assertEqual(result.exit_code, 1, result.output)
        actions = json.loads(result.output)["actions"]
        self.assertEqual([a["status"] for a in actions], ["candidate", "missing"])
        self.spec.actions[1].tools = [self.calendar["name"]]
        self.assertEqual(build_report(self.spec, self.site)["actions"][1]["status"], "missing")

    def test_save_contract_requires_business_evidence(self):
        action = self.spec.actions[1]
        action.tools = ["mock_save"]
        for verification, evidence, expected in [
            ("verified_failed", [action.id], "blocked"),
            ("verified_ok", ["worklog.calendar"], "candidate"),
            ("verified_ok", [action.id], "verified"),
        ]:
            with self.subTest(expected=expected):
                tool = dict(name="mock_save", safety="write", tier="verified",
                            verification_status=verification, verified_actions=evidence)
                self.write("mock.json", {"tools": [tool]})
                self.assertEqual(build_report(self.spec, self.site)["actions"][1]["status"], expected)

    def test_incomplete_snapshot_is_not_a_missing_action(self):
        (self.site / "mock.json").unlink()
        with self.assertRaises(FileNotFoundError):
            build_report(self.spec, self.site)

    def test_unseen_menu_names_and_nested_snapshots(self):
        from system2tool.navigation_audit import audit
        self.write("mock.json", {"tools": [dict(self.calendar, source="ssr_html:/overview")]})
        pages = [
            '<ul><li>Alpha</li><li>Beta</li></ul>',
            '<ul><li>Alpha<ul><li>Nested<ul><li><a href="/overview">Reports</a></li>'
            '<li><button>New</button></li></ul></li></ul></li></ul>',
        ]
        rows = {tuple(r["path"]): r for r in audit(pages, self.site)["entries"]}
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows["Alpha",]["status"], "branch_observed")
        self.assertEqual(rows["Beta",]["status"], "unresolved")
        self.assertEqual(rows["Alpha", "Nested", "Reports"]["status"], "page_candidate")
        self.assertEqual(rows["Alpha", "Nested", "New"]["status"], "unresolved")
