#
# SPDX-License-Identifier: Apache-2.0
import collections
import json
import tempfile
from unittest import mock

import testtools

import bandit
from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.core import metrics
from bandit.formatters import grouped_json as b_grouped_json


class GroupedJsonFormatterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        conf = config.BanditConfig()
        self.manager = manager.BanditManager(conf, "file")
        (tmp_fd, self.tmp_fname) = tempfile.mkstemp()
        self.context = {
            "filename": self.tmp_fname,
            "lineno": 4,
            "linerange": [4],
        }
        self.check_name = "hardcoded_bind_all_interfaces"
        self.issue = issue.Issue(
            bandit.MEDIUM,
            issue.Cwe.MULTIPLE_BINDS,
            bandit.MEDIUM,
            "Possible binding to all interfaces.",
        )

        self.candidates = [
            issue.Issue(
                bandit.LOW,
                issue.Cwe.MULTIPLE_BINDS,
                bandit.LOW,
                "Candidate A",
                lineno=1,
            ),
            issue.Issue(
                bandit.HIGH,
                issue.Cwe.MULTIPLE_BINDS,
                bandit.HIGH,
                "Candidate B",
                lineno=2,
            ),
        ]

        self.manager.out_file = self.tmp_fname

        self.issue.fname = self.context["filename"]
        self.issue.lineno = self.context["lineno"]
        self.issue.linerange = self.context["linerange"]
        self.issue.test = self.check_name

        self.manager.results.append(self.issue)
        self.manager.metrics = metrics.Metrics()

        for key in ["_totals", "binding.py"]:
            self.manager.metrics.data[key] = {"loc": 4, "nosec": 2}
            for criteria, default in constants.CRITERIA:
                for rank in constants.RANKING:
                    self.manager.metrics.data[key][f"{criteria}.{rank}"] = 0

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report_single_file_single_issue(self, get_issue_list):
        self.manager.files_list = ["binding.py"]
        self.manager.scores = [
            {
                "SEVERITY": [0] * len(constants.RANKING),
                "CONFIDENCE": [0] * len(constants.RANKING),
            }
        ]

        get_issue_list.return_value = [self.issue]

        with open(self.tmp_fname, "w") as tmp_file:
            b_grouped_json.report(
                self.manager,
                tmp_file,
                self.issue.severity,
                self.issue.confidence,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            self.assertIsNotNone(data["generated_at"])
            self.assertIn("summary", data)
            self.assertEqual(data["summary"]["files_with_issues"], 1)
            self.assertEqual(data["summary"]["total_issues"], 1)
            self.assertIn(self.tmp_fname, data["results"])
            self.assertEqual(
                data["results"][self.tmp_fname]["filename"], self.tmp_fname
            )
            self.assertEqual(
                data["results"][self.tmp_fname]["issue_count"], 1
            )
            self.assertEqual(
                len(data["results"][self.tmp_fname]["issues"]), 1
            )
            self.assertEqual(
                self.issue.severity,
                data["results"][self.tmp_fname]["issues"][0]["issue_severity"],
            )
            self.assertEqual(
                self.issue.confidence,
                data["results"][self.tmp_fname]["issues"][0]["issue_confidence"],
            )

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report_single_file_multiple_issues(self, get_issue_list):
        issue2 = issue.Issue(
            bandit.HIGH,
            issue.Cwe.INPUT_VALIDATION,
            bandit.HIGH,
            "Another issue.",
        )
        issue2.fname = self.tmp_fname
        issue2.lineno = 10
        issue2.test = "another_test"

        get_issue_list.return_value = [self.issue, issue2]

        with open(self.tmp_fname, "w") as tmp_file:
            b_grouped_json.report(
                self.manager,
                tmp_file,
                bandit.LOW,
                bandit.LOW,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            self.assertEqual(data["summary"]["files_with_issues"], 1)
            self.assertEqual(data["summary"]["total_issues"], 2)
            self.assertEqual(
                data["results"][self.tmp_fname]["issue_count"], 2
            )
            self.assertEqual(
                len(data["results"][self.tmp_fname]["issues"]), 2
            )
            line_numbers = [
                i["line_number"] for i in data["results"][self.tmp_fname]["issues"]
            ]
            self.assertEqual(line_numbers, sorted(line_numbers))

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report_multiple_files(self, get_issue_list):
        file1_issue = issue.Issue(
            bandit.MEDIUM,
            issue.Cwe.MULTIPLE_BINDS,
            bandit.MEDIUM,
            "Issue in file 1.",
        )
        file1_issue.fname = "file1.py"
        file1_issue.lineno = 5
        file1_issue.test = "test1"

        file2_issue1 = issue.Issue(
            bandit.HIGH,
            issue.Cwe.INPUT_VALIDATION,
            bandit.HIGH,
            "Issue 1 in file 2.",
        )
        file2_issue1.fname = "file2.py"
        file2_issue1.lineno = 10
        file2_issue1.test = "test2"

        file2_issue2 = issue.Issue(
            bandit.LOW,
            issue.Cwe.PATH_TRAVERSAL,
            bandit.MEDIUM,
            "Issue 2 in file 2.",
        )
        file2_issue2.fname = "file2.py"
        file2_issue2.lineno = 20
        file2_issue2.test = "test3"

        get_issue_list.return_value = [file1_issue, file2_issue1, file2_issue2]

        with open(self.tmp_fname, "w") as tmp_file:
            b_grouped_json.report(
                self.manager,
                tmp_file,
                bandit.LOW,
                bandit.LOW,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            self.assertEqual(data["summary"]["files_with_issues"], 2)
            self.assertEqual(data["summary"]["total_issues"], 3)
            self.assertIn("file1.py", data["results"])
            self.assertIn("file2.py", data["results"])
            self.assertEqual(data["results"]["file1.py"]["issue_count"], 1)
            self.assertEqual(data["results"]["file2.py"]["issue_count"], 2)
            self.assertEqual(
                list(data["results"].keys()), sorted(["file1.py", "file2.py"])
            )

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report_with_candidates(self, get_issue_list):
        self.manager.files_list = ["binding.py"]
        self.manager.scores = [
            {
                "SEVERITY": [0] * len(constants.RANKING),
                "CONFIDENCE": [0] * len(constants.RANKING),
            }
        ]

        get_issue_list.return_value = collections.OrderedDict(
            [(self.issue, self.candidates)]
        )

        with open(self.tmp_fname, "w") as tmp_file:
            b_grouped_json.report(
                self.manager,
                tmp_file,
                self.issue.severity,
                self.issue.confidence,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            self.assertIn("candidates", data["results"][self.tmp_fname]["issues"][0])
            self.assertEqual(
                len(data["results"][self.tmp_fname]["issues"][0]["candidates"]), 2
            )

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report_no_issues(self, get_issue_list):
        get_issue_list.return_value = []

        with open(self.tmp_fname, "w") as tmp_file:
            b_grouped_json.report(
                self.manager,
                tmp_file,
                bandit.LOW,
                bandit.LOW,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            self.assertEqual(data["summary"]["files_with_issues"], 0)
            self.assertEqual(data["summary"]["total_issues"], 0)
            self.assertEqual(data["results"], {})

    def test_aggregate_issues_by_file_baseline_mode(self):
        issue1 = issue.Issue(
            bandit.MEDIUM,
            issue.Cwe.MULTIPLE_BINDS,
            bandit.MEDIUM,
            "Test issue 1",
        )
        issue1.fname = "file1.py"
        issue1.lineno = 1
        issue1.test = "test1"

        issue2 = issue.Issue(
            bandit.HIGH,
            issue.Cwe.INPUT_VALIDATION,
            bandit.HIGH,
            "Test issue 2",
        )
        issue2.fname = "file1.py"
        issue2.lineno = 5
        issue2.test = "test2"

        issues = collections.OrderedDict([
            (issue1, [issue1]),
            (issue2, [issue2]),
        ])

        aggregated = b_grouped_json._aggregate_issues_by_file(issues, True, -1)

        self.assertIn("file1.py", aggregated)
        self.assertEqual(aggregated["file1.py"]["issue_count"], 2)
        self.assertEqual(len(aggregated["file1.py"]["issues"]), 2)

    def test_aggregate_issues_by_file_normal_mode(self):
        issue1 = issue.Issue(
            bandit.MEDIUM,
            issue.Cwe.MULTIPLE_BINDS,
            bandit.MEDIUM,
            "Test issue 1",
        )
        issue1.fname = "file1.py"
        issue1.lineno = 10
        issue1.test = "test1"

        issue2 = issue.Issue(
            bandit.HIGH,
            issue.Cwe.INPUT_VALIDATION,
            bandit.HIGH,
            "Test issue 2",
        )
        issue2.fname = "file1.py"
        issue2.lineno = 5
        issue2.test = "test2"

        issues = [issue1, issue2]

        aggregated = b_grouped_json._aggregate_issues_by_file(issues, False, -1)

        self.assertIn("file1.py", aggregated)
        self.assertEqual(aggregated["file1.py"]["issue_count"], 2)
        self.assertEqual(
            aggregated["file1.py"]["issues"][0]["line_number"], 5
        )
        self.assertEqual(
            aggregated["file1.py"]["issues"][1]["line_number"], 10
        )
