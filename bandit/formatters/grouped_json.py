#
# SPDX-License-Identifier: Apache-2.0
r"""
==============================
Grouped JSON Formatter
==============================

This formatter outputs the issues grouped by filename in JSON format.

:Example:

.. code-block:: javascript

    {
      "errors": [],
      "generated_at": "2015-12-16T22:27:34Z",
      "metrics": {
        "_totals": {
          "CONFIDENCE.HIGH": 1,
          "CONFIDENCE.LOW": 0,
          "CONFIDENCE.MEDIUM": 0,
          "CONFIDENCE.UNDEFINED": 0,
          "SEVERITY.HIGH": 0,
          "SEVERITY.LOW": 0,
          "SEVERITY.MEDIUM": 1,
          "SEVERITY.UNDEFINED": 0,
          "loc": 5,
          "nosec": 0
        },
        "examples/yaml_load.py": {
          "CONFIDENCE.HIGH": 1,
          "CONFIDENCE.LOW": 0,
          "CONFIDENCE.MEDIUM": 0,
          "CONFIDENCE.UNDEFINED": 0,
          "SEVERITY.HIGH": 0,
          "SEVERITY.LOW": 0,
          "SEVERITY.MEDIUM": 1,
          "SEVERITY.UNDEFINED": 0,
          "loc": 5,
          "nosec": 0
        }
      },
      "results": {
        "examples/yaml_load.py": {
          "filename": "examples/yaml_load.py",
          "issue_count": 1,
          "issues": [
            {
              "code": "4     ystr = yaml.dump({'a' : 1, 'b' : 2, 'c' : 3})\n5
                             y = yaml.load(ystr)\n6     yaml.dump(y)\n",
              "filename": "examples/yaml_load.py",
              "issue_confidence": "HIGH",
              "issue_severity": "MEDIUM",
              "issue_cwe": {
                "id": 20,
                "link": "https://cwe.mitre.org/data/definitions/20.html"
              },
              "issue_text": "Use of unsafe yaml load. Allows instantiation of
                             arbitrary objects. Consider yaml.safe_load().\n",
              "line_number": 5,
              "line_range": [
                5
              ],
              "more_info": "https://bandit.readthedocs.io/en/latest/",
              "test_name": "blacklist_calls",
              "test_id": "B301"
            }
          ]
        }
      },
      "summary": {
        "files_with_issues": 1,
        "total_issues": 1
      }
    }

.. versionadded:: 1.8.0

"""
import datetime
import json
import logging
import operator
import sys

from bandit.core import docs_utils
from bandit.core import test_properties

LOG = logging.getLogger(__name__)


def _aggregate_issues_by_file(issues, is_baseline, lines):
    """Aggregate issues by filename and convert to dict format.
    
    :param issues: List of issues or OrderedDict (baseline mode)
    :param is_baseline: Boolean indicating if this is baseline mode
    :param lines: Number of code lines to include
    :return: Dictionary mapping filename to file info with issues list
    """
    aggregated = {}
    
    if is_baseline:
        for issue, candidates in issues.items():
            fname = issue.fname
            if fname not in aggregated:
                aggregated[fname] = {
                    "filename": fname,
                    "issue_count": 0,
                    "issues": []
                }
            
            issue_dict = issue.as_dict(max_lines=lines)
            issue_dict["more_info"] = docs_utils.get_url(issue_dict["test_id"])
            if len(candidates) > 1:
                issue_dict["candidates"] = [
                    c.as_dict(max_lines=lines) for c in candidates
                ]
            
            aggregated[fname]["issues"].append(issue_dict)
            aggregated[fname]["issue_count"] += 1
    else:
        for issue in issues:
            fname = issue.fname
            if fname not in aggregated:
                aggregated[fname] = {
                    "filename": fname,
                    "issue_count": 0,
                    "issues": []
                }
            
            issue_dict = issue.as_dict(max_lines=lines)
            issue_dict["more_info"] = docs_utils.get_url(issue_dict["test_id"])
            
            aggregated[fname]["issues"].append(issue_dict)
            aggregated[fname]["issue_count"] += 1
    
    for fname in aggregated:
        aggregated[fname]["issues"].sort(key=operator.itemgetter("line_number"))
    
    return aggregated


@test_properties.accepts_baseline
def report(manager, fileobj, sev_level, conf_level, lines=-1):
    """Prints issues in grouped JSON format, aggregated by filename

    :param manager: the bandit manager object
    :param fileobj: The output file object, which may be sys.stdout
    :param sev_level: Filtering severity level
    :param conf_level: Filtering confidence level
    :param lines: Number of lines to report, -1 for all
    """

    machine_output = {"results": {}, "errors": []}
    
    for fname, reason in manager.get_skipped():
        machine_output["errors"].append({"filename": fname, "reason": reason})

    issues = manager.get_issue_list(
        sev_level=sev_level, conf_level=conf_level
    )

    baseline = not isinstance(issues, list)

    aggregated = _aggregate_issues_by_file(issues, baseline, lines)
    
    sorted_files = sorted(aggregated.keys())
    machine_output["results"] = {fname: aggregated[fname] for fname in sorted_files}

    machine_output["metrics"] = manager.metrics.data

    total_issues = sum(len(v["issues"]) for v in aggregated.values())
    files_with_issues = len(aggregated)
    
    machine_output["summary"] = {
        "files_with_issues": files_with_issues,
        "total_issues": total_issues
    }

    TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

    time_string = datetime.datetime.now(datetime.timezone.utc).strftime(
        TS_FORMAT
    )
    machine_output["generated_at"] = time_string

    result = json.dumps(
        machine_output, sort_keys=True, indent=2, separators=(",", ": ")
    )

    with fileobj:
        fileobj.write(result)

    if fileobj.name != sys.stdout.name:
        LOG.info("Grouped JSON output written to file: %s", fileobj.name)
