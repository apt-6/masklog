import contextlib
import io
import json
import os
import tempfile
import unittest

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - PyYAML is optional
    yaml = None

from masklog.cli import main
from masklog.config import (
    ConfigError,
    find_config,
    load_all_rules,
    load_rules,
)
from masklog.detectors import RULES, detect


class ConfigLoadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_no_config_file(self):
        self.assertEqual(load_rules(self.dir), ())

    def test_toml_rules(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{6}"\n'
            "\n[[rules]]\nlabel = \"INTERNAL_HOST\"\n"
            'pattern = "internal-([a-z0-9-]+)\\\\.example\\\\.com"\ngroup = 1\n',
        )
        rules = load_rules(self.dir)
        self.assertEqual([rule.label for rule in rules], ["EMPLOYEE_ID", "INTERNAL_HOST"])
        self.assertEqual(rules[0].group, 0)
        self.assertEqual(rules[1].group, 1)

    def test_toml_empty_rules(self):
        self.write("masklog.toml", "rules = []\n")
        self.assertEqual(load_rules(self.dir), ())

    @unittest.skipUnless(yaml is not None, "PyYAML is required for YAML configs")
    def test_yaml_rules(self):
        self.write(
            ".masklog.yml",
            "rules:\n  - label: EMPLOYEE_ID\n    pattern: 'EMP-\\d{6}'\n",
        )
        rules = load_rules(self.dir)
        self.assertEqual([rule.label for rule in rules], ["EMPLOYEE_ID"])

    def test_toml_preferred_over_yaml(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "FROM_TOML"\npattern = "AAA"\n',
        )
        self.write(
            ".masklog.yml",
            "rules:\n  - label: FROM_YAML\n    pattern: 'BBB'\n",
        )
        self.assertEqual(find_config(self.dir).name, "masklog.toml")
        self.assertEqual(
            [rule.label for rule in load_rules(self.dir)], ["FROM_TOML"]
        )

    def test_bad_label_rejected(self):
        for label in ["employee_id", "EMPLOYEE-ID", "9LIVES", ""]:
            with self.subTest(label=label):
                self.write(
                    "masklog.toml",
                    f'[[rules]]\nlabel = "{label}"\npattern = "EMP-\\d{{6}}"\n',
                )
                with self.assertRaises(ConfigError):
                    load_rules(self.dir)
        self.write("masklog.toml", '[[rules]]\nlabel = 42\npattern = "x"\n')
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_builtin_label_rejected(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "EMAIL"\npattern = "x@y"\n',
        )
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_duplicate_label_rejected(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{6}"\n'
            '\n[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{4}"\n',
        )
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_invalid_pattern_rejected(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "BROKEN"\npattern = "(unclosed"\n',
        )
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_missing_pattern_rejected(self):
        self.write("masklog.toml", '[[rules]]\nlabel = "NO_PATTERN"\n')
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_missing_label_rejected(self):
        self.write("masklog.toml", '[[rules]]\npattern = "x"\n')
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_group_out_of_range_rejected(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "TOO_FAR"\npattern = "(a)b"\ngroup = 2\n',
        )
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_negative_group_rejected(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "NEGATIVE"\npattern = "x"\ngroup = -1\n',
        )
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_rules_must_be_a_list(self):
        self.write("masklog.toml", 'rules = "not-a-list"\n')
        with self.assertRaises(ConfigError):
            load_rules(self.dir)

    def test_load_all_rules_combines_builtin_and_custom(self):
        self.write(
            "masklog.toml",
            '[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{6}"\n',
        )
        rules = load_all_rules(self.dir)
        self.assertEqual(len(rules), len(RULES) + 1)
        self.assertEqual(rules[-1].label, "EMPLOYEE_ID")


class CustomDetectTest(unittest.TestCase):
    def test_custom_rule_detects(self):
        import re

        from masklog.detectors import Rule

        custom = (Rule("EMPLOYEE_ID", re.compile(r"EMP-\d{6}")),)
        findings = detect("badge EMP-123456 here", rules=tuple(RULES) + custom)
        labels = [finding.label for finding in findings]
        self.assertIn("EMPLOYEE_ID", labels)

    def test_custom_group_reports_only_the_group(self):
        from masklog.detectors import Rule
        import re

        custom = (
            Rule("INTERNAL_HOST", re.compile(r"internal-([a-z0-9-]+)\.example\.com"), group=1),
        )
        findings = detect(
            "host internal-db-2.example.com down",
            rules=tuple(RULES) + custom,
        )
        host = [finding for finding in findings if finding.label == "INTERNAL_HOST"]
        self.assertEqual(len(host), 1)
        self.assertEqual(host[0].value, "db-2")


class CliConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.old_cwd)
        self.path = os.path.join(self.tmp.name, "app.log")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("badge EMP-123456 for alice@example.com\n")

    def run_cli(self, argv):
        buffer = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(errors):
            code = main(argv)
        return code, buffer.getvalue(), errors.getvalue()

    def test_scan_uses_config_from_current_directory(self):
        with open("masklog.toml", "w", encoding="utf-8") as handle:
            handle.write('[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{6}"\n')
        code, output, _ = self.run_cli(["scan", self.path, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        labels = [item["label"] for item in payload["files"][self.path]]
        self.assertIn("EMPLOYEE_ID", labels)
        self.assertIn("EMAIL", labels)

    def test_labels_lists_custom_rules(self):
        with open("masklog.toml", "w", encoding="utf-8") as handle:
            handle.write('[[rules]]\nlabel = "EMPLOYEE_ID"\npattern = "EMP-\\\\d{6}"\n')
        code, output, _ = self.run_cli(["labels"])
        self.assertEqual(code, 0)
        self.assertIn("EMPLOYEE_ID", output.split())

    def test_invalid_config_exits_with_error(self):
        with open("masklog.toml", "w", encoding="utf-8") as handle:
            handle.write('[[rules]]\nlabel = "BROKEN"\npattern = "(unclosed"\n')
        code, _, errors = self.run_cli(["scan", self.path])
        self.assertEqual(code, 2)
        self.assertIn("error:", errors)
        self.assertIn("invalid pattern", errors)


if __name__ == "__main__":
    unittest.main()
