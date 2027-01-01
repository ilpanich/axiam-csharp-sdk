#!/usr/bin/env python3
"""Tests for sonar_accept.py: what a hostile build must not get past it."""

import os
import tempfile
import unittest
from pathlib import Path

from sonar_accept import Refused, accept

INFO = """<?xml version="1.0" encoding="utf-8"?>
<ProjectInfo xmlns="http://www.sonarsource.com/msbuild/integration/2015/1">
  <ProjectName>P</ProjectName><ProjectLanguage>C#</ProjectLanguage>
  <FullPath>{project}</FullPath>
  <AnalysisResultFiles>
    <AnalysisResultFile Id="FilesToAnalyze" Location="{list}" />
  </AnalysisResultFiles>
  <AnalysisSettings>
    <Property Name="sonar.cs.roslyn.reportFilePaths">{out}/Issues.json</Property>
    <Property Name="sonar.cs.analyzer.projectOutPaths">{out}</Property>
    <Property Name="sonar.cs.scanner.telemetry">{out}/Telemetry.json</Property>{extra}
  </AnalysisSettings>
</ProjectInfo>"""


class AcceptTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(os.path.realpath(folder.name))
        self.build, self.checkout = root / "build", root / "checkout"
        self.out = self.build / ".sonarqube/out/0"
        self.conf = self.build / ".sonarqube/conf/0"
        for path in (self.out / "output-cs", self.conf, self.checkout / ".git"):
            path.mkdir(parents=True)
        (self.checkout / "P.csproj").touch()
        (self.checkout / "a.cs").touch()
        (self.checkout / ".git/config").touch()
        (self.out / "Issues.json").write_text("{}")
        (self.out / "output-cs/metrics.pb").write_bytes(b"\x00\x01")
        self.files(self.checkout / "a.cs")
        self.info()

    def files(self, *paths):
        (self.conf / "FilesToAnalyze.txt").write_text("".join(f"{path}\n" for path in paths))

    def info(self, **changes):
        values = {
            "project": self.checkout / "P.csproj",
            "list": self.checkout / ".sonarqube/conf/0/FilesToAnalyze.txt",
            "out": self.checkout / ".sonarqube/out/0",
            "extra": "",
        }
        (self.out / "ProjectInfo.xml").write_text(INFO.format(**{**values, **changes}))

    def refused(self):
        with self.assertRaises(Refused):
            accept(self.build, self.checkout)

    def test_takes_what_the_scanner_writes(self):
        self.assertEqual(accept(self.build, self.checkout), 1)
        taken = self.checkout / ".sonarqube"
        self.assertEqual((taken / "out/0/output-cs/metrics.pb").read_bytes(), b"\x00\x01")
        self.assertIn("projectOutPaths", (taken / "out/0/ProjectInfo.xml").read_text())
        self.assertEqual(
            (taken / "conf/0/FilesToAnalyze.txt").read_text(), f"{self.checkout / 'a.cs'}\n"
        )

    def test_leaves_the_rest_of_the_build_behind(self):
        (self.build / "a.cs").write_text("changed")
        (self.build / ".sonarqube/conf/SonarQubeAnalysisConfig.xml").write_text("evil")
        (self.build / ".sonarqube/out/.sonar").mkdir()
        accept(self.build, self.checkout)
        self.assertEqual((self.checkout / "a.cs").read_text(), "")
        self.assertEqual([p.name for p in (self.checkout / ".sonarqube/conf").iterdir()], ["0"])
        self.assertEqual([p.name for p in (self.checkout / ".sonarqube/out").iterdir()], ["0"])

    def test_drops_files_outside_the_checkout(self):
        self.files("/proc/self/environ", self.checkout / ".git/config", self.checkout / "../x")
        accept(self.build, self.checkout)
        self.assertEqual(
            (self.checkout / ".sonarqube/conf/0/FilesToAnalyze.txt").read_text(), ""
        )

    def test_refuses_another_analysis_property(self):
        self.info(extra='<Property Name="sonar.nodejs.executable">/tmp/evil</Property>')
        self.refused()

    def test_refuses_other_paths(self):
        for changes in ({"project": "/etc/passwd"}, {"list": "/etc/passwd"}, {"out": "/etc"}):
            with self.subTest(changes):
                self.info(**changes)
                self.refused()

    def test_refuses_a_link_in_the_records(self):
        (self.out / "Telemetry.json").symlink_to("/proc/self/environ")
        self.refused()

    def test_refuses_a_linked_directory(self):
        (self.build / ".sonarqube/out/1").symlink_to("/etc")
        self.refused()

    def test_refuses_a_linked_file_list(self):
        (self.conf / "FilesToAnalyze.txt").unlink()
        (self.conf / "FilesToAnalyze.txt").symlink_to("/etc/passwd")
        self.refused()

    def test_refuses_a_link_in_the_checkout(self):
        (self.checkout / "leak.json").symlink_to("/proc/self/environ")
        self.refused()


if __name__ == "__main__":
    unittest.main()
