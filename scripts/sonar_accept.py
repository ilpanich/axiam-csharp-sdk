#!/usr/bin/env python3
"""Take the contained build's analysis records into the checkout that `end` reads.

    sonar_accept.py <build copy> <checkout>

Used by .github/workflows/sonarqube.yml. The build ran code that is not trusted, and
`end` runs beside the Sonar token, so what crosses over is only what the scanner's own
MSBuild targets write: per project a `ProjectInfo.xml` and the analyzer's data files.
A ProjectInfo.xml can also carry any analysis property, for example the path of a
program that an analyzer starts, or point at files outside the checkout. Anything
beyond the expected values is an error, not a warning.
"""

import os
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = "{http://www.sonarsource.com/msbuild/integration/2015/1}"
PRIVATE = (".git", ".sonarqube")


class Refused(Exception):
    """The build left something that `end` must not see."""


def regular_files(top: Path):
    """Every file below `top`; refuses symbolic links and special files."""
    for entry in list(os.scandir(top)):
        if entry.is_dir(follow_symlinks=False):
            yield from regular_files(Path(entry.path))
        elif entry.is_file(follow_symlinks=False):
            yield Path(entry.path)
        else:
            raise Refused(f"{entry.path} is not a regular file")


def analysable(path: str, checkout: Path) -> bool:
    """Whether `path` is a file of the checkout that may be uploaded as source."""
    real = Path(os.path.realpath(path))
    return (
        real.is_file()
        and real.is_relative_to(checkout)
        and real.relative_to(checkout).parts[0] not in PRIVATE
    )


def check_project_info(tree: ET.ElementTree, out: Path, file_list: Path, checkout: Path) -> None:
    """Refuse every value that the scanner's targets would not have written."""
    expected = {
        "sonar.cs.roslyn.reportFilePaths": str(out / "Issues.json"),
        "sonar.cs.analyzer.projectOutPaths": str(out),
        "sonar.cs.scanner.telemetry": str(out / "Telemetry.json"),
    }
    for prop in tree.iter(f"{NS}Property"):
        if expected.get(prop.get("Name")) != prop.text:
            raise Refused(f"{out}: analysis property {prop.get('Name')}={prop.text}")
    for result in tree.iter(f"{NS}AnalysisResultFile"):
        if (result.get("Id"), result.get("Location")) != ("FilesToAnalyze", str(file_list)):
            raise Refused(f"{out}: analysis result {result.attrib}")
    for project in tree.iter(f"{NS}FullPath"):
        if not analysable(project.text or "", checkout):
            raise Refused(f"{out}: project {project.text} is not in the checkout")


def accept(build: Path, checkout: Path) -> int:
    """Copy the records of every project; returns how many projects there were."""
    source, target = build / ".sonarqube", checkout / ".sonarqube"
    for top in (source, source / "out", source / "conf"):
        if top.is_symlink():
            raise Refused(f"{top} is a symbolic link")
    count = 0
    # The targets number the projects; whatever else lies in `out` is not theirs.
    for project in sorted(p for p in (source / "out").iterdir() if p.name.isdecimal()):
        if project.is_symlink() or not project.is_dir():
            raise Refused(f"{project} is not a directory")
        out = target / "out" / project.name
        for file in regular_files(project):
            to = out / file.relative_to(project)
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, to)

        file_list = target / "conf" / project.name / "FilesToAnalyze.txt"
        info = out / "ProjectInfo.xml"
        if info.is_file():
            tree = ET.parse(info)
            check_project_info(tree, out, file_list, checkout)
            # `end` reads what was checked here, not the original bytes.
            tree.write(info, encoding="utf-8", xml_declaration=True)

        built_list = source / "conf" / project.name / "FilesToAnalyze.txt"
        if built_list.parent.is_symlink() or built_list.is_symlink():
            raise Refused(f"{built_list} is a symbolic link")
        if built_list.is_file():
            lines = built_list.read_text(encoding="utf-8-sig").splitlines()
            file_list.parent.mkdir(parents=True)
            file_list.write_text(
                "".join(f"{line}\n" for line in lines if analysable(line, checkout)), encoding="utf-8"
            )
        count += 1

    # A link that came with the checkout or the coverage artifact would upload its target.
    for folder, folders, files in os.walk(checkout):
        if Path(folder) == checkout:
            folders[:] = [name for name in folders if name not in PRIVATE]
        for name in folders + files:
            path = Path(folder, name)
            if path.is_symlink():
                raise Refused(f"{path} is a symbolic link; the analysis would follow it")
    return count


def main() -> int:
    build, checkout = (Path(os.path.realpath(arg)) for arg in sys.argv[1:3])
    try:
        count = accept(build, checkout)
    except Refused as refusal:
        print(f"::error::Refused the build's analysis records: {refusal!s}".replace("\n", " "))
        return 1
    print(f"Accepted the analysis records of {count} project builds.")
    return 0 if count else 1


if __name__ == "__main__":
    sys.exit(main())
