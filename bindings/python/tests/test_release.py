"""Exercise the release scripts without contacting either package index."""

import runpy
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def test_stamp_pins_all_three_packages_to_the_same_stable_version(tmp_path):
    # Run a copy so a test never stamps the checkout or installed packages.
    (tmp_path / "scripts").mkdir()
    script = shutil.copy(SCRIPTS / "stamp.py", tmp_path / "scripts")
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    modules = ["src/betterleaks", "cli/src/betterleaks_cli", "sdk/src/betterleaks_sdk"]
    for module in modules:
        (tmp_path / module).mkdir(parents=True)

    stamp = runpy.run_path(str(script))["stamp"]
    assert stamp("v2.10.3") == "2.10.3"
    for module in modules:
        assert (tmp_path / module / "_version.py").read_text().strip() == '__version__ = "2.10.3"'
    project = (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    assert '"betterleaks-cli==2.10.3"' in project
    assert '"betterleaks-sdk==2.10.3;' in project


@pytest.mark.parametrize("version", [
    "1.10.1", "2.0.0-rc.23", "2.0.0rc23", "2.0.0.dev0", "2.0.0+build", "2.01.0", "2.0.01", "3.0.0",
])
def test_invalid_versions_fail_before_stamping_or_checking_the_index(tmp_path, version):
    parse = runpy.run_path(str(SCRIPTS / "stamp.py"))["python_version"]
    check = runpy.run_path(str(SCRIPTS / "check-published.py"))["check_published"]
    with pytest.raises(ValueError, match="stable v2 tag"):
        parse("v" + version)
    with pytest.raises(ValueError, match="stable v2 version"):
        check(tmp_path, version, "pypi")
