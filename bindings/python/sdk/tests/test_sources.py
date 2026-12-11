import shutil
import subprocess

import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "custom"
regex = 'INLINE_[A-Z]{6}'
"""
PATCH = """diff --git a/settings.env b/settings.env
--- a/settings.env
+++ b/settings.env
@@ -8 +8 @@
-INLINE_OLDOLD
+INLINE_NEWNEW
"""


def test_diff():
    with sdk.Scanner(config_toml=RULE) as scanner:
        (finding,) = scanner.scan_git_diff(PATCH)
        assert finding.file == "settings.env"
        assert finding.location.start_line == 8
        assert finding.secret == "INLINE_NEWNEW"
        assert scanner.scan_git_diff(PATCH.replace("INLINE_NEWNEW", "public")) == []
        with pytest.raises(sdk.BetterleaksError, match="EOF"):
            scanner.scan_git_diff(PATCH.replace("+8 @@", "+8,2 @@"))
    assert sdk.scan_git_diff("") == []


@pytest.mark.skipif(
    shutil.which("git") is None, reason="git required to make a fixture"
)
def test_local_git(tmp_path):
    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=tmp_path,
            text=True,
        ).strip()

    git("init", "-q")
    file = tmp_path / "settings.env"
    file.write_text("INLINE_OLDOLD\n")
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    file.write_text("INLINE_NEWNEW\n")
    git("commit", "-qam", "head")
    with sdk.Scanner(config_toml=RULE) as scanner:
        (finding,) = scanner.scan_git(tmp_path, revision=base + "..HEAD")
        assert finding.secret == "INLINE_NEWNEW"
        assert finding.attributes["git.sha"] == git("rev-parse", "HEAD")
        assert scanner.scan_git(tmp_path, commits=[base])[0].secret == "INLINE_OLDOLD"
        assert scanner.scan_git(tmp_path, commits=[]) == []
        assert len(scanner.scan_git(tmp_path, max_commits=1)) == 1
        with pytest.raises(sdk.BetterleaksError):
            scanner.scan_git(tmp_path, revision="HEAD", commits=[])
    with sdk.Scanner(config_toml=RULE, max_input_bytes=4) as scanner:
        with pytest.raises(sdk.BetterleaksError, match="incomplete"):
            scanner.scan_git(tmp_path)
        report = scanner.scan_git_report(tmp_path, strict=False)
        assert report["summary"]["warnings"] >= 1

    file.write_text("INLINE_LOOSEY\n")
    git("hash-object", "-w", "settings.env")
    git("notes", "add", "-m", "INLINE_NOTEST")
    for kind in ("objects", "unreachable-objects", "notes"):
        selection = {"include": [kind], "exclude": ["history"]}
        with sdk.Scanner(config_toml=RULE, max_input_bytes=14) as scanner:
            assert scanner.scan_git(tmp_path, **selection)
        with sdk.Scanner(config_toml=RULE, max_input_bytes=13) as scanner:
            with pytest.raises(sdk.BetterleaksError, match="incomplete"):
                scanner.scan_git(tmp_path, **selection)
            report = scanner.scan_git_report(tmp_path, strict=False, **selection)
            assert not report["findings"]
            assert report["summary"]["warnings"] >= 1


def test_stream_directory(tmp_path):
    (tmp_path / "sub").mkdir()
    file = tmp_path / "sub" / "file.txt"
    file.write_text("INLINE_NEWNEW\n" * 5)
    (tmp_path / "link").symlink_to(file)
    with sdk.Scanner(config_toml=RULE, redact=True) as scanner:
        seen = []
        result = scanner.scan_directory_report(tmp_path, on_finding=seen.append)
        assert len(seen) == result["summary"]["findings"] == 5
        assert seen[0].secret == "REDACTED"
        assert result["findings"] == []
        with pytest.raises(sdk.BetterleaksError) as exc:
            scanner.scan_directory_report(
                tmp_path, on_finding=lambda _: scanner.cancel()
            )
        assert exc.value.status == 6
        with pytest.raises(sdk.BetterleaksError, match="cancelled"):
            scanner.scan_directory_report(tmp_path, on_finding=lambda _: False)
        with pytest.raises(sdk.BetterleaksError, match="directory"):
            scanner.scan_directory(file)
        assert len(scanner.scan_directory(tmp_path)) == 5
    with sdk.Scanner(config_toml=RULE, max_findings=1) as scanner:
        with pytest.raises(sdk.BetterleaksError, match="max_findings"):
            scanner.scan_directory(tmp_path)


def test_stream_masks_shared_path(tmp_path):
    path = tmp_path / "INLINE_SECOND.env"
    path.write_text("INLINE_FIRSTA INLINE_SECOND\n")
    with sdk.Scanner(config_toml=RULE, redact=True) as scanner:
        seen = []
        scanner.scan_directory_report(tmp_path, on_finding=seen.append)
        assert len(seen) == 2
        for finding in seen:
            assert finding.file == str(tmp_path / "REDACTED.env")


@pytest.mark.parametrize(
    ("predicate", "expected"),
    [
        ('attributes["resource"] == "fs.content"', 0),
        ('attributes["fs.first_fragment"] == "true"', 0),
        ('attributes["resource"] != "fs.content"', 1),
        (
            'attributes["resource"] == "fs.content" && !(attributes["path"] endsWith ".env")',
            1,
        ),
    ],
)
def test_directory_file_prefilter_parity(tmp_path, predicate, expected):
    (tmp_path / "sub").mkdir()
    path = tmp_path / "sub" / "secret.env"
    path.write_text("INLINE_ABCDEF\n")
    config = f"prefilter = '''{predicate}'''\n" + RULE
    with sdk.Scanner(config_toml=config) as scanner:
        single = scanner.scan_file_report(str(path))
        seen = []
        result = scanner.scan_directory_report(tmp_path, on_finding=seen.append)
        assert len(single["findings"]) == len(seen) == expected
        assert result["summary"] == single["summary"]
