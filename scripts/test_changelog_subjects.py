import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}


class ChangelogSubjectTests(unittest.TestCase):
    def test_squash_bodies_do_not_become_changelog_entries(self):
        for package in ("a2a", "mcp", "oauth"):
            with self.subTest(package=package), tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                source = ROOT / package
                config_path = source / ".cz.toml"
                config = tomllib.loads(config_path.read_text())["tool"]["commitizen"]
                shutil.copyfile(config_path, workdir / ".cz.toml")
                template = Path(config["template"])
                (workdir / template).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source / template, workdir / template)

                def run(*command):
                    result = subprocess.run(
                        command, cwd=workdir, env=GIT_ENV, text=True, capture_output=True
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    return result.stdout

                run("git", "init", "--quiet")
                run("git", "add", ".cz.toml")
                run("git", "commit", "--quiet", "-m", "chore: baseline")
                run("git", "tag", Template(config["tag_format"]).substitute(version=config["version"]))
                scope = f"keycardai-{package}"
                fix = f"fix({scope}): change the default (#43)"
                breaking = f"feat({scope})!: remove the old client (#44)"
                regular = f"fix({scope}): restore compatibility (#45)"
                run(
                    "git", "commit", "--quiet", "--allow-empty", "-m",
                    f"{fix}\n\n"
                    f"* fix({scope}): squash body bullet\n\n"
                    f"fix({scope}): squash body paragraph\n\n"
                    "---------\n\n"
                    "Refs #43\n"
                    "BREAKING CHANGE: the old default is gone\n"
                    "https://example.com/migrate\n"
                    "port: 8080\n"
                    "client-id:my-client\n"
                    "auth-proxy:8443\n"
                    "Content-Type:application/json\n"
                    "Cache-Control:no-store\n"
                    "Issue: human-readable migration details\n"
                    "Set it explicitly when upgrading.\n\n"
                    "The second paragraph also matters.\n"
                    f"BREAKING CHANGE({scope}): use the new default.\n"
                    "Reviewed-by: Test <test@example.com>\n"
                    "This line is not part of any footer.\n"
                    "Refs #45\n"
                    "BREAKING-CHANGE: update clients as well.\n"
                    "Refs: AGE-58\n"
                    "Not part of the reference trailer note.\n"
                    "BREAKING CHANGE: migrate the provider credential.\n"
                    "Refs SDK-173\n"
                    "Not part of the unpunctuated Jira reference.\n"
                    "BREAKING CHANGE: regenerate fixtures.\n"
                    "Refs: #41\n"
                    "Not part of the issue reference.\n"
                    "BREAKING CHANGE: close the legacy client.\n"
                    "cLoSeS #123: legacy client\n"
                    "Not part of the closing reference.\n"
                    "BREAKING CHANGE: review the new checklist.\n"
                    "rEfS #42: checklist\n"
                    "Not part of the checklist reference.\n"
                    "BREAKING CHANGE: see the guide.\n"
                    "References #8: migration guide\n"
                    "Not part of the guide reference.\n"
                    "BREAKING CHANGE: migrate your settings.\n\n"
                    f"* fix({scope}): noise after a blank line\n"
                    "BREAKING CHANGE: update the schema.\n"
                    f"- fix({scope}): noise after the footer\n"
                    "BREAKING CHANGE: restart the client.\n"
                    "---------\n"
                    "Co-authored-by: Test <test@example.com>",
                )
                run("git", "commit", "--quiet", "--allow-empty", "-m", breaking)
                run("git", "commit", "--quiet", "--allow-empty", "-m", regular)

                output = run("cz", "changelog", "--dry-run")
                first_release = output.split("\n## ", 1)[0].rstrip()
                self.assertEqual(
                    first_release.splitlines(),
                    [
                        "## Unreleased",
                        f"- {regular}",
                        "",
                        "**BREAKING CHANGE**",
                        "",
                        f"- {breaking}",
                        f"- {fix}",
                        "",
                    "  the old default is gone",
                    "  https://example.com/migrate",
                    "  port: 8080",
                    "  client-id:my-client",
                    "  auth-proxy:8443",
                    "  Content-Type:application/json",
                    "  Cache-Control:no-store",
                    "  Issue: human-readable migration details",
                    "  Set it explicitly when upgrading.",
                    "",
                    "  The second paragraph also matters.",
                    "",
                    "  use the new default.",
                    "",
                    "  update clients as well.",
                    "",
                    "  migrate the provider credential.",
                    "",
                    "  regenerate fixtures.",
                    "",
                    "  close the legacy client.",
                    "",
                    "  review the new checklist.",
                    "",
                    "  see the guide.",
                    "",
                    "  migrate your settings.",
                    "",
                    "  update the schema.",
                    "",
                    "  restart the client.",
                    ],
                )
