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
                body_breaking = f"fix({scope}): retire the legacy adapter (#46)"
                run(
                    "git", "commit", "--quiet", "--allow-empty", "-m",
                    f"{fix}\n\n"
                    f"fix{scope}: squash body paragraph\n\n"
                    "Refs #43\n"
                    "Refs SDK-173\n"
                    "BREAKING CHANGE:   the old default is gone\n"
                    "* fix: squash body bullet\n"
                    "---------\n"
                    "https://example.com/migrate\n"
                    "port: 8080\n\n"
                    "This continuation must not render.\n"
                    f"BREAKING-CHANGE({scope}): use the new default (see guide).\n"
                    "Co-authored-by: Test <test@example.com>",
                )
                regular_output = run("cz", "changelog", "--dry-run")
                self.assertEqual(
                    regular_output.split("\n## ", 1)[0].rstrip().splitlines(),
                    [
                        "## Unreleased",
                        f"- {fix}",
                        "",
                        "  the old default is gone",
                        "",
                        "  use the new default (see guide).",
                    ],
                )
                bump = run("cz", "bump", "--dry-run", "--yes")
                self.assertIn("increment detected: PATCH", bump)
                run(
                    "git", "commit", "--quiet", "--allow-empty", "-m",
                    f"{breaking}\n\n"
                    "BREAKING CHANGE: migrate the old client.\n"
                    "* fix: squash body bullet inside the breaking commit\n"
                    f"BREAKING CHANGE({scope}): migrate the gem.\n"
                    "BREAKING-CHANGE(other): migrate the shared integration.\n"
                    "BREAKING CHANGE(keycardai-oauth): Client and AsyncClient reject credential=\n"
                    "together with auth=, and a configured credential now authenticates client\n"
                    "credentials, code exchange, refresh and impersonation.\n\n"
                    "Do not include text outside a footer paragraph.\n"
                    "BREAKING CHANGE: update the adapter.\n"
                    "-----\n"
                    "Do not include text after the separator.\n"
                    "BREAKING CHANGE: update the authorization flow.\n"
                    "Co-authored-by: Test <test@example.com>\n"
                    "Do not include text after the co-author.\n"
                    "BREAKING CHANGE: update the callback.\n"
                    "Signed-off-by: Test <test@example.com>\n"
                    "Do not include text after the sign-off.\n"
                    "BREAKING CHANGE: update the token endpoint.\n"
                    "Refs: #12\n"
                    "Do not include text after the colon reference.\n"
                    "BREAKING CHANGE: update the grant.\n"
                    "Refs #13\n"
                    "Do not include text after the plain reference.\n"
                    "BREAKING CHANGE: update the SDK integration.\n"
                    "Refs SDK-173\n"
                    "Do not include text after the Jira reference.\n"
                    "BREAKING CHANGE: update the resource metadata.\n"
                    "Refs: owner/repo#12\n"
                    "Do not include text after the repository reference.\n"
                    "BREAKING CHANGE: update discovery.\n"
                    "Refs: https://github.com/o/r/issues/1\n"
                    "Do not include text after the URL reference.\n"
                    "BREAKING CHANGE: update the config.\n"
                    "Content-Type: application/json\n"
                    "Reviewed-by:no separating space\n"
                    "Review--Group-by: not a trailer\n"
                    "Refs migration examples remain part of the note.\n"
                    "Refs #tag remains part of the note.\n"
                    "Closes #14 remains part of the note.",
                )
                run("git", "commit", "--quiet", "--allow-empty", "-m", regular)
                run(
                    "git", "commit", "--quiet", "--allow-empty", "-m",
                    f"{body_breaking}\n\nfix({scope})!: only a body marker",
                )

                output = run("cz", "changelog", "--dry-run")
                first_release = output.split("\n## ", 1)[0].rstrip()
                self.assertEqual(
                    first_release.splitlines(),
                    [
                        "## Unreleased",
                        f"- {regular}",
                        f"- {fix}",
                        "",
                        "  the old default is gone",
                        "",
                        "  use the new default (see guide).",
                        "",
                        "**BREAKING CHANGE**",
                        "",
                        f"- {body_breaking}",
                        f"- {breaking}",
                        "",
                        "  migrate the old client.",
                        "",
                        "  migrate the gem.",
                        "",
                        "  migrate the shared integration.",
                        "",
                        "  Client and AsyncClient reject credential=",
                        "  together with auth=, and a configured credential now authenticates client",
                        "  credentials, code exchange, refresh and impersonation.",
                        "",
                        "  update the adapter.",
                        "",
                        "  update the authorization flow.",
                        "",
                        "  update the callback.",
                        "",
                        "  update the token endpoint.",
                        "",
                        "  update the grant.",
                        "",
                        "  update the SDK integration.",
                        "",
                        "  update the resource metadata.",
                        "",
                        "  update discovery.",
                        "",
                        "  update the config.",
                        "  Content-Type: application/json",
                        "  Reviewed-by:no separating space",
                        "  Review--Group-by: not a trailer",
                        "  Refs migration examples remain part of the note.",
                        "  Refs #tag remains part of the note.",
                        "  Closes #14 remains part of the note.",
                    ],
                )
